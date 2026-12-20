"""Safe subprocess execution: argv-only, scrubbed env, hard timeout.

Never uses a shell. A timeout kills the whole process group so child
processes spawned by a tool cannot outlive the run. Output is capped per
stream while still draining the pipes, so a chatty tool cannot deadlock
or exhaust memory.
"""
from __future__ import annotations

import os
import shutil
import signal
import subprocess
import threading
import time
from dataclasses import dataclass, field

_ENV_ALLOWLIST = ("PATH", "HOME", "LANG", "LC_ALL", "TMPDIR", "USER")
_TERM_GRACE_SECONDS = 2.0


class CapabilityError(Exception):
    """Raised when a required external binary is not installed."""

    def __init__(self, binary: str):
        self.binary = binary
        super().__init__(f"tool not installed: {binary}")


@dataclass
class ExecResult:
    stdout: str = ""
    stderr: str = ""
    returncode: int | None = None
    duration: float = 0.0
    truncated: bool = False
    timed_out: bool = False
    argv: list = field(default_factory=list)


class Executor:
    def __init__(self, default_timeout: float = 120, max_output: int = 2_000_000):
        if isinstance(default_timeout, bool) or not isinstance(default_timeout, (int, float)) \
                or default_timeout <= 0:
            raise ValueError("default_timeout must be a positive number")
        if isinstance(max_output, bool) or not isinstance(max_output, int) or max_output <= 0:
            raise ValueError("max_output must be a positive integer")
        self.default_timeout = default_timeout
        self.max_output = max_output

    # -- capability -------------------------------------------------------

    def which(self, binary: str) -> str | None:
        if not binary or not isinstance(binary, str):
            return None
        if "/" in binary:
            return binary if os.path.isfile(binary) and os.access(binary, os.X_OK) else None
        return shutil.which(binary)

    def available(self, binary: str) -> bool:
        return self.which(binary) is not None

    # -- execution --------------------------------------------------------

    def _scrubbed_env(self, env_extra) -> dict:
        env = {k: os.environ[k] for k in _ENV_ALLOWLIST if k in os.environ}
        env.setdefault("PATH", os.defpath)
        if env_extra:
            if not isinstance(env_extra, dict):
                raise ValueError("env_extra must be a dict of str to str")
            for key, value in env_extra.items():
                if not isinstance(key, str) or not isinstance(value, str) \
                        or not key or "=" in key or "\x00" in key or "\x00" in value:
                    raise ValueError(f"invalid env_extra entry: {key!r}")
                env[key] = value
        return env

    @staticmethod
    def _validate_argv(argv) -> list:
        if isinstance(argv, (str, bytes)) or not isinstance(argv, (list, tuple)):
            raise ValueError("argv must be a list of strings, not a shell string")
        argv = list(argv)
        if not argv:
            raise ValueError("argv must not be empty")
        for item in argv:
            if not isinstance(item, str) or "\x00" in item:
                raise ValueError(f"argv elements must be strings without NUL: {item!r}")
        if not argv[0]:
            raise ValueError("argv[0] (binary) must not be empty")
        return argv

    def run(self, argv: list, timeout=None, env_extra=None) -> ExecResult:
        argv = self._validate_argv(argv)
        if timeout is None:
            timeout = self.default_timeout
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or timeout <= 0:
            raise ValueError("timeout must be a positive number")
        env = self._scrubbed_env(env_extra)

        if self.which(argv[0]) is None:
            raise CapabilityError(argv[0])

        start = time.monotonic()
        try:
            proc = subprocess.Popen(
                argv,
                shell=False,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env,
                start_new_session=True,  # own process group for timeout kill
                close_fds=True,
            )
        except (FileNotFoundError, PermissionError, NotADirectoryError):
            raise CapabilityError(argv[0]) from None

        buffers: dict[str, list] = {"stdout": [], "stderr": []}
        truncated = {"stdout": False, "stderr": False}

        def drain(stream, key):
            kept = 0
            try:
                while True:
                    chunk = stream.read1(65536)
                    if not chunk:
                        break
                    if kept < self.max_output:
                        piece = chunk[: self.max_output - kept]
                        buffers[key].append(piece)
                        kept += len(piece)
                        if len(piece) < len(chunk):
                            truncated[key] = True
                    else:
                        truncated[key] = True
                    # Keep draining past the cap so the child never blocks
                    # on a full pipe.
            except (OSError, ValueError):
                pass
            finally:
                try:
                    stream.close()
                except Exception:
                    pass

        threads = [
            threading.Thread(target=drain, args=(proc.stdout, "stdout"), daemon=True),
            threading.Thread(target=drain, args=(proc.stderr, "stderr"), daemon=True),
        ]
        for thread in threads:
            thread.start()

        timed_out = False
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            self._kill_group(proc)

        for thread in threads:
            thread.join(timeout=_TERM_GRACE_SECONDS)

        return ExecResult(
            stdout=b"".join(buffers["stdout"]).decode("utf-8", errors="replace"),
            stderr=b"".join(buffers["stderr"]).decode("utf-8", errors="replace"),
            returncode=proc.returncode,
            duration=time.monotonic() - start,
            truncated=truncated["stdout"] or truncated["stderr"],
            timed_out=timed_out,
            argv=list(argv),
        )

    @staticmethod
    def _kill_group(proc) -> None:
        for sig in (signal.SIGTERM, signal.SIGKILL):
            try:
                os.killpg(os.getpgid(proc.pid), sig)
            except (ProcessLookupError, PermissionError, OSError):
                try:
                    proc.kill()
                except Exception:
                    pass
            try:
                proc.wait(timeout=_TERM_GRACE_SECONDS)
                return
            except subprocess.TimeoutExpired:
                continue
