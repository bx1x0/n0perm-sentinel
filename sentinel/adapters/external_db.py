"""External database adapters.

Host tools are scope-gated (``network=True``, ``target_param="target"``).
Direct database clients (redis-cli, mysql, psql, mongosh) expose only
allowlisted read-only commands/queries: the query text is chosen from a
fixed map, never supplied by the caller, so write/DDL statements cannot be
smuggled in. Credential parameters are passed in flag forms the base
adapter redacts from metadata (``--password``, ``--password=...``,
``--pass``). psql takes no password parameter at all (use ~/.pgpass).
Parsers never raise on garbage.
"""
from __future__ import annotations

import re

from sentinel.adapters.base import ExternalAdapter, get_int, get_str, safe_target
from sentinel.core.models import ParamSpec, Severity, ToolSpec

_MAX_FINDINGS = 300


def _host(params, name="target"):
    v = safe_target(get_str(params, name))
    if "/" in v or "://" in v:
        raise ValueError(f"{name} must be a host or IP: {v!r}")
    return v


def _port(params, default):
    raw = params.get("port")
    if raw in (None, "", 0):
        return default
    try:
        v = get_int(params, "port", default)
    except (TypeError, ValueError):
        raise ValueError("port must be an integer")
    if not (1 <= v <= 65535):
        raise ValueError(f"port out of range: {v}")
    return v


def _username(params, default=""):
    v = get_str(params, "username", default).strip() or default
    if v and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.\-]*", v):
        raise ValueError(f"username contains illegal characters: {v!r}")
    return v


def _secret(params, name="password"):
    v = get_str(params, name)
    if any(ord(c) < 32 for c in v):
        raise ValueError(f"{name} contains control characters")
    return v


def _ident(value, name):
    v = str(value).strip()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.\-]*", v or ""):
        raise ValueError(f"{name} contains illegal characters: {v!r}")
    return v


def _enum(params, name, default, allowed):
    v = get_str(params, name, default).strip().lower() or default
    if v not in allowed:
        raise ValueError(f"{name} must be one of {sorted(allowed)}: {v!r}")
    return v


def _lines(output):
    return str(output or "").splitlines()


def _cred_params(user_required=False):
    return [
        ParamSpec("target", required=True, description="Database host in scope"),
        ParamSpec("port", type="integer", description="Port override (optional)"),
        ParamSpec("username", required=user_required,
                  description="Database username"),
        ParamSpec("password", description="Database password (optional)"),
    ]


class NosqlmapAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="nosqlmap", category="database", kind="external",
        binary="nosqlmap",
        description="Test an in-scope web app / MongoDB endpoint for NoSQL "
                    "injection (fixed attack modes only).",
        network=True, target_param="target",
        params=[
            ParamSpec("target", required=True, description="Host in scope"),
            ParamSpec("port", type="integer", default=80,
                      description="Port (default 80)"),
            ParamSpec("uri", default="/", description="URI path to test"),
            ParamSpec("attack", default="1", enum=["1", "2"],
                      description="1 = web app injection, 2 = MongoDB direct"),
            ParamSpec("parameter", default="id",
                      description="Injection parameter name"),
        ])

    def build_argv(self, params):
        attack = _enum(params, "attack", "1", {"1", "2"})
        uri = get_str(params, "uri", "/").strip() or "/"
        if not uri.startswith("/") or any(c in uri for c in " \t;|&$`\\\"'<>"):
            raise ValueError(f"uri must be a plain path: {uri!r}")
        parameter = _ident(get_str(params, "parameter", "id") or "id",
                           "parameter")
        return ["nosqlmap", "--attack", attack,
                "--victim", _host(params),
                "--port", str(_port(params, 80)),
                "--uri", uri, "--httpMethod", "GET",
                "--injectionParameter", parameter]

    def parse(self, output, params):
        target = get_str(params, "target")
        findings = []
        try:
            for line in _lines(output):
                s = line.strip()
                if re.search(r"(?i)injection (successful|detected|found)|"
                             r"vulnerable|bypass(ed)? authentication", s):
                    findings.append(self.finding(
                        target, f"NoSQL injection signal: {s[:160]}",
                        Severity.HIGH, evidence=s[:500]))
                elif re.search(r"(?i)not vulnerable|no injection", s):
                    findings.append(self.finding(
                        target, "No NoSQL injection found", Severity.INFO,
                        evidence=s[:300]))
                elif re.search(r"(?i)mongodb version|database.*list", s) and len(s) > 8:
                    findings.append(self.finding(
                        target, f"NoSQLMap: {s[:160]}", Severity.INFO,
                        evidence=s[:400]))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


_ODAT_MODULES = {"sidguesser", "tnscmd"}
# Deliberately absent: passwordguesser, utlfile, dbms* (file/command exec).


class OdatAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="odat", category="database", kind="external", binary="odat",
        description="Probe an in-scope Oracle TNS listener (SID guessing / "
                    "tnscmd ping only; no credential or file modules).",
        network=True, target_param="target",
        params=[
            ParamSpec("target", required=True, description="Oracle host in scope"),
            ParamSpec("port", type="integer", default=1521,
                      description="TNS port (default 1521)"),
            ParamSpec("module", default="sidguesser",
                      enum=sorted(_ODAT_MODULES),
                      description="Read-only ODAT module"),
        ])

    def build_argv(self, params):
        module = get_str(params, "module", "sidguesser").strip().lower() \
            or "sidguesser"
        if module not in _ODAT_MODULES:
            raise ValueError(f"odat module not in allowlist: {module!r}")
        return ["odat", module, "-s", _host(params),
                "-p", str(_port(params, 1521))]

    def parse(self, output, params):
        target = get_str(params, "target")
        findings = []
        try:
            for line in _lines(output):
                s = line.strip()
                m = re.search(r"(?i)\bSID\b.{0,30}?(found|valid|:)\s*[:=]?\s*"
                              r"([A-Za-z0-9_.\-]+)", s)
                if m and "not" not in s.lower():
                    findings.append(self.finding(
                        target, f"Oracle SID found: {m.group(2)}",
                        Severity.MEDIUM, evidence=s[:500]))
                    continue
                if re.search(r"(?i)tns.*(version|listener)|oracle.*version", s) \
                        and len(s) > 8:
                    findings.append(self.finding(
                        target, f"ODAT: {s[:160]}", Severity.INFO,
                        evidence=s[:400]))
                elif re.search(r"(?i)no sid|not found|connection refused", s):
                    findings.append(self.finding(
                        target, f"ODAT: {s[:160]}", Severity.INFO,
                        evidence=s[:300]))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


_REDIS_COMMANDS = {"ping", "info", "config-get"}
_REDIS_CONFIG_KEYS = {"maxmemory", "maxmemory-policy", "appendonly",
                      "protected-mode", "requirepass", "port", "bind",
                      "databases", "timeout"}


class RedisCliAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="redis-cli", category="database", kind="external",
        binary="redis-cli",
        description="Read-only Redis checks on an in-scope host "
                    "(PING / INFO / CONFIG GET of allowlisted keys only).",
        network=True, target_param="target",
        params=_cred_params() + [
            ParamSpec("command", default="info", enum=sorted(_REDIS_COMMANDS),
                      description="ping, info or config-get"),
            ParamSpec("config_key", default="protected-mode",
                      enum=sorted(_REDIS_CONFIG_KEYS),
                      description="Key for config-get"),
        ])

    def build_argv(self, params):
        command = get_str(params, "command", "info").strip().lower() or "info"
        if command not in _REDIS_COMMANDS:
            raise ValueError(
                f"redis command not in read-only allowlist: {command!r}")
        argv = ["redis-cli", "-h", _host(params),
                "-p", str(_port(params, 6379)), "--no-auth-warning"]
        username = _username(params)
        if username:
            argv += ["--user", username]
        password = _secret(params)
        if password:
            argv += ["--pass", password]  # redacted in metadata by base
        if command == "ping":
            argv.append("PING")
        elif command == "info":
            argv.append("INFO")
        else:
            key = get_str(params, "config_key", "protected-mode") \
                .strip().lower() or "protected-mode"
            if key not in _REDIS_CONFIG_KEYS:
                raise ValueError(f"config_key not in allowlist: {key!r}")
            argv += ["CONFIG", "GET", key]
        return argv

    def parse(self, output, params):
        target = get_str(params, "target")
        findings = []
        try:
            fields = {}
            for line in _lines(output):
                s = line.strip()
                if s == "PONG":
                    findings.append(self.finding(
                        target, "Redis responded to PING (reachable)",
                        Severity.INFO, evidence="PONG"))
                    continue
                if re.search(r"NOAUTH|WRONGPASS|Authentication required", s):
                    findings.append(self.finding(
                        target, "Redis requires authentication",
                        Severity.INFO, evidence=s[:300]))
                    continue
                if ":" in s and not s.startswith("#"):
                    key, _, value = s.partition(":")
                    fields[key.strip()] = value.strip()
            for key in ("redis_version", "os", "tcp_port", "connected_clients",
                        "used_memory_human", "role", "config_file"):
                if key in fields:
                    findings.append(self.finding(
                        target, f"Redis {key}: {fields[key]}", Severity.INFO,
                        evidence=f"{key}:{fields[key]}"))
            if fields.get("protected-mode") == "no":
                findings.append(self.finding(
                    target, "Redis protected-mode is disabled",
                    Severity.MEDIUM, evidence="protected-mode:no"))
            if fields.get("requirepass") == "":
                findings.append(self.finding(
                    target, "Redis has no password set (requirepass empty)",
                    Severity.HIGH, evidence="requirepass:"))
            elif fields.get("requirepass"):
                findings.append(self.finding(
                    target, "Redis password is set", Severity.INFO,
                    evidence="requirepass:***"))
            # CONFIG GET plain reply: key line then value line.
            plain = [ln.strip() for ln in _lines(output) if ln.strip()]
            if len(plain) == 2 and plain[0] in _REDIS_CONFIG_KEYS and not fields:
                findings.append(self.finding(
                    target, f"Redis config {plain[0]}: {plain[1]}",
                    Severity.MEDIUM if plain[0] == "protected-mode"
                    and plain[1] == "no" else Severity.INFO,
                    evidence=f"{plain[0]}={plain[1]}"))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


_MYSQL_QUERIES = {
    "version": "SELECT VERSION()",
    "databases": "SHOW DATABASES",
    "tables": "SHOW TABLES",
    "grants": "SHOW GRANTS",
    "variables": "SHOW VARIABLES LIKE 'version%'",
    "users": "SELECT user, host FROM mysql.user",
    "processlist": "SHOW PROCESSLIST",
}


class MysqlAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="mysql", category="database", kind="external", binary="mysql",
        description="Read-only MySQL/MariaDB queries on an in-scope host "
                    "(fixed query allowlist; caller SQL is never accepted).",
        network=True, target_param="target",
        params=_cred_params(user_required=True) + [
            ParamSpec("database", description="Database to select (optional)"),
            ParamSpec("query", default="version",
                      enum=sorted(_MYSQL_QUERIES),
                      description="Allowlisted read-only query"),
        ])

    def build_argv(self, params):
        query = get_str(params, "query", "version").strip().lower() or "version"
        if query not in _MYSQL_QUERIES:
            raise ValueError(f"mysql query not in read-only allowlist: {query!r}")
        username = _username(params)
        if not username:
            raise ValueError("username is required")
        argv = ["mysql", "-h", _host(params),
                f"--port={_port(params, 3306)}", "-u", username]
        password = _secret(params)
        if password:
            argv.append(f"--password={password}")  # redacted by base
        database = get_str(params, "database").strip()
        if database:
            argv.append(_ident(database, "database"))
        argv += ["--batch", "--skip-column-names", "-e", _MYSQL_QUERIES[query]]
        return argv

    def parse(self, output, params):
        target = get_str(params, "target")
        query = get_str(params, "query", "version") or "version"
        findings = []
        try:
            for line in _lines(output):
                s = line.strip()
                if not s:
                    continue
                if re.search(r"ERROR \d+", s):
                    findings.append(self.finding(
                        target, f"MySQL error: {s[:160]}", Severity.LOW,
                        evidence=s[:400]))
                    continue
                sev = Severity.MEDIUM if "ALL PRIVILEGES" in s.upper() \
                    or "GRANT ALL" in s.upper() else Severity.INFO
                findings.append(self.finding(
                    target, f"MySQL {query}: {s[:160]}", sev,
                    evidence=s[:500]))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


_PSQL_QUERIES = {
    "version": "SELECT version()",
    "databases": "SELECT datname FROM pg_database WHERE datistemplate = false",
    "tables": "SELECT tablename FROM pg_tables WHERE schemaname = 'public'",
    "settings": "SELECT name, setting FROM pg_settings WHERE name IN "
                "('server_version', 'ssl', 'password_encryption', 'port')",
    "roles": "SELECT rolname, rolsuper, rolcanlogin FROM pg_roles",
    "activity": "SELECT pid, usename, state FROM pg_stat_activity",
}


class PsqlAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="psql", category="database", kind="external", binary="psql",
        description="Read-only PostgreSQL queries on an in-scope host "
                    "(fixed query allowlist; credentials via ~/.pgpass, "
                    "never argv).",
        network=True, target_param="target",
        params=[
            ParamSpec("target", required=True, description="PostgreSQL host in scope"),
            ParamSpec("port", type="integer", description="Port override (optional)"),
            ParamSpec("username", required=True, description="Database username"),
            ParamSpec("database", default="postgres",
                      description="Database to connect to"),
            ParamSpec("query", default="version", enum=sorted(_PSQL_QUERIES),
                      description="Allowlisted read-only query"),
        ])

    def build_argv(self, params):
        query = get_str(params, "query", "version").strip().lower() or "version"
        if query not in _PSQL_QUERIES:
            raise ValueError(f"psql query not in read-only allowlist: {query!r}")
        username = _username(params)
        if not username:
            raise ValueError("username is required")
        database = _ident(get_str(params, "database", "postgres")
                          or "postgres", "database")
        return ["psql", "-h", _host(params), "-p", str(_port(params, 5432)),
                "-U", username, "-d", database, "-t", "-A",
                "-v", "ON_ERROR_STOP=1",
                f"--command={_PSQL_QUERIES[query]}"]

    def parse(self, output, params):
        target = get_str(params, "target")
        query = get_str(params, "query", "version") or "version"
        findings = []
        try:
            for line in _lines(output):
                s = line.strip()
                if not s:
                    continue
                if re.search(r"(?i)^psql: error|FATAL:|password authentication", s):
                    findings.append(self.finding(
                        target, f"PostgreSQL error: {s[:160]}", Severity.LOW,
                        evidence=s[:400]))
                    continue
                sev = Severity.MEDIUM if re.search(r"\|t\|t$|\|t$", s) \
                    and query == "roles" else Severity.INFO
                findings.append(self.finding(
                    target, f"PostgreSQL {query}: {s[:160]}", sev,
                    evidence=s[:500]))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


_MONGOSH_EVALS = {
    "ping": "JSON.stringify(db.runCommand({ping: 1}))",
    "version": "db.version()",
    "databases": "JSON.stringify(db.adminCommand('listDatabases')"
                 ".databases.map(d => d.name))",
    "collections": "JSON.stringify(db.getCollectionNames())",
    "server-status": "JSON.stringify({version: db.serverStatus().version, "
                     "uptime: db.serverStatus().uptime, "
                     "connections: db.serverStatus().connections.current})",
    "users": "JSON.stringify(db.getUsers().map(u => u.user))",
}


class MongoshAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="mongosh", category="database", kind="external", binary="mongosh",
        description="Read-only MongoDB checks on an in-scope host (fixed "
                    "eval allowlist; caller JavaScript is never accepted).",
        network=True, target_param="target",
        params=_cred_params() + [
            ParamSpec("database", default="admin",
                      description="Database to connect to"),
            ParamSpec("query", default="ping", enum=sorted(_MONGOSH_EVALS),
                      description="Allowlisted read-only query"),
        ])

    def build_argv(self, params):
        query = get_str(params, "query", "ping").strip().lower() or "ping"
        if query not in _MONGOSH_EVALS:
            raise ValueError(f"mongosh query not in read-only allowlist: {query!r}")
        database = _ident(get_str(params, "database", "admin") or "admin",
                          "database")
        argv = ["mongosh", "--host", _host(params),
                "--port", str(_port(params, 27017)), "--quiet"]
        username = _username(params)
        password = _secret(params)
        if username:
            argv += ["--username", username,
                     "--authenticationDatabase", "admin"]
        if password:
            argv += ["--password", password]  # redacted in metadata by base
        argv += [database, "--eval", _MONGOSH_EVALS[query]]
        return argv

    def parse(self, output, params):
        target = get_str(params, "target")
        query = get_str(params, "query", "ping") or "ping"
        findings = []
        try:
            for line in _lines(output):
                s = line.strip()
                if not s:
                    continue
                if re.search(r"(?i)MongoServerError|authentication failed|"
                             r"not authorized", s):
                    findings.append(self.finding(
                        target, f"MongoDB error: {s[:160]}", Severity.LOW,
                        evidence=s[:400]))
                    continue
                if '"ok":1' in s.replace(" ", "") or s == "1":
                    findings.append(self.finding(
                        target, "MongoDB ping ok (reachable)", Severity.INFO,
                        evidence=s[:300]))
                    continue
                findings.append(self.finding(
                    target, f"MongoDB {query}: {s[:160]}", Severity.INFO,
                    evidence=s[:500]))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


DB_ADAPTER_CLASSES = [
    NosqlmapAdapter, OdatAdapter, RedisCliAdapter, MysqlAdapter,
    PsqlAdapter, MongoshAdapter,
]
