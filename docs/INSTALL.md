# Installation

Python 3.11+. Runtime dependencies: **none** (stdlib only).

```bash
git clone <your-repo-url> n0perm-sentinel
cd n0perm-sentinel
pip install .                 # provides the `sentinel` command
sentinel list-tools
sentinel health               # which external tools are present/missing
```

Without installing: `python3 -m sentinel.cli list-tools` from the repo root.

External tools (nmap, nuclei, semgrep, Impacket, …) are optional,
capability-detected at runtime, and never required for the 50 built-in
tools. On Kali most adapters light up immediately; install individual
tools with your package manager as needed and re-run `sentinel health`.

Development: `python3 -m venv .venv && .venv/bin/pip install pytest coverage`
