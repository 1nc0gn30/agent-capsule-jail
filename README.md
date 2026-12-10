<div align="center">

# Agent Capsule Jail

Ephemeral bubblewrap namespace sandbox, quota enforcer, secret scrubber, and SHA-256 receipt enclave for AI agents.

[![version](https://img.shields.io/badge/version-2.8.0-blue?style=flat-square)](https://github.com/1nc0gn30/agent-capsule-jail)
[![license](https://img.shields.io/badge/license-MIT-green?style=flat-square)](LICENSE)
[![python](https://img.shields.io/badge/python-3.10+-yellow?style=flat-square)](pyproject.toml)
[![deps](https://img.shields.io/badge/deps-0%20stdlib-lightgrey?style=flat-square)](src/agent_capsule_jail/capsule.py)

![Agent Capsule Jail hero banner](assets/hero-banner.svg)

[Repository](https://github.com/1nc0gn30/agent-capsule-jail) · [Zoth Studio route](https://zoth.nullai.tech/tools/agent-capsule-jail) · Default endpoint `http://127.0.0.1:8105`

</div>

| | |
| :--- | :--- |
| Runtime | `v2.8.0` · Python 3.10+ standard library only, zero dependencies |
| Loopback enclave | `http://127.0.0.1:8105` · per-user `0600` token at `~/.config/agent-capsule-jail/token` |

## 30-Second Quickstart

```bash
git clone https://github.com/1nc0gn30/agent-capsule-jail.git
cd agent-capsule-jail
python3 -m pip install -e .

# Start the authenticated loopback server and web UI on 127.0.0.1:8105
python3 server.py --port 8105
```

Open `http://127.0.0.1:8105` in a browser. The same-origin page injects the local session token into `<meta name="capsule-token">` with no CORS reflection. Print the token for API clients with `agent-capsule-jail token` and send it as `X-Capsule-Token` or `Authorization: Bearer <token>`.

```mermaid
flowchart TD
    A["Client: CLI / Studio / MCP"] -->|"POST /api/exec + X-Capsule-Token<br/>or stdio MCP"| B["CapsuleRunner<br/>src/agent_capsule_jail/capsule.py"]
    B --> C["Input validation + policy gates<br/>CAPSULE_ALLOW_NETWORK, secret patterns"]
    C --> D["Scratch workspace + pre-run SHA-256 snapshot"]
    D --> E["bwrap jail --unshare-all --cap-drop ALL<br/>+ cgroup TasksMax / rlimit quotas"]
    E --> F["os.wait4 per-run rusage + fs_diff + receipt_sha256"]
    F --> G["Flight Recorder :8104 + /api/capsules"]
```

## What It Does & How It Works

- **Linux namespace jail (`bubblewrap`)**: runs untrusted commands and Python scripts under `bwrap --ro-bind / / --dev /dev --proc /proc --tmpfs /tmp --tmpfs /home --tmpfs /root --tmpfs /run --bind <scratch> <scratch> --chdir <scratch> --unshare-all --as-pid-1 --die-with-parent --new-session --cap-drop ALL`. Refuses execution when `bwrap` is absent unless `CAPSULE_ALLOW_UNSANDBOXED=1` is set by the host operator.
- **Per-capsule resource quotas**: wall/CPU timeouts (`timeout_sec`, `0.5–60s`), memory ceilings (`memory_mb`, `32–4096 MB`, classifying `MemoryError`/OOM as `oom_killed`), process limits (`max_procs`, `1–512`, via `systemd-run --user --scope -p TasksMax=` when user cgroup v2 is available, falling back to `prlimit --nproc`), and file write caps (`max_file_size_mb`, `1–1024 MB`). CPU and peak RSS per capsule come from `os.wait4()`, never cumulative server totals.
- **Environment sanitization and network gating**: strips sensitive host variables (`*_KEY`, `*_TOKEN`, `*_SECRET`, `*_PASSWORD`, SSH/GPG sockets) even when listed in `allowed_env` (bypass requires host `CAPSULE_FORCE_SENSITIVE_ENV=1`) and passes a clean system `PATH`. Network namespaces stay unshared by default; `allow_network: true` returns HTTP `403` unless the daemon runs with `CAPSULE_ALLOW_NETWORK=1`.
- **Authenticated loopback HTTP API (`127.0.0.1:8105`)**: per-user `0600` token (`~/.config/agent-capsule-jail/token`) required on `POST /api/exec` via `Authorization: Bearer <token>` or `X-Capsule-Token`. Strict `Host` validation, strict local `Origin` allowlist with `Vary: Origin`, `403` on foreign `OPTIONS`/`POST`, no CORS headers on `GET /`, and `Path.is_relative_to()` static containment.
- **SHA-256 forensic receipts and filesystem diffs**: hashes the ephemeral scratch workspace before and after execution to record created/modified/deleted file deltas and a deterministic `receipt_sha256` over `{capsule_id, command, exit_code, stdout, stderr, fs_diff}`. Optional commits require an explicit destination inside `CAPSULE_COMMIT_ROOTS`.
- **Dual-theme and embeddable UI**: Obsidian Dark and Editorial Ivory Light themes (`?theme=light|dark`, `prefers-color-scheme`, manual toggle) plus `?embed=1` mode for Zoth Studio v2 iframe integration. Live daemon errors (`401`/`403`/`400`) render as `ERROR` states with no simulated fallback on live errors.

## CLI, MCP, and REST Reference

`agent-capsule-jail` (aliased as `agent-capsule`) ships on `PATH`; the TUI ships as `agent-capsule-jail-tui` (see `bin/`).

| Command | Description |
| :--- | :--- |
| `agent-capsule-jail --status` / `--json` | Live daemon health and stats; exit `3` when offline |
| `agent-capsule-jail status --port 8105 --json` | Same status query against an explicit port |
| `agent-capsule-jail token` | Print the per-user exec token (`X-Capsule-Token`) |
| `agent-capsule-jail exec --timeout 10 --memory 256 --max-procs 32 --json -- python3 -c "print(2 ** 32)"` | Run a command in a `bwrap` capsule with quotas |
| `agent-capsule-jail exec --script path/to/script.py --max-procs 16 --max-fsize 10` | Run a Python script in an ephemeral scratch workspace |
| `agent-capsule-jail serve --host 127.0.0.1 --port 8105` | Start the REST API and web cockpit |
| `agent-capsule-jail mcp` | Run the stdio Model Context Protocol server over JSON-RPC 2.0 |
| `agent-capsule-jail test` | Run the pytest suite |
| `agent-capsule-jail-tui --once` / `--json` | Live terminal telemetry dashboard, one frame or JSON snapshot |

### MCP Tools (`agent-capsule-jail mcp`, Model Context Protocol)

| Tool | Inputs | Output Fields |
| :--- | :--- | :--- |
| `capsule_jail_exec` | `command` or `script`, `timeout_sec`, `memory_mb`, `max_procs`, `max_file_size_mb`, `allowed_env`, `initial_files`, `allow_network` | `capsule_id`, `status`, `exit_code`, `stdout`, `stderr`, `duration_ms`, `cpu_time_user_s`, `cpu_time_sys_s`, `max_rss_kb`, `timed_out`, `memory_exceeded`, `fs_diff`, `sandbox_mode`, `pids_enforcement`, `receipt_sha256`, `flight_recorder_dispatched` |
| `capsule_jail_status` | *(none)* | `version`, `sandbox_mode`, `pids_enforcement`, `allow_network_enabled`, `daemon_online`, `stats` |

### REST API (`127.0.0.1:8105`)

| Method | Endpoint | Auth / Policy | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/` | Same-origin only (no CORS headers) | Dual-theme workbench (`?theme=light\|dark`, `?embed=1`) |
| `GET` | `/health`, `/api/health` | Local allowlist + `Host` check | Daemon status, `version` (`2.8.0`), `sandbox` (`bwrap`), `pids_enforcement`, token requirement |
| `GET` | `/api/stats` | Local allowlist + `Host` check | Total capsules, successes, timeouts, OOM kills, CPU ms, Flight Recorder dispatch count |
| `GET` | `/api/capsules?limit=50` | `limit` validated `1..200` | Recent capsule records, diffs, and SHA-256 receipts |
| `POST` | `/api/exec` | `X-Capsule-Token` / `Bearer` + strict `Origin`/`Host` | Execute a command or script in an ephemeral `bwrap` capsule |

## Testing and Verification

```bash
PYTHONPATH=src python3 -m pytest -q tests
agent-capsule-jail --version
agent-capsule-jail --status
agent-capsule-jail-tui --json
```

<details>
<summary>Repository tree</summary>

```text
agent-capsule-jail/
├── server.py                        # root launcher (default 127.0.0.1:8105)
├── bin/
│   ├── agent-capsule               # CLI entry (also agent-capsule-jail)
│   └── agent-capsule-jail-tui      # live terminal telemetry dashboard
├── src/agent_capsule_jail/
│   ├── capsule.py                 # CapsuleRunner, quotas, receipts
│   ├── cli.py                     # exec / serve / status / token / mcp / test
│   ├── server.py                  # loopback HTTP API + static host
│   ├── mcp_server.py              # stdio MCP server (2 tools)
│   └── telemetry.py               # stats + Flight Recorder dispatch
├── public/index.html                # dual-theme workbench (?theme=, ?embed=1)
├── assets/hero-banner.svg           # hero banner
├── public/assets/banner.png         # social/OG banner
├── tests/                           # pytest suite (pytest -q tests)
├── prompts/motion_graphics_showreel.md
├── electron/main.cjs
└── scripts/verify_ui.py
```

</details>

## Support and License

Free and open-source under the [MIT License](LICENSE).

- Optional support (Stripe): [Buy Us a Coffee](https://buy.stripe.com/3cIfZg27PdKo2D64Ocfw40X)
- Optional support (Solana): `GG2eQbVh8ut1BK6j1A2tz7pSySdLpD38BgyEhGcxdXoK` (`solana:GG2eQbVh8ut1BK6j1A2tz7pSySdLpD38BgyEhGcxdXoK`)
- Engineered by **Neal Frazier Tech (@1nc0gn30)** • **NullAI Platform** ([repository](https://github.com/1nc0gn30/agent-capsule-jail) · [https://nullai.tech](https://nullai.tech))
