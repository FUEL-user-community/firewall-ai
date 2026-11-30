# Neo Node

**Zero-port, read-only PAN-OS XML-API & OpenSSH PTY diagnostic console powered by Gemini (`google-genai`).**

Neo Node runs an out-of-band PAN-OS diagnostic loop inside a single local terminal process (`neo_cli.py`) or persistent `tmux` wrapper (`neo_tmux.sh`) with zero listening network ports:

```text
Operator Input (-q / REPL / --ssh @, + @, | @ / bash neo_tmux.sh)
  -> CoreBrain (Gemini v2 native thinking + 3-section SHA-256 prompts.yaml + <peripheral_device_state> + 10-turn memory)
  -> ToolKeeper (68 flat read-only tools: 15 native + 53 YAML) -> ToolExecutor (CircuitBreaker, PolicyEngine, TOOL_SCHEMAS, 32k-char cap, Scrubber)
  -> PanOSClient (leaf SHA-256 TLS pin + normalize_panos_op_cli + XML-API op/log/report/config + 6-stage SP3 test_packet_walk + t1-t0 get_counter_delta)
  -> ToxicXmlSanitizer (XML -> attribute-preserving YAML) + ANSI Receipt Tree (inline hints + token/duration footer) + less -RFX Pager
```

## Quick Start

Requires Python `3.10+`, a PAN-OS firewall (`10.x`–`11.x`) reachable over HTTPS (and SSH for `--ssh`, which requires Linux/macOS/WSL POSIX `pty`), and a Gemini API key.

```bash
python -m venv venv
source venv/bin/activate      # Windows: venv\Scripts\Activate.ps1
pip install -e ".[dev]"
cp .env.example .env
```

Configure `.env` (and optionally `config/devices.yaml`):

```env
GEMINI_API_KEY=your-gemini-api-key
PANOS_HOSTNAME=192.168.1.254
PANOS_API_KEY=your-panos-api-key
# PANOS_VERIFY_SSL=false      # Lab self-signed certs (prefer ssl_fingerprint in config/devices.yaml)
```

Verify configuration and run:

```bash
python neo_cli.py --init          # Guided first-run .env setup + preflight check
python neo_cli.py --check
python neo_cli.py --models        # List valid Gemini model IDs for your API key
python neo_cli.py -q "check management permitted-ip and zero-hit security rules"
python neo_cli.py                 # Standalone XML-API REPL (Windows / Linux / macOS; add --quiet or --thinking)
python3 neo_cli.py --ssh fw-hq    # Symbiotic OpenSSH PTY + inline @ diagnostics (POSIX; --device alias optional)
bash neo_tmux.sh                    # Persistent tmux session wrapping --ssh (POSIX)
```

Local development checks:

```bash
ruff check .
pytest -q
```

## Commands

Inside the standalone REPL use `/cmd` (or `/?` / `/` menu); inside `--ssh` use `@ <question>` at column `0` of an idle `>` or `#` prompt (type `@` + Enter or `@?` for quick menu; supports multi-vsys/HA prompts such as `user@fw(active)(vsys1)>`):

| Command | Mode | Effect |
| :--- | :--- | :--- |
| `-q "<query>"` / REPL / `@ <question>` | Gemini | Run read-only XML-API / SP3 diagnostics (`deep <q>` / `quick <q>` control thinking; attaches scrubbed SSH scrollback in `--ssh`) |
| `<ssh_cmd> + @ <question>` | `--ssh` | Run native SSH command and Gemini XML-API query concurrently (auto-attaches 6-stage SP3 `test_packet_walk` on `test *-policy-match`) |
| `<ssh_cmd> \| @ [question]` | `--ssh` | Run native SSH command first and pipe scrubbed output into Gemini (empty query auto-analyzes; includes SP3 overlay) |
| `@profile` / `/profile` | Local (`$0.00`) | Capture lean device profile (EoL status, HA state, Panorama, candidate diffs, licenses) |
| `@walk <src> <dst> [tcp/443]` / `/walk` | Local (`$0.00`) | Run deterministic 6-stage SP3 packet walk (`->`/`to`, `53/udp`, `icmp`, or `port proto`) |
| `@macro [prefix\|list]` / `/macro` | Local (`$0.00`) | Run a read-only command bundle from `config/commands.yaml` (supports unique prefix & POSIX `Tab` completion) |
| `@diff` / `/diff` | Local (`$0.00`) | List uncommitted candidate config changes |
| `@delta [aspect] [sec]` / `/delta` | Local (`$0.00`) | Measure cumulative `t1 - t0` `dp0` global counter deltas in Python (does not mutate shared `delta yes` state) |
| `@status` / `/status` | Local (`$0.00`) | Print active target, TLS mode, `READ_ONLY` guard, mounted tool count, model/thinking effort, & memory |
| `@export [file.md]` / `/export` | Local | Save the last report and receipt table as scrubbed Markdown |
| `@why` / `/why` | Local | Print the model's native reasoning trace from the last turn |
| `@inspect <N\|all>` / `/inspect` | Local | Inspect sanitized args & output for Step `N` or `all` steps (`raw` alias supported) |
| `@trace [on\|off]` / `/trace` | Local | Toggle compact inline tool-output previews directly below receipt lines (`--show-tools`) |
| `@mem` / `/mem` | Local | Inspect the 10-turn rolling session memory |
| `@reset` / `/reset` | Local | Clear rolling session memory and `<peripheral_device_state>` |
| `@?` / `@help` / `/?` / `/help` | Local | Show grouped quick reference (`/exit` or `/quit` exits the standalone REPL) |

## Safety Model & Boundaries

* **Unconditionally Read-Only CLI & XML-API Surface:** `CommandFilter` allows only `show`, bounded `test` simulation/URL queries, `find command`, bounded `ping` (`count 1..20`, `size 1..1500`), bounded `traceroute`, `show config list changes`, and read-only `request license info` / `request system info`, while XML-API `type=log` and `type=report` queries run through `core/panos/logs.py`. Full `show config running`/`candidate` dumps, `show system state`, `debug`, `set`, `delete`, `clear`, `test authentication`, `test vpn ike-sa`/`ipsec-sa`, and shell chaining (`; & \` $`) are blocked, and `PolicyEngine` enforces `READ_ONLY` regardless of `POLICY_MODE`.
* **Allowlisted Config XPaths:** `get_live_config` enforces `SAFE_XPATH_PREFIXES`, rejects `mgt-config`, `users`, keys/hashes, certificates, `..` traversal, `::` axes, and `|` unions, and deterministically attaches sibling `default-security-rules` and MGT/dataplane shared-L2 subnet warnings.
* **Sealed Runtime Credentials & Scrubbing:** Secrets load from `.env`, tighten permissions to `0o600` on POSIX, and pop from `os.environ` (including `SCRUBBER_SEED`/`SANITIZER_SEED`) into `_SEALED_VAULT` before spawning OpenSSH (`ForwardAgent=no`, `ClearAllForwardings=yes`, `PermitLocalCommand=no`, `ServerAliveInterval=30`, `--` target guard). `core/safety/scrubber.py` redacts raw/reversed/base64/hex/URL credential variants and complete PEM blocks, while `sanitize_ssh_capture()` in `core/cli/parsers.py` also strips truncated PEM blocks from SSH scrollback.
* **Bounded Execution:** Unfiltered or broad-filter `show session all` / `show session analytics` probes `show session info` first and requires interactive `[y/N]` terminal approval above `2,000` active sessions (fail-closed in non-TTY runs). Tool outputs truncate at `32,768` chars (`NEO_MAX_TOOL_OUTPUT_CHARS`), and `CircuitBreaker` halts runaway step counts (`40`, `NEO_MAX_STEPS`), turn loops (`30`, `NEO_MAX_TURNS`), consecutive failure spirals, or repeat/oscillation loops.
* **PAN-OS Least-Privilege Role:** Bind the API admin account to PAN-OS built-in `devicereader` (`config/panos_admin_roles.xml` also defines `neo-ops-readonly` for operational/log-only keys).
* **Explicit Scope Boundaries:** Never mutates or commits firewall configuration; exposes zero listening network ports; `--ssh` PTY requires POSIX (`linux`/`macOS`/`WSL`); `scrub()` redacts credentials and HMAC-masks serials while intentionally preserving IPs, hostnames, usernames, and URLs needed for troubleshooting.

## Repository Layout

| Path | Responsibility |
| :--- | :--- |
| `neo_cli.py`, `neo_tmux.sh`, `core/cli/` | CLI entrypoint (`neo` / `neo_cli.py`: `-q`, `--init`, `--check`, `--models`, `--quiet`, `--thinking`, REPL, POSIX `--ssh` PTY, `tmux` launcher), ANSI/VT100/SP3 parsers, PTY drain, meta-commands, pager |
| `core/brain.py`, `core/pipeline/` | Gemini v2 loop (`CoreBrain`, `genai_compat.py`), `<peripheral_device_state>`, `ToolKeeper` (`68` tools: `15` native including `get_counter_delta` + `53` YAML), `ToolExecutor` (`32k-char` cap), Pydantic `tool_schemas.py`, `outcomes.py`, `prompt_assembler.py`, `model_config.py`, `synthesizer.py` |
| `core/panos/` | `client.py` (TLS leaf pinning, CLI normalizer, XML error parser, pool), `ops.py` (op CLI, 6-stage SP3 `test_packet_walk`, `get_counter_delta`), `logs.py`, `config.py`, `posture.py` |
| `core/safety/` | `command_filter.py`, `policy_engine.py`, `hitl.py`, `circuit_breaker.py`, `scrubber.py` |
| `core/integrations/`, `core/utils/` | `secrets.py` (`.env` loader + `_SEALED_VAULT`), `xml_to_yaml.py` (`ToxicXmlSanitizer`) |
| `config/` | `prompts.yaml` (3-section SHA-256 pinned), `commands.yaml` (`53` read-only CLI tools/macros), `devices.yaml`, `panos_admin_roles.xml` |
| `tests/` | Offline invariant suite (`test_safety_invariants.py`, `test_panos_and_pipeline.py`, `test_cli_and_ssh.py`) |

## License

MIT License. See [LICENSE](LICENSE).
