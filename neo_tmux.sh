#!/usr/bin/env bash
# Launch NEO Symbiotic Single-Prompt SSH inside a persistent tmux session.
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SESSION_NAME="${NEO_TMUX_SESSION:-neo}"
TARGET_DEVICE="${NEO_TARGET_DEVICE:-fw-hq}"

if tmux has-session -t "$SESSION_NAME" 2>/dev/null; then
    exec tmux attach-session -t "$SESSION_NAME"
fi

PY_BIN="python3"
for cand in \
    "${VIRTUAL_ENV:-}/bin/python" \
    "${REPO_DIR}/.venv-wsl/bin/python" \
    "${REPO_DIR}/.venv-linux/bin/python" \
    "${REPO_DIR}/.venv/bin/python" \
    "${REPO_DIR}/venv/bin/python"; do
    if [[ -n "$cand" && -x "$cand" ]]; then
        PY_BIN="$cand"
        break
    fi
done

printf -v CMD_Q '%q ' "$PY_BIN" "neo_cli.py" "--ssh" "$TARGET_DEVICE"
WRAP_CMD="${CMD_Q}; rc=\$?; if [ \$rc -ne 0 ]; then printf '\n[neo exited with status %s; press Enter to close] ' \"\$rc\"; read -r _; fi"

tmux new-session -d -s "$SESSION_NAME" -c "$REPO_DIR" "bash -lc $(printf '%q' "$WRAP_CMD")"
tmux set-option -t "$SESSION_NAME" mouse on >/dev/null 2>&1 || true
tmux set-option -t "$SESSION_NAME" history-limit 50000 >/dev/null 2>&1 || true

exec tmux attach-session -t "$SESSION_NAME"
