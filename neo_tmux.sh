#!/usr/bin/env bash
# Launch NEO Symbiotic Single-Prompt SSH inside a persistent tmux session.
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SESSION_NAME="${NEO_TMUX_SESSION:-neo}"
TARGET_DEVICE="${NEO_TARGET_DEVICE:-fw-hq}"

if tmux has-session -t "$SESSION_NAME" 2>/dev/null; then
    exec tmux attach-session -t "$SESSION_NAME"
fi

tmux new-session -d -s "$SESSION_NAME" -c "$REPO_DIR" "python3 neo_cli.py --ssh ${TARGET_DEVICE}"
tmux set-option -t "$SESSION_NAME" mouse on >/dev/null 2>&1 || true
tmux set-option -t "$SESSION_NAME" history-limit 50000 >/dev/null 2>&1 || true

exec tmux attach-session -t "$SESSION_NAME"
