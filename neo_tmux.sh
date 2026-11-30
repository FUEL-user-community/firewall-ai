#!/usr/bin/env bash
# Launch NEO Symbiotic Single-Prompt SSH inside a persistent tmux session.
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SESSION_NAME="${NEO_TMUX_SESSION:-neo}"
TARGET_DEVICE="${NEO_TARGET_DEVICE:-fw-hq}"

if tmux has-session -t "=$SESSION_NAME" 2>/dev/null; then
    if [[ -n "${TMUX:-}" ]]; then
        exec tmux switch-client -t "=$SESSION_NAME"
    fi
    exec tmux attach-session -t "=$SESSION_NAME"
fi

PY_BIN="python3"
for cand in \
    "${VIRTUAL_ENV:+${VIRTUAL_ENV}/bin/python}" \
    "${REPO_DIR}/.venv-wsl/bin/python" \
    "${REPO_DIR}/.venv-linux/bin/python" \
    "${REPO_DIR}/.venv/bin/python" \
    "${REPO_DIR}/venv/bin/python"; do
    if [[ -n "$cand" && -x "$cand" ]]; then
        PY_BIN="$cand"
        break
    fi
done

INIT_COLS="$(tput cols 2>/dev/null || echo 120)"
INIT_ROWS="$(tput lines 2>/dev/null || echo 40)"
WRAP_SH='PY_BIN="$1"; shift; "$PY_BIN" "$@"; rc=$?; if [ $rc -ne 0 ]; then printf "\n[neo exited with status %s; press Enter to close] " "$rc"; read -r _; fi'
PLACEHOLDER_WIN="$(tmux new-session -d -x "$INIT_COLS" -y "$INIT_ROWS" -P -F '#{window_id}' -s "$SESSION_NAME" -c "$REPO_DIR" "sleep 2")"
tmux set-option -t "=$SESSION_NAME" mouse on >/dev/null 2>&1 || true
tmux set-option -t "=$SESSION_NAME" history-limit 50000 >/dev/null 2>&1 || true
tmux new-window -t "=$SESSION_NAME:" -c "$REPO_DIR" -- bash -lc "$WRAP_SH" _ "$PY_BIN" "neo_cli.py" "--ssh" "$TARGET_DEVICE"
tmux kill-window -t "$PLACEHOLDER_WIN" >/dev/null 2>&1 || true

if [[ -n "${TMUX:-}" ]]; then
    exec tmux switch-client -t "=$SESSION_NAME"
fi
exec tmux attach-session -t "=$SESSION_NAME"
