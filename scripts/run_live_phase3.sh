#!/usr/bin/env bash
#
# run_live_phase3.sh - Automated runner for ADG Phase 3 live acceptance test suite.
# Requires root privileges (Mininet, OVS, eBPF/XDP).
#
# Usage: sudo ./scripts/run_live_phase3.sh
#

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [ "$EUID" -ne 0 ]; then
  echo "[-] Error: This script must be run as root (use: sudo ./scripts/run_live_phase3.sh)" >&2
  exit 1
fi

VENV_PYTHON="$REPO_ROOT/.venv/bin/python"
if [ ! -f "$VENV_PYTHON" ]; then
  echo "[-] Error: Virtualenv Python not found at $VENV_PYTHON" >&2
  exit 1
fi

export PYTHONPATH="$REPO_ROOT:$REPO_ROOT/controller:${PYTHONPATH:-}"
export ADG_DECEPTION_ENABLED="1"

exec "$VENV_PYTHON" "$REPO_ROOT/tests/live_phase3_validation.py" "$@"
