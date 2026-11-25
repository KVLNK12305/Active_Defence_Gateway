#!/usr/bin/env bash
#
# run_live_phase3_scale.sh - Automated runner for ADG Phase 3 scaled multi-switch acceptance suite.
# Requires root privileges (Mininet, OVS, eBPF/XDP).
#
# Usage:
#   sudo ./scripts/run_live_phase3_scale.sh [switches] [attackers] [servers] [honeypots]
# Example:
#   sudo ./scripts/run_live_phase3_scale.sh 4 8 2 2
#

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [ "$EUID" -ne 0 ]; then
  echo "[-] Error: This script must be run as root (use: sudo ./scripts/run_live_phase3_scale.sh)" >&2
  exit 1
fi

VENV_PYTHON="$REPO_ROOT/.venv/bin/python"
if [ ! -f "$VENV_PYTHON" ]; then
  echo "[-] Error: Virtualenv Python not found at $VENV_PYTHON" >&2
  exit 1
fi

export PYTHONPATH="$REPO_ROOT:$REPO_ROOT/controller:${PYTHONPATH:-}"
export ADG_DECEPTION_ENABLED="1"

NUM_SWITCHES="${1:-4}"
NUM_ATTACKERS="${2:-8}"
NUM_SERVERS="${3:-2}"
NUM_HONEYPOTS="${4:-2}"

echo "======================================================================"
echo "  STARTING ADG PHASE 3 SCALED MININET TOPOLOGY"
echo "  Switches: $NUM_SWITCHES | Attackers: $NUM_ATTACKERS | Servers: $NUM_SERVERS | Honeypots: $NUM_HONEYPOTS"
echo "======================================================================"

exec "$VENV_PYTHON" "$REPO_ROOT/tests/topo_phase3_scale.py" \
  --switches "$NUM_SWITCHES" \
  --attackers "$NUM_ATTACKERS" \
  --servers "$NUM_SERVERS" \
  --honeypots "$NUM_HONEYPOTS" \
  --pingall
