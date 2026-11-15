#!/usr/bin/env bash
#
# setup_host.sh - Installs system-level packages & services required for Mininet, OVS, and ADG.
# Target OS: Arch Linux
# Run with: sudo ./scripts/setup_host.sh
#

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# -----------------------------------------------------------------------------
# 1. Preflight Checks
# -----------------------------------------------------------------------------

# Require root privileges
if [ "$EUID" -ne 0 ]; then
  echo "[-] Error: This script must be run as root (use: sudo ./scripts/setup_host.sh)" >&2
  exit 1
fi

# Audit required system utilities
REQUIRED_CMDS=(
  pacman systemctl mountpoint findmnt stat getent groupadd usermod
  systemd-tmpfiles chgrp chmod cc
)
for cmd in "${REQUIRED_CMDS[@]}"; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "[-] Error: Required system utility '$cmd' is not installed or not in PATH." >&2
    exit 1
  fi
done

# Validate bpffs mountpoint and filesystem type
if ! mountpoint -q /sys/fs/bpf; then
  echo "[-] Error: /sys/fs/bpf is not a mountpoint." >&2
  exit 1
fi

BPF_FSTYPE="$(findmnt -n -o FSTYPE /sys/fs/bpf)"
if [ "$BPF_FSTYPE" != "bpf" ]; then
  echo "[-] Error: /sys/fs/bpf filesystem type is '$BPF_FSTYPE', expected 'bpf'." >&2
  exit 1
fi

# Resolve target non-root user
TARGET_USER="${SUDO_USER:-$USER}"
if [ -z "$TARGET_USER" ] || ! id -u "$TARGET_USER" >/dev/null 2>&1; then
  echo "[-] Error: Target user '$TARGET_USER' could not be resolved." >&2
  exit 1
fi

# Validate presence of Mininet C source
if [ ! -f "$REPO_ROOT/scripts/mnexec.c" ]; then
  echo "[-] Error: Required source file '$REPO_ROOT/scripts/mnexec.c' not found." >&2
  exit 1
fi

# Collision check: refuse to overwrite unrelated symlinks or files
for bin_name in mn osken-manager osken; do
  target_bin="/usr/local/bin/$bin_name"
  venv_bin="$REPO_ROOT/.venv/bin/$bin_name"
  if [ -e "$target_bin" ] || [ -L "$target_bin" ]; then
    if [ -L "$target_bin" ]; then
      current_link="$(readlink -f "$target_bin" 2>/dev/null || true)"
      if [ "$current_link" != "$venv_bin" ]; then
        echo "[-] Error: $target_bin points to '$current_link' (expected $venv_bin). Refusing to overwrite." >&2
        exit 1
      fi
    else
      echo "[-] Error: $target_bin exists as a non-symlink file. Refusing to overwrite." >&2
      exit 1
    fi
  fi
done

# Validate existing tmpfiles configuration if present
TMPFILES_CONF="/etc/tmpfiles.d/adg-bpf.conf"
EXPECTED_RULE="z /sys/fs/bpf 0750 root adg -"
if [ -e "$TMPFILES_CONF" ] || [ -L "$TMPFILES_CONF" ]; then
  if [ -L "$TMPFILES_CONF" ] || [ ! -f "$TMPFILES_CONF" ]; then
    echo "[-] Error: $TMPFILES_CONF exists but is not a regular file. Refusing to proceed." >&2
    exit 1
  fi
  # Verify existing file contains only the expected rule and optional comments/blank lines
  active_rules="$(awk '!/^[[:space:]]*(#|$)/ { print $1, $2, $3, $4, $5, $6 }' "$TMPFILES_CONF")"
  if [ "$active_rules" != "$EXPECTED_RULE" ]; then
    echo "[-] Error: $TMPFILES_CONF exists with unexpected configuration. Refusing to overwrite." >&2
    exit 1
  fi
fi

echo "=========================================================="
echo " ADG Host Setup: Installing Open vSwitch, Mininet & Tools"
echo "=========================================================="
echo "[✔] Preflight checks passed."

# -----------------------------------------------------------------------------
# 2. Package Installation via pacman
# -----------------------------------------------------------------------------
echo "[1/6] Installing required system packages via pacman..."
pacman -S --needed --noconfirm openvswitch ethtool socat tcpdump gcc make inetutils iperf net-tools

# -----------------------------------------------------------------------------
# 3. Open vSwitch Service Configuration
# -----------------------------------------------------------------------------
echo "[2/6] Configuring Open vSwitch service..."
if systemctl is-active --quiet ovs-vswitchd.service && systemctl is-enabled --quiet ovs-vswitchd.service; then
  echo "  -> Open vSwitch service is already enabled and active (preserved)."
else
  systemctl enable --now ovs-vswitchd.service
  echo "  -> Enabled and started ovs-vswitchd.service."
fi

# -----------------------------------------------------------------------------
# 4. Mininet Binary (mnexec) & OS-Ken Symlinks
# -----------------------------------------------------------------------------
echo "[3/6] Setting up Mininet binaries and CLI symlinks..."
if [ ! -f /usr/local/bin/mnexec ]; then
  cc -Wall -Wextra -DVERSION=\"2.3.1\" "$REPO_ROOT/scripts/mnexec.c" -o /usr/local/bin/mnexec
  chmod 0755 /usr/local/bin/mnexec
  echo "  -> Compiled and installed /usr/local/bin/mnexec."
else
  echo "  -> /usr/local/bin/mnexec already present."
fi

if [ -d "$REPO_ROOT/.venv/bin" ] && [ ! -f "$REPO_ROOT/.venv/bin/mnexec" ]; then
  cp /usr/local/bin/mnexec "$REPO_ROOT/.venv/bin/mnexec"
  chmod 0755 "$REPO_ROOT/.venv/bin/mnexec"
  echo "  -> Copied mnexec to .venv/bin."
fi

for bin_name in mn osken-manager osken; do
  target_bin="/usr/local/bin/$bin_name"
  venv_bin="$REPO_ROOT/.venv/bin/$bin_name"
  if [ -f "$venv_bin" ]; then
    if [ -L "$target_bin" ]; then
      echo "  -> Symlink $target_bin already points to $venv_bin."
    else
      ln -s "$venv_bin" "$target_bin"
      echo "  -> Created symlink $target_bin -> $venv_bin."
    fi
  fi
done

# -----------------------------------------------------------------------------
# 5. Dedicated Security Group 'adg'
# -----------------------------------------------------------------------------
echo "[4/6] Configuring dedicated 'adg' security group..."
if ! getent group adg >/dev/null 2>&1; then
  groupadd -r adg
  echo "  -> Created system group 'adg'."
else
  echo "  -> System group 'adg' already exists."
fi

if [ "$TARGET_USER" != "root" ]; then
  if id -nG "$TARGET_USER" | grep -qw "adg"; then
    echo "  -> User '$TARGET_USER' is already a member of 'adg'."
  else
    usermod -aG adg "$TARGET_USER"
    echo "  -> Added user '$TARGET_USER' to group 'adg'."
    echo "  [!] Note: Run 'newgrp adg' or re-login for group membership to take effect."
  fi
fi

# -----------------------------------------------------------------------------
# 6. Persistent bpffs Traversal Permissions (0750 root:adg)
# -----------------------------------------------------------------------------
echo "[5/6] Configuring persistent bpffs traversal permissions (0750 root:adg)..."
mkdir -p /etc/tmpfiles.d
if [ ! -f "$TMPFILES_CONF" ]; then
  cat << 'EOF' > "$TMPFILES_CONF"
# ADG Framework: Enforce restricted traversal permissions on /sys/fs/bpf across reboots
z /sys/fs/bpf 0750 root adg -
EOF
  echo "  -> Created $TMPFILES_CONF."
else
  echo "  -> Existing $TMPFILES_CONF verified."
fi

systemd-tmpfiles --create "$TMPFILES_CONF"

# Enforce live permissions after verifying bpffs filesystem type
if [ "$(findmnt -n -o FSTYPE /sys/fs/bpf)" = "bpf" ]; then
  chgrp adg /sys/fs/bpf
  chmod 0750 /sys/fs/bpf
  echo "  -> Applied permissions 0750 root:adg to /sys/fs/bpf."
else
  echo "[-] Error: /sys/fs/bpf is not of type 'bpf'. Skipping live permission change." >&2
  exit 1
fi

# -----------------------------------------------------------------------------
# 7. Verification of Resulting Configuration
# -----------------------------------------------------------------------------
echo "[6/6] Verifying resulting configuration..."
bpf_mode="$(stat -c "%a" /sys/fs/bpf)"
bpf_owner="$(stat -c "%U" /sys/fs/bpf)"
bpf_group="$(stat -c "%G" /sys/fs/bpf)"

if [ "$bpf_owner" != "root" ] || [ "$bpf_group" != "adg" ] || [ "$bpf_mode" != "750" ]; then
  echo "[-] Error: /sys/fs/bpf verification failed (expected: 750 root:adg, got: $bpf_mode $bpf_owner:$bpf_group)" >&2
  exit 1
fi

echo "=========================================================="
echo "[✔] Setup completed successfully!"
echo "Verified Configuration:"
echo "  - bpffs:        $bpf_mode $bpf_owner:$bpf_group"
echo "  - Group 'adg':  $(getent group adg)"
echo "  - OVS Status:   $(ovs-vsctl --version 2>/dev/null | head -n 1 || echo 'Installed')"
echo "=========================================================="
