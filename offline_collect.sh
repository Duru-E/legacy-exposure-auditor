#!/usr/bin/env bash
# Offline read-only collector for air-gapped or high-sensitivity Linux hosts
# where SSH should not be enabled. Copy the output file to collected/ on your
# analyst workstation and run: python3 kev_matcher.py

set -euo pipefail

OUT_FILE="$(hostname)_linux.txt"

{
  echo "=== HOSTNAME ==="
  hostname
  echo "=== OS ==="
  uname -a
  [ -f /etc/os-release ] && cat /etc/os-release || true
  echo "=== UPTIME ==="
  (uptime -s 2>/dev/null || who -b 2>/dev/null | awk '{print $3, $4}' || echo "UNKNOWN")
  echo "=== SSH_CONFIG ==="
  (grep -ihE '^[[:space:]]*(PermitRootLogin|PasswordAuthentication)[[:space:]]+' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null || echo "NO_READ_ACCESS")
  echo "=== LISTENING_PORTS ==="
  (ss -tuln 2>/dev/null || netstat -tuln 2>/dev/null || echo "NO_PORT_TOOL")
  echo "=== PACKAGES ==="
  (dpkg-query -W -f='${Package} ${Version}\n' 2>/dev/null || rpm -qa --qf '%{NAME} %{VERSION}-%{RELEASE}\n' 2>/dev/null || echo "NO_PKG_TOOL")
  echo "=== PENDING_UPDATES ==="
  if command -v dnf >/dev/null 2>&1; then
    rc=0; out=$(dnf -q check-update 2>/dev/null) || rc=$?
    if [ $rc -eq 0 ] || [ $rc -eq 100 ]; then
      printf '%s\n' "$out" | awk 'NF>=2 && $1 !~ /^(Last|Obsoleting|Security)/ {sub(/\..*/, "", $1); print $1}'
    else
      echo "NO_UPDATE_CHECK"
    fi
  elif command -v apt-get >/dev/null 2>&1; then
    apt-get -s upgrade 2>/dev/null | awk '/^Inst / {print $2}' || echo "NO_UPDATE_CHECK"
  else
    echo "NO_UPDATE_CHECK"
  fi
} > "$OUT_FILE"

echo "Saved offline audit to: $OUT_FILE"
