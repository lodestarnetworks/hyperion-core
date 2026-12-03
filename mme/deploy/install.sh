#!/usr/bin/env bash
# Hyperion MME installer: turns a stock Linux server (dedicated or VPS) into
# an MME appliance. Run from an unpacked release directory:
#
#   sudo ./install.sh                # install or upgrade, start the service
#   sudo ./install.sh --no-start     # install but do not start
#   ROOT=/tmp/stage ./install.sh --no-start   # stage files without root (testing)
#
# Supported: Debian 11+, Ubuntu 20.04+, RHEL/Rocky/Alma 8+, any systemd distro
# with kernel SCTP. The MME configures its own IP address from the host.
set -euo pipefail

ROOT="${ROOT:-}"
START=1
for a in "$@"; do
  case "$a" in
    --no-start) START=0 ;;
    -h|--help) sed -n '2,12p' "$0"; exit 0 ;;
    *) echo "unknown option $a" >&2; exit 2 ;;
  esac
done

here="$(cd "$(dirname "$0")" && pwd)"
say() { printf '\033[1;33m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;31m!!\033[0m %s\n' "$*" >&2; }
real=0; [ -z "$ROOT" ] && real=1
if [ "$real" = 1 ] && [ "$(id -u)" != 0 ]; then
  echo "run as root (sudo ./install.sh), or set ROOT=<dir> to stage files" >&2
  exit 1
fi

bin=""
for c in "$here/hyperion-mme" "$here/../bin/hyperion-mme" "$here/bin/hyperion-mme"; do
  [ -x "$c" ] && bin="$c" && break
done
[ -n "$bin" ] || { echo "hyperion-mme binary not found next to install.sh" >&2; exit 1; }
unit="$here/hyperion-mme.service"; [ -f "$unit" ] || unit="$here/deploy/hyperion-mme.service"

# 1. Kernel SCTP (S1-MME transport).
if [ "$real" = 1 ]; then
  say "Enabling kernel SCTP"
  for f in /etc/modprobe.d/*sctp*.conf; do
    [ -f "$f" ] && grep -qE '^\s*(blacklist|install)\s+sctp' "$f" && {
      warn "SCTP is blacklisted in $f; commenting it out"
      sed -i -E 's/^(\s*(blacklist|install)\s+sctp.*)/# \1  # disabled by hyperion-mme installer/' "$f"
    }
  done
  if ! modprobe sctp 2>/dev/null; then
    if command -v apt-get >/dev/null; then
      say "Installing linux-modules-extra-$(uname -r) for SCTP"
      apt-get update -qq && apt-get install -y -qq "linux-modules-extra-$(uname -r)" || true
    elif command -v dnf >/dev/null; then
      say "Installing kernel-modules-extra for SCTP"
      dnf install -y -q "kernel-modules-extra-$(uname -r)" || dnf install -y -q kernel-modules-extra || true
    fi
    modprobe sctp || { warn "kernel SCTP is unavailable; S1-MME cannot start. On some VPS kernels SCTP is not provided by the host."; }
  fi
  echo sctp > /etc/modules-load.d/hyperion-mme.conf
fi

# 2. Service account and directories.
if [ "$real" = 1 ] && ! id hyperion-mme >/dev/null 2>&1; then
  say "Creating system user hyperion-mme"
  useradd --system --no-create-home --home-dir /var/lib/hyperion-mme --shell /usr/sbin/nologin hyperion-mme
fi
install -d -m 0770 "$ROOT/etc/hyperion-mme"
install -d -m 0750 "$ROOT/var/lib/hyperion-mme"
install -d -m 0755 "$ROOT/usr/local/bin" "$ROOT/etc/systemd/system" "$ROOT/etc/sysctl.d"

# 3. Binary (atomic replace keeps a running service safe during upgrades).
say "Installing $(basename "$bin") $("$bin" version | awk '{print $2}')"
install -m 0755 "$bin" "$ROOT/usr/local/bin/.hyperion-mme.new"
mv -f "$ROOT/usr/local/bin/.hyperion-mme.new" "$ROOT/usr/local/bin/hyperion-mme"
[ -x "$here/hyperion-sim" ] && install -m 0755 "$here/hyperion-sim" "$ROOT/usr/local/bin/hyperion-sim"

# 4. Configuration (generated once; existing configs are kept on upgrade).
cfg="$ROOT/etc/hyperion-mme/config.json"
fresh=0
if [ ! -f "$cfg" ]; then
  say "Generating configuration for this host"
  HYPERION_MME_STATE_DIR="$ROOT/var/lib/hyperion-mme" "$ROOT/usr/local/bin/hyperion-mme" init-config -config "$cfg" >/dev/null
  fresh=1
  if [ -n "$ROOT" ]; then
    # staging: point state at the staged directory
    sed -i "s#\"state_dir\": \"/var/lib/hyperion-mme\"#\"state_dir\": \"$ROOT/var/lib/hyperion-mme\"#" "$cfg"
  fi
else
  say "Keeping existing $cfg"
  "$ROOT/usr/local/bin/hyperion-mme" check-config -config "$cfg" >/dev/null || warn "existing configuration does not validate; fix it in the web UI or $cfg"
fi
chmod 0660 "$cfg"
if [ "$real" = 1 ]; then
  chown root:hyperion-mme /etc/hyperion-mme "$cfg"
  chown -R hyperion-mme:hyperion-mme /var/lib/hyperion-mme
fi

# 5. Kernel tuning for signalling bursts.
cat > "$ROOT/etc/sysctl.d/90-hyperion-mme.conf" <<'EOF'
# Hyperion MME: absorb S1AP/S11 signalling bursts (mass re-attach).
net.core.rmem_max = 8388608
net.core.wmem_max = 8388608
net.core.rmem_default = 1048576
net.core.wmem_default = 1048576
net.sctp.sctp_mem = 94500000 915000000 927000000
EOF
[ "$real" = 1 ] && sysctl -q --system >/dev/null 2>&1 || true

# 6. systemd unit.
install -m 0644 "$unit" "$ROOT/etc/systemd/system/hyperion-mme.service"

# 7. Firewall (only if a firewall manager is active).
if [ "$real" = 1 ]; then
  if command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1; then
    say "Opening firewalld ports 36412/sctp, 2123/udp (S11/S10/N26), 2152/udp (S11-U), 8443/tcp"
    firewall-cmd -q --permanent --add-port=36412/sctp --add-port=2123/udp --add-port=2152/udp --add-port=8443/tcp && firewall-cmd -q --reload
  elif command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q "Status: active"; then
    say "Opening ufw ports 2123/udp, 2152/udp, 8443/tcp (and SCTP 36412 where ufw supports it)"
    ufw allow 2123/udp >/dev/null; ufw allow 2152/udp >/dev/null; ufw allow 8443/tcp >/dev/null
    ufw allow proto sctp from any to any port 36412 >/dev/null 2>&1 || warn "ufw cannot open SCTP; add: iptables -A INPUT -p sctp --dport 36412 -j ACCEPT"
  fi
fi

# 8. Start.
if [ "$real" = 1 ]; then
  systemctl daemon-reload
  systemctl enable hyperion-mme >/dev/null 2>&1
  if [ "$START" = 1 ]; then
    systemctl restart hyperion-mme
    sleep 2
    systemctl --no-pager --lines=0 status hyperion-mme | head -3 || true
  fi
fi

ip="$("$ROOT/usr/local/bin/hyperion-mme" detect-ip -config "$cfg" 2>/dev/null | awk '{print $1}')"
echo
say "Hyperion MME installed"
echo "    MME IP (auto-detected):  ${ip:-unknown}   S1-MME ${ip}:36412/sctp   S11 ${ip}:2123/udp"
echo "    Web UI:                  https://${ip:-<server-ip>}:8443/   (self-signed certificate)"
if [ "$fresh" = 1 ]; then
  echo "    Web UI sign-in:          admin / admin   (you choose your own password at first sign-in)"
fi
echo "    Config:                  $cfg"
echo "    Logs:                    journalctl -u hyperion-mme -f"
echo
echo "Next: open the web UI, set your PLMN(s) under Configuration > Operators, point"
echo "Diameter at your HSS, add your SGW-C/PGW-C"
echo "under Gateways, save and restart. Then point the eNodeBs at ${ip:-the MME IP}:36412."
