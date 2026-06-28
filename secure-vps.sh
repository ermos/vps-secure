#!/usr/bin/env bash
#
# secure-vps.sh
# Interactive hardening of a Debian / Ubuntu / Raspberry Pi OS server
# + Docker installation.
#
# Usage:  sudo bash secure-vps.sh
#
# The script asks questions as it goes and confirms before every
# sensitive action. It will NOT disable SSH password authentication
# until a valid public key is in place (anti-lockout safeguard).
#
set -uo pipefail

# ---------- Colors ----------
RED=$'\e[31m'; GRN=$'\e[32m'; YLW=$'\e[33m'; BLU=$'\e[34m'; BLD=$'\e[1m'; RST=$'\e[0m'

info()  { echo "${BLU}${BLD}[i]${RST} $*"; }
ok()    { echo "${GRN}${BLD}[OK]${RST} $*"; }
warn()  { echo "${YLW}${BLD}[!]${RST} $*"; }
err()   { echo "${RED}${BLD}[x]${RST} $*" >&2; }
title() { echo; echo "${BLD}========== $* ==========${RST}"; }

ask() {            # ask "Question?" "default" -> echoes answer
  local prompt="$1" def="${2:-}" ans
  if [[ -n "$def" ]]; then
    read -rp "$prompt [$def]: " ans
    echo "${ans:-$def}"
  else
    read -rp "$prompt: " ans
    echo "$ans"
  fi
}

confirm() {        # confirm "Question?" -> returns 0 if yes
  local ans
  read -rp "$1 (y/N): " ans
  [[ "$ans" =~ ^[yY]$ ]]
}

# ---------- Basic checks ----------
if [[ $EUID -ne 0 ]]; then
  err "This script must run as root (sudo bash secure-vps.sh)."
  exit 1
fi

if ! command -v apt >/dev/null 2>&1; then
  err "apt not found: this script targets Debian / Ubuntu / Raspberry Pi OS."
  exit 1
fi

# Distro detection (for the Docker repository)
. /etc/os-release
DISTRO_ID="${ID:-debian}"
CODENAME="${VERSION_CODENAME:-stable}"
case "$DISTRO_ID" in
  ubuntu) DOCKER_REPO="ubuntu" ;;
  *)      DOCKER_REPO="debian" ;;   # debian, raspbian, etc.
esac

title "Hardening $DISTRO_ID ($CODENAME)"
info "Keep ANOTHER SSH session open during the whole procedure."
echo

# =====================================================================
title "1. System update"
# =====================================================================
if confirm "Update the system now?"; then
  apt update && apt -y full-upgrade && apt -y autoremove --purge
  ok "System up to date."
else
  warn "Update skipped."
fi

# =====================================================================
title "2. Create a non-root user (sudo)"
# =====================================================================
NEWUSER=""
if confirm "Create / configure a user with sudo rights?"; then
  NEWUSER="$(ask 'Name of the new user')"
  if [[ -z "$NEWUSER" ]]; then
    warn "No name provided, step skipped."
  elif id "$NEWUSER" >/dev/null 2>&1; then
    info "User '$NEWUSER' already exists."
    usermod -aG sudo "$NEWUSER"
    ok "'$NEWUSER' added to the sudo group."
  else
    adduser "$NEWUSER"
    usermod -aG sudo "$NEWUSER"
    ok "User '$NEWUSER' created and added to sudo."
  fi
fi

# =====================================================================
title "3. SSH key for the user"
# =====================================================================
# We want at least one public key before disabling password auth.
KEY_USER="${NEWUSER:-root}"
KEY_USER="$(ask "Which user should the SSH key be installed for?" "$KEY_USER")"

if id "$KEY_USER" >/dev/null 2>&1; then
  USER_HOME="$(getent passwd "$KEY_USER" | cut -d: -f6)"
  SSH_DIR="$USER_HOME/.ssh"
  AUTH_FILE="$SSH_DIR/authorized_keys"

  if confirm "Paste a PUBLIC key for '$KEY_USER' now?"; then
    echo "Paste the public key (e.g. ssh-ed25519 AAAA... comment) then Enter:"
    read -r PUBKEY
    if [[ "$PUBKEY" =~ ^(ssh-(rsa|ed25519)|ecdsa-) ]]; then
      mkdir -p "$SSH_DIR"
      touch "$AUTH_FILE"
      grep -qxF "$PUBKEY" "$AUTH_FILE" || echo "$PUBKEY" >> "$AUTH_FILE"
      chmod 700 "$SSH_DIR"; chmod 600 "$AUTH_FILE"
      chown -R "$KEY_USER":"$KEY_USER" "$SSH_DIR"
      ok "Key added to $AUTH_FILE"
    else
      warn "That does not look like a valid public key. Key not added."
    fi
  fi

  # Track whether a key is present (to decide later)
  if [[ -s "${AUTH_FILE:-/nonexistent}" ]]; then
    HAS_KEY=1
  else
    HAS_KEY=0
    warn "No key for '$KEY_USER': SSH password auth will NOT be disabled."
  fi
else
  warn "User '$KEY_USER' does not exist, key step skipped."
  HAS_KEY=0
fi

# =====================================================================
title "4. SSH hardening"
# =====================================================================
while true; do
  SSH_PORT="$(ask 'Desired SSH port' '22')"
  if [[ "$SSH_PORT" =~ ^[0-9]+$ ]] && (( SSH_PORT >= 1 && SSH_PORT <= 65535 )); then
    break
  fi
  warn "Invalid port, choose a number between 1 and 65535."
done
DISABLE_ROOT="no"; DISABLE_PWD="no"

confirm "Disable root login over SSH?"        && DISABLE_ROOT="yes"

if [[ "${HAS_KEY:-0}" -eq 1 ]]; then
  confirm "Disable password authentication (keys only)?" \
    && DISABLE_PWD="yes"
else
  warn "No key detected -> keeping password auth (anti-lockout safeguard)."
fi

if confirm "Apply SSH config (port=$SSH_PORT, root=$DISABLE_ROOT, no-pwd=$DISABLE_PWD)?"; then
  HARDEN_FILE="/etc/ssh/sshd_config.d/99-hardening.conf"
  mkdir -p /etc/ssh/sshd_config.d
  {
    echo "# Generated by secure-vps.sh"
    echo "Port $SSH_PORT"
    echo "PubkeyAuthentication yes"
    [[ "$DISABLE_ROOT" == "yes" ]] && echo "PermitRootLogin no" || echo "PermitRootLogin prohibit-password"
    [[ "$DISABLE_PWD"  == "yes" ]] && echo "PasswordAuthentication no" || echo "PasswordAuthentication yes"
    echo "ChallengeResponseAuthentication no"
    echo "KbdInteractiveAuthentication no"
    echo "X11Forwarding no"
    echo "MaxAuthTries 3"
    [[ -n "${NEWUSER:-}" ]] && echo "AllowUsers $NEWUSER"
  } > "$HARDEN_FILE"

  # Neutralize any cloud-init override that would re-enable password auth
  CLOUD="/etc/ssh/sshd_config.d/50-cloud-init.conf"
  if [[ -f "$CLOUD" ]] && grep -q '^PasswordAuthentication' "$CLOUD"; then
    sed -i 's/^PasswordAuthentication.*/# neutralized by secure-vps.sh/' "$CLOUD"
    info "cloud-init override neutralized."
  fi

  if sshd -t; then
    SSH_SVC="ssh"; systemctl list-unit-files | grep -q '^sshd\.service' && SSH_SVC="sshd"
    systemctl restart "$SSH_SVC"
    ok "SSH reconfigured and restarted."
    warn "TEST NOW in a NEW terminal: ssh -p $SSH_PORT ${NEWUSER:-user}@IP"
    warn "Only close this session once the new connection works!"
  else
    err "sshd syntax error: config NOT applied. Check $HARDEN_FILE."
  fi
fi

# =====================================================================
title "5. UFW firewall"
# =====================================================================
if confirm "Install and configure UFW?"; then
  apt install -y ufw
  ufw --force reset >/dev/null
  ufw default deny incoming
  ufw default allow outgoing
  ufw allow "${SSH_PORT}/tcp" comment 'SSH'
  ok "SSH port $SSH_PORT allowed."

  if confirm "Allow web traffic (80/443)?"; then
    ufw allow 80/tcp comment 'HTTP'
    ufw allow 443/tcp comment 'HTTPS'
    ok "Ports 80 and 443 allowed."
  fi

  EXTRA="$(ask 'Other ports to open (e.g. 8080/tcp 51820/udp), empty for none' '')"
  for p in $EXTRA; do ufw allow "$p"; done

  ufw --force enable
  ufw status verbose
fi

# =====================================================================
title "6. Fail2ban (anti brute-force)"
# =====================================================================
if confirm "Install and configure fail2ban?"; then
  apt install -y fail2ban
  cat > /etc/fail2ban/jail.local <<EOF
[DEFAULT]
bantime  = 1h
findtime = 10m
maxretry = 5

[sshd]
enabled  = true
port     = $SSH_PORT
backend  = systemd
EOF
  systemctl enable --now fail2ban
  systemctl restart fail2ban
  ok "fail2ban active (sshd jail on port $SSH_PORT)."
fi

# =====================================================================
title "7. Reduce network attack surface"
# =====================================================================
info "On recent images (often Ubuntu at OVH), systemd-resolved opens"
info "port 5355 (LLMNR) on all interfaces. Useless on a VPS and a known"
info "attack surface (poisoning). We turn it off."
echo

if command -v ss >/dev/null 2>&1; then
  info "Sockets currently listening on 5355 and 53:"
  ss -tulpn 2>/dev/null | grep -E ':5355|:53\b' || echo "  (nothing detected)"
  echo
fi

if systemctl list-unit-files | grep -q '^systemd-resolved\.service'; then
  if confirm "Disable LLMNR and MulticastDNS (closes port 5355)?"; then
    mkdir -p /etc/systemd/resolved.conf.d
    cat > /etc/systemd/resolved.conf.d/99-hardening.conf <<EOF
# Generated by secure-vps.sh: reduces network surface
[Resolve]
LLMNR=no
MulticastDNS=no
EOF
    systemctl restart systemd-resolved
    ok "LLMNR / MulticastDNS disabled (port 5355 closed)."
    info "Check: ss -tulpn | grep 5355  -> should return nothing."
  fi
else
  info "systemd-resolved not present: nothing to do for LLMNR."
fi

echo
info "Note on port 53: if it only listens on 127.0.0.53 (systemd-resolved"
info "local stub), that is NORMAL and local -- not exposed to the Internet."
info "A 53 listening on 0.0.0.0 would warrant a check (open DNS resolver ="
info "amplification risk). UFW remains the real filter:"
info "'ufw status verbose' shows what actually gets through."

# =====================================================================
title "8. Automatic security updates"
# =====================================================================
if confirm "Enable automatic security updates?"; then
  apt install -y unattended-upgrades
  dpkg-reconfigure -f noninteractive unattended-upgrades || true
  if confirm "Allow automatic reboot (4 AM) when required?"; then
    F="/etc/apt/apt.conf.d/50unattended-upgrades"
    sed -i 's#^//\?\s*Unattended-Upgrade::Automatic-Reboot .*#Unattended-Upgrade::Automatic-Reboot "true";#' "$F" 2>/dev/null || true
    grep -q '^Unattended-Upgrade::Automatic-Reboot ' "$F" \
      || echo 'Unattended-Upgrade::Automatic-Reboot "true";' >> "$F"
    grep -q '^Unattended-Upgrade::Automatic-Reboot-Time' "$F" \
      || echo 'Unattended-Upgrade::Automatic-Reboot-Time "04:00";' >> "$F"
    ok "Automatic reboot enabled (04:00)."
  fi
  ok "Automatic updates configured."
fi

# =====================================================================
title "9. Docker installation"
# =====================================================================
if confirm "Install Docker (official repository)?"; then
  apt install -y ca-certificates curl
  install -m 0755 -d /etc/apt/keyrings
  curl -fsSL "https://download.docker.com/linux/${DOCKER_REPO}/gpg" \
       -o /etc/apt/keyrings/docker.asc
  chmod a+r /etc/apt/keyrings/docker.asc

  ARCH="$(dpkg --print-architecture)"
  echo "deb [arch=${ARCH} signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/${DOCKER_REPO} ${CODENAME} stable" \
    > /etc/apt/sources.list.d/docker.list

  if apt update 2>/dev/null && \
     apt install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin; then
    systemctl enable --now docker
    ok "Docker installed: $(docker --version)"

    if [[ -n "${NEWUSER:-}" ]] && confirm "Add '$NEWUSER' to the docker group (use without sudo)?"; then
      usermod -aG docker "$NEWUSER"
      warn "Reconnect '$NEWUSER' to apply. Note: docker group ~= root access."
    fi
  else
    err "Docker install via repository failed (codename '$CODENAME' may be unsupported)."
    warn "Official alternative: curl -fsSL https://get.docker.com | sh"
  fi
fi

# =====================================================================
title "Done"
# =====================================================================
ok "Hardening procedure complete."
echo
warn "REMINDER: if you changed the SSH port, verify your connection in a NEW"
warn "terminal BEFORE closing this one:  ssh -p $SSH_PORT ${NEWUSER:-user}@IP"
