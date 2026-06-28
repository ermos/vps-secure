# vps-secure

Interactive hardening script for a fresh **Debian / Ubuntu / Raspberry Pi OS**
server, plus Docker installation.

It walks you through the basics step by step and **asks before every sensitive
action**. It will never disable SSH password authentication until a valid public
key is in place (anti-lockout safeguard).

## What it does

1. System update (`apt full-upgrade`)
2. Create a non-root `sudo` user
3. Install an SSH public key
4. SSH hardening (custom port, disable root login, keys-only auth)
5. UFW firewall (deny incoming by default)
6. fail2ban (SSH brute-force protection)
7. Reduce network attack surface (disable LLMNR / mDNS, port 5355)
8. Automatic security updates (`unattended-upgrades`)
9. Docker (official repository)

## Usage

> ⚠️ Keep a **second SSH session open** during the whole procedure, in case the
> SSH changes lock you out. Test the new connection before closing it.

Run it directly on the VPS as root:

```bash
curl -fsSL https://raw.githubusercontent.com/ermos/vps-secure/main/secure-vps.sh -o secure-vps.sh
sudo bash secure-vps.sh
```

Or clone the repo:

```bash
git clone https://github.com/ermos/vps-secure.git
cd vps-secure
sudo bash secure-vps.sh
```

One-liner (review the script first — piping to a shell is convenient, not safe):

```bash
curl -fsSL https://raw.githubusercontent.com/ermos/vps-secure/main/secure-vps.sh | sudo bash
```

## Requirements

- A Debian-based distro (`apt`)
- root / `sudo` access

## License

[GNU AGPLv3](LICENSE)
