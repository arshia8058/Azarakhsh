# Vireon Security Notes

Scope: the panel, its installer (`installer/install.sh`), the management CLI
(`scripts/vireonctl.sh`, installed as `vireonctl`) and the systemd unit.
Protocol-level status is in `docs/PROTOCOLS.md`; install steps in
`docs/INSTALL.md`.

## Principles

- **Least privilege.** The panel runs as the unprivileged system user
  `vireon` (no login shell), never as root. The systemd unit adds
  `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`,
  `PrivateDevices`, kernel/clock/hostname protections, an empty capability
  bounding set, `MemoryDenyWriteExecute`, restricted address families, and
  memory/CPU/task limits. Only `/var/lib/vireon` and `/var/log/vireon` are
  writable; `/opt/vireon` and `/etc/vireon` are read-only to the service.
- **No privileged shortcuts.** If managing proxy cores or binding privileged
  ports is ever required, it belongs in a separate, narrowly-scoped
  privileged helper with a fixed allowlist of actions — not in loosening
  this unit. The installer does not install any proxy/VPN core.
- **No user input in shell.** Installer and vireonctl take input only from
  validated environment variables / fixed arguments, use fixed argv arrays,
  and never pass operator input through a shell command string. Ports,
  usernames, bind addresses and firewall entries are regex-validated before
  use.
- **Secrets stay secret.** The initial admin password is generated with
  `openssl rand`, shown exactly once, and handed to `create-admin` via an
  environment variable (not argv, so it does not appear in the process
  list). The panel secret key lives in `/etc/vireon/secret.key` (0640,
  root:vireon) and is never printed. Config and env files are 0640. Backups
  are chmod 0600. Re-running the installer never resets the admin password
  or regenerates the secret key.
- **Verified updates.** Release installs require an HTTPS URL plus a
  SHA-256 checksum; unverified installs need an explicit opt-in flag.
  `vireonctl update` backs up first, keeps the previous binary as `.prev`,
  and rolls back automatically if migration or the health check fails.
- **Destructive actions need typed confirmation.** `restore` requires
  typing `RESTORE` (and takes a safety backup first). `uninstall` requires
  typing `UNINSTALL` and keeps config/data/backups; deleting them needs
  `--purge-data` plus a second typed confirmation, `PURGE`. Non-interactive
  use requires the matching `VIREON_CONFIRM_*` environment variables.

## Operator responsibilities

- **HTTPS.** The panel serves plain HTTP on its port. Before exposing it to
  the internet, put it behind a TLS reverse proxy (Nginx/Caddy) or restrict
  the port to trusted source IPs. Do not send admin credentials over plain
  HTTP on an untrusted network.
- **Firewall.** The installer only adds ufw rules if ufw is already active,
  and only for the panel port plus ports the operator explicitly lists in
  `VIREON_ENABLED_PORTS`. Enabling a protocol later means deliberately
  opening its port — nothing is opened "just in case". Uninstall leaves ufw
  rules in place; review them with `ufw status`.
- **Admin account.** Change the generated password after first login; use a
  long unique password. The panel is expected to hash passwords with
  Argon2id, use HttpOnly+SameSite session cookies, CSRF tokens on
  mutations, and rate-limit login/subscription endpoints (see
  `docs/ARCHITECTURE.md`).
- **Backups.** `vireonctl backup` produces a local file under
  `/var/lib/vireon/backups`. Copy backups off the server and protect them
  like credentials — they contain user data and protocol secrets. Encrypt
  backups before storing them anywhere shared. Test restores before you
  need them.
- **Updates.** Keep Ubuntu patched (`apt-get upgrade`), and update Vireon
  with `vireonctl update` from a checksum-verified source.
- **Logs.** `vireonctl logs` reads the journal. Audit logs of admin actions
  are a backend responsibility (see architecture doc); review them after
  any suspected compromise.

## What is NOT claimed

- The installer and unit are statically tested only; no real server install
  or penetration test has been performed yet.
- Protocol adapters generate and structurally validate configs; real
  end-to-end protocol behaviour is untested until an owner-approved test
  server is used (`docs/PROTOCOLS.md`). Do not treat config generation as
  proof a protocol works or is safe to expose.
- The panel does not make an unsafe server safe: SSH hardening, OS patching,
  provider/account security and TLS are the operator's job.

## Reporting

Until a public security contact exists, report issues privately to the
project owner with: affected version (`vireon --version`), steps to
reproduce, and impact. Do not publish exploit details or real credentials,
tokens or subscription links in reports.
