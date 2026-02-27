# Hardened deployment package (enterprise baseline)

This folder provides production-oriented deployment artifacts for running `fedguard` with a hardened runtime profile.

## Contents

- `docker-compose.prod.yml` - containerized deployment with non-root user, read-only root filesystem, dropped Linux capabilities, and healthcheck.
- `docker/Dockerfile.hardened` - multi-stage build and reduced runtime image.
- `docker/entrypoint.sh` - periodic scanning loop that writes timestamped JSON reports.
- `.env.prod.example` - environment/config template with secure defaults.
- `fedguard.service` - systemd unit example using strict sandboxing directives.

## Docker Compose quick start

1. Create deployment env file:
   ```bash
   cp deploy/.env.prod.example deploy/.env.prod
   ```
2. Set required values in `deploy/.env.prod`:
   - `TARGET_REPO_PATH`
   - `FEDGUARD_CONFIG_FILE`
3. Start service:
   ```bash
   docker compose --env-file deploy/.env.prod -f deploy/docker-compose.prod.yml up -d --build
   ```
4. Check status and recent reports:
   ```bash
   docker compose -f deploy/docker-compose.prod.yml ps
   ls -l data/reports
   ```

## Systemd deployment notes

`fedguard.service` is `Type=oneshot` for scheduled runs. Pair it with a timer for recurring scans:

```ini
# /etc/systemd/system/fedguard.timer
[Unit]
Description=Run fedguard scan every 10 minutes

[Timer]
OnBootSec=2m
OnUnitActiveSec=10m
Unit=fedguard.service

[Install]
WantedBy=timers.target
```

Then enable:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now fedguard.timer
```

## Operational checklist

- [ ] **TLS**: if exporting reports externally, use TLS (mTLS preferred inside enterprise networks).
- [ ] **Secrets**: never place tokens in image layers; inject via env files or secret managers.
- [ ] **Backups**: back up `/var/lib/fedguard/reports` (or `FEDGUARD_REPORTS_PATH`) with retention policy.
- [ ] **Updates**: patch base images regularly and rebuild from pinned dependencies.
- [ ] **Logging**: forward container/systemd logs to centralized SIEM.
- [ ] **Least privilege**: keep `--no-network` enabled unless local AI explanation is explicitly required.
- [ ] **Config hygiene**: keep `config.yaml` read-only, versioned, and peer-reviewed.

## Runtime hardening rationale

- Non-root execution (`uid/gid 10001`) limits host damage from container breakout attempts.
- Read-only root filesystem and explicit writable paths reduce tampering opportunities.
- `cap_drop: [ALL]` and `no-new-privileges` reduce kernel attack surface.
- `tmpfs` mounts provide ephemeral write space without persisting sensitive temp artifacts.
