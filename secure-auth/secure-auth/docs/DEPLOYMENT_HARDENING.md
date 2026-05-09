# Production Deployment Hardening Guide

## Pre-deployment Checklist

### 1. Secret Rotation

Generate all secrets with cryptographically secure randomness:

```bash
# Access + Refresh JWT secrets (minimum 64 bytes = 512-bit)
node -e "console.log(require('crypto').randomBytes(64).toString('hex'))"

# AES-256-GCM encryption key (exactly 32 bytes = 256-bit)
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"

# Session secret
node -e "console.log(require('crypto').randomBytes(48).toString('hex'))"
```

Store them in a secrets manager — never in `.env` files committed to git:

```bash
# AWS Secrets Manager
aws secretsmanager create-secret \
  --name prod/secure-auth/jwt-access-secret \
  --secret-string "$(node -e "console.log(require('crypto').randomBytes(64).toString('hex'))")"

# Retrieve at startup (in entrypoint.sh)
export JWT_ACCESS_SECRET=$(aws secretsmanager get-secret-value \
  --secret-id prod/secure-auth/jwt-access-secret \
  --query SecretString --output text)
```

---

### 2. PostgreSQL Hardening

```sql
-- Create a least-privilege application user (never use superuser)
CREATE ROLE auth_app WITH LOGIN PASSWORD 'STRONG_PASSWORD_HERE';

-- Grant only what the app needs — no DDL in production
GRANT CONNECT ON DATABASE secure_auth TO auth_app;
GRANT USAGE ON SCHEMA public TO auth_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO auth_app;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO auth_app;

-- Revoke dangerous privileges
REVOKE CREATE ON SCHEMA public FROM auth_app;
REVOKE ALL ON DATABASE secure_auth FROM PUBLIC;

-- Enable pg_audit for query logging (SOC2/ISO27001 compliance)
CREATE EXTENSION IF NOT EXISTS pgaudit;
ALTER SYSTEM SET pgaudit.log = 'write, ddl';
SELECT pg_reload_conf();
```

```ini
# postgresql.conf — harden settings
ssl = on
ssl_cert_file = '/etc/ssl/certs/server.crt'
ssl_key_file  = '/etc/ssl/private/server.key'
ssl_min_protocol_version = 'TLSv1.2'

# Connection limits
max_connections = 100
# Log all connections for audit
log_connections = on
log_disconnections = on
log_hostname = off          # Don't leak hostnames in logs

# Statement timeout — prevents runaway queries
statement_timeout = '30s'
lock_timeout = '10s'
```

---

### 3. Redis Hardening

```bash
# redis.conf
requirepass STRONG_REDIS_PASSWORD_HERE
bind 127.0.0.1            # Only listen on loopback
protected-mode yes
tls-port 6380             # TLS in production
tls-cert-file /etc/ssl/redis/redis.crt
tls-key-file  /etc/ssl/redis/redis.key
tls-ca-cert-file /etc/ssl/redis/ca.crt
tls-auth-clients yes

# Disable dangerous commands
rename-command FLUSHALL ""
rename-command FLUSHDB  ""
rename-command CONFIG   "CONFIG_RESTRICTED_CMD"
rename-command DEBUG    ""
rename-command EVAL     ""
```

---

### 4. Nginx Reverse Proxy

```nginx
# /etc/nginx/sites-available/secure-auth
upstream auth_backend {
    server 127.0.0.1:3000;
    keepalive 32;
}

server {
    listen 443 ssl http2;
    server_name auth.yourdomain.com;

    # TLS configuration
    ssl_certificate     /etc/letsencrypt/live/auth.yourdomain.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/auth.yourdomain.com/privkey.pem;
    ssl_protocols       TLSv1.2 TLSv1.3;
    ssl_ciphers         ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384;
    ssl_prefer_server_ciphers off;
    ssl_session_cache   shared:SSL:10m;
    ssl_session_timeout 1d;
    ssl_session_tickets off;

    # HSTS (31536000 = 1 year)
    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;

    # Additional security headers (supplement Helmet)
    add_header X-Real-IP $remote_addr;
    add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;

    # Rate limiting at nginx level (before Node.js)
    limit_req_zone $binary_remote_addr zone=auth_limit:10m rate=10r/m;
    limit_req_zone $binary_remote_addr zone=api_limit:10m  rate=100r/m;

    location /api/auth/login {
        limit_req zone=auth_limit burst=5 nodelay;
        proxy_pass http://auth_backend;
        include /etc/nginx/proxy_params;
    }

    location /api/ {
        limit_req zone=api_limit burst=20 nodelay;
        proxy_pass http://auth_backend;
        include /etc/nginx/proxy_params;

        # Forward real IP for rate limiting
        proxy_set_header X-Real-IP        $remote_addr;
        proxy_set_header X-Forwarded-For  $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }

    # Block common attack paths
    location ~* \.(php|asp|aspx|jsp)$ { return 404; }
    location ~ /\.                     { deny all; }
    location = /server-status          { deny all; }
}

# Redirect HTTP → HTTPS
server {
    listen 80;
    server_name auth.yourdomain.com;
    return 301 https://$server_name$request_uri;
}
```

---

### 5. Systemd Service

```ini
# /etc/systemd/system/secure-auth.service
[Unit]
Description=Secure Auth System
After=network.target postgresql.service redis.service
Requires=postgresql.service

[Service]
Type=simple
User=secure-auth
Group=secure-auth
WorkingDirectory=/opt/secure-auth

# Load secrets from file (not environment — visible in /proc)
EnvironmentFile=/run/secrets/secure-auth.env

ExecStart=/usr/bin/node src/server.js
Restart=always
RestartSec=5
StandardOutput=journal
StandardError=journal
SyslogIdentifier=secure-auth

# Security hardening
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
RestrictNamespaces=yes
RestrictSUIDSGID=yes
MemoryDenyWriteExecute=yes
LockPersonality=yes
RestrictRealtime=yes
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM

# Resource limits
LimitNOFILE=65536
MemoryMax=512M
CPUQuota=50%

[Install]
WantedBy=multi-user.target
```

```bash
# Deploy
sudo systemctl daemon-reload
sudo systemctl enable secure-auth
sudo systemctl start secure-auth
sudo journalctl -u secure-auth -f
```

---

### 6. Monitoring & Alerting

```yaml
# prometheus/alerts/secure-auth.yml
groups:
  - name: secure-auth
    rules:
      # Alert on high login failure rate
      - alert: HighLoginFailureRate
        expr: rate(http_requests_total{path="/api/auth/login",status="401"}[5m]) > 0.5
        for: 2m
        labels:
          severity: warning
        annotations:
          summary: "High login failure rate — possible brute force"

      # Alert on any token reuse detection (critical security event)
      - alert: RefreshTokenReuseDetected
        expr: increase(auth_token_reuse_total[1m]) > 0
        labels:
          severity: critical
        annotations:
          summary: "Refresh token reuse detected — possible session hijacking"

      # Alert when more than 10% of accounts are locked
      - alert: MassAccountLockout
        expr: (auth_locked_accounts / auth_total_accounts) > 0.1
        labels:
          severity: critical
        annotations:
          summary: "Mass account lockout — possible credential stuffing attack"
```

---

### 7. Backup Strategy

```bash
#!/bin/bash
# scripts/backup.sh — run daily via cron

set -euo pipefail

BACKUP_DIR="/opt/backups/secure-auth"
DATE=$(date +%Y%m%d_%H%M%S)
DB_NAME="secure_auth"
RETENTION_DAYS=30

mkdir -p "$BACKUP_DIR"

# Database backup (encrypted)
pg_dump "$DB_NAME" \
  | gzip \
  | openssl enc -aes-256-cbc -salt -pass env:BACKUP_ENCRYPTION_KEY \
  > "$BACKUP_DIR/db_${DATE}.sql.gz.enc"

# Verify backup is readable
openssl enc -d -aes-256-cbc -pass env:BACKUP_ENCRYPTION_KEY \
  -in "$BACKUP_DIR/db_${DATE}.sql.gz.enc" \
  | gunzip | head -5 > /dev/null && echo "Backup verified OK"

# Upload to S3
aws s3 cp "$BACKUP_DIR/db_${DATE}.sql.gz.enc" \
  "s3://your-backup-bucket/secure-auth/db_${DATE}.sql.gz.enc" \
  --sse aws:kms

# Prune old local backups
find "$BACKUP_DIR" -name "db_*.enc" -mtime +${RETENTION_DAYS} -delete

echo "Backup completed: db_${DATE}.sql.gz.enc"
```

---

### 8. bcrypt Round Calibration

Run this annually as hardware improves — target 250ms per hash:

```javascript
// scripts/calibrate-bcrypt.js
const bcryptjs = require('bcryptjs');

async function calibrate() {
  const TARGET_MS = 250;
  const testPassword = 'calibration-test-password';

  for (let rounds = 10; rounds <= 16; rounds++) {
    const start = Date.now();
    await bcryptjs.hash(testPassword, rounds);
    const duration = Date.now() - start;
    console.log(`Rounds ${rounds}: ${duration}ms ${duration >= TARGET_MS ? '← use this' : ''}`);
    if (duration >= TARGET_MS * 1.5) break;
  }
}

calibrate();
```

```bash
node scripts/calibrate-bcrypt.js
# Example output:
# Rounds 10: 91ms
# Rounds 11: 178ms
# Rounds 12: 354ms  ← use this
# Update BCRYPT_ROUNDS in production secrets accordingly
```

---

### 9. Security Audit Schedule

| Frequency | Task |
|-----------|------|
| Daily     | Review `security.log` for critical events |
| Weekly    | `npm audit` + update dependencies |
| Monthly   | Run `tests/pentest.js` against staging |
| Quarterly | Recalibrate bcrypt rounds (see above) |
| Annually  | Full penetration test by external team |
| On-demand | Rotate all secrets after any suspected breach |
