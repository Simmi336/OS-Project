# OS-Level Authentication Integration — PAM & Beyond

## Overview

This document explains how the secure auth system can interface with
OS-level authentication frameworks, primarily **Linux PAM** (Pluggable
Authentication Modules) and related mechanisms.

---

## 1. What is PAM?

PAM (Pluggable Authentication Modules, RFC-defined in Linux-PAM) is a
framework that decouples authentication logic from applications. Instead
of every application implementing its own auth, they call into PAM, which
delegates to pluggable modules:

```
Application
    │
    ▼
 libpam.so          ← The PAM library (syscall interface)
    │
    ├── pam_unix.so     ← /etc/shadow password check
    ├── pam_google_authenticator.so  ← TOTP (integrates with our MFA)
    ├── pam_faillock.so ← Account lockout (mirrors our DB lockout)
    ├── pam_tally2.so   ← Failed attempt counter
    └── pam_ldap.so     ← LDAP/Active Directory integration
```

PAM uses four module types:
- **auth**    — Verify identity (password, MFA)
- **account** — Check account validity (expiry, lockout)
- **session** — Setup/teardown session (mount home, audit log)
- **password** — Password change rules (complexity, history)

---

## 2. How Our System Maps to PAM Concepts

| Our System                    | PAM Equivalent              |
|-------------------------------|-----------------------------|
| `bcrypt` password hashing     | `pam_unix` + `/etc/shadow`  |
| Account lockout (DB + Redis)  | `pam_faillock` / `pam_tally2` |
| TOTP MFA (`speakeasy`)        | `pam_google_authenticator`  |
| Role checks (RBAC)            | `pam_wheel` / `pam_listfile`|
| Audit log (`audit_logs` table)| `pam_audit` / Linux audit daemon |
| Session management (JWT)      | PAM session modules         |

---

## 3. Node.js ↔ PAM Integration

To call PAM from Node.js, use the `authenticate` package which wraps
`libpam` via a native addon:

```bash
npm install authenticate-pam
```

```javascript
/**
 * PAM AUTHENTICATION BRIDGE
 * =========================
 * Delegates credential verification to the OS PAM stack.
 * Use case: SSO with system accounts, enterprise Linux deployments
 * where users are managed via LDAP/AD mapped to local users.
 *
 * SECURITY NOTE:
 *  - The Node process needs sufficient privileges to call PAM
 *  - Run as a dedicated service account, NOT root
 *  - PAM errors must NOT be propagated to the client (enumeration risk)
 *  - Always fall back to DB auth if PAM is unavailable
 */

const pam = require('authenticate-pam');
const { promisify } = require('util');
const logger = require('./utils/logger');

// Promisify the callback-based PAM authenticate function
const pamAuthenticate = promisify(pam.authenticate);

/**
 * Verify credentials against the OS PAM stack.
 *
 * @param {string} username - System username
 * @param {string} password - Plaintext password (PAM handles hashing)
 * @param {string} service  - PAM service name (maps to /etc/pam.d/<service>)
 * @returns {boolean}
 */
const verifyWithPam = async (username, password, service = 'secure-auth') => {
  try {
    await pamAuthenticate(username, password, { serviceName: service });
    logger.authEvent('PAM_AUTH_SUCCESS', null, null, { username, service });
    return true;
  } catch (err) {
    // PAM returns specific error codes — log internally, return generic false
    logger.warn('PAM authentication failed', {
      service,
      // Never log the reason publicly (enumeration risk)
      pamError: err.message,
    });
    return false;
  }
};

module.exports = { verifyWithPam };
```

---

## 4. PAM Configuration File

Create `/etc/pam.d/secure-auth`:

```pam
# /etc/pam.d/secure-auth
# PAM configuration for the secure-auth Node.js application
#
# Stack order matters — modules are evaluated top to bottom.
# [required]  — Must pass; failure continues stack (no short-circuit)
# [requisite] — Must pass; failure stops stack immediately
# [sufficient]— If passes, skip remaining; if fails, continue

# ── AUTHENTICATION ────────────────────────────────────────────────
# 1. Check account lockout BEFORE password (saves bcrypt CPU on locked accounts)
auth    required      pam_faillock.so preauth silent deny=5 unlock_time=1800

# 2. Verify password against /etc/shadow (bcrypt-stored system passwords)
auth    [success=2 default=ignore] pam_unix.so nullok

# 3. If unix auth fails, try LDAP (for AD-joined machines)
auth    [success=1 default=ignore] pam_ldap.so use_first_pass

# 4. If all auth fails, record the failure
auth    [default=die]  pam_faillock.so authfail

# 5. Require TOTP MFA (Google Authenticator compatible — same as our speakeasy)
# auth  required      pam_google_authenticator.so secret=/etc/auth-secrets/${USER} nullok

# ── ACCOUNT ────────────────────────────────────────────────────────
# Enforce account expiry, password age, and lockout state
account required      pam_unix.so
account required      pam_faillock.so

# ── SESSION ─────────────────────────────────────────────────────────
# Log session open/close to the Linux audit daemon
session required      pam_unix.so
session optional      pam_audit.so

# ── PASSWORD ─────────────────────────────────────────────────────────
# Enforce complexity and history on password changes via PAM
password requisite    pam_pwquality.so retry=3 minlen=12 dcredit=-1 ucredit=-1 ocredit=-1 lcredit=-1
password required     pam_unix.so use_authtok shadow sha512 rounds=65536
```

---

## 5. Buffer Overflow Prevention (Low-Level Integration)

When bridging to native C libraries (like `libpam`), buffer overflow is
a real concern. Here's how we mitigate it:

### In Node.js / V8
- V8 manages memory with a garbage-collected heap — no raw pointer arithmetic
- `Buffer.from(str)` is bounds-checked; never use deprecated `new Buffer(size)`
- Input size limits enforced at the Express layer (10kb body limit) before
  any data reaches native code

### In the PAM Native Addon (`authenticate-pam`)
```c
// SAFE: Use strncpy with explicit bounds, never strcpy
char username_buf[256];
strncpy(username_buf, username_from_js, sizeof(username_buf) - 1);
username_buf[sizeof(username_buf) - 1] = '\0';  // Guaranteed null-termination

// UNSAFE (never do this):
// strcpy(username_buf, username_from_js);  // No bounds check!
```

### Compiler-level protections we rely on:
```bash
# Verify the native addon was compiled with stack protection
objdump -d node_modules/authenticate-pam/build/Release/authenticate_pam.node \
  | grep -c "stack_chk"   # Should be > 0

# Check for ASLR (Address Space Layout Randomization) on the host
cat /proc/sys/kernel/randomize_va_space   # Should be 2 (full randomization)

# Check for NX bit (non-executable stack)
readelf -l /proc/$(pgrep node)/exe | grep -i gnu_stack  # Should show RW, not RWE
```

### Linux Security Modules (additional defense):
```bash
# AppArmor profile to confine the Node.js process
# /etc/apparmor.d/secure-auth-node
/usr/bin/node {
  # Allow reading app source
  /opt/secure-auth/src/** r,

  # Allow writing logs only
  /opt/secure-auth/logs/** w,

  # Deny network access to unexpected hosts
  network tcp,

  # Deny raw socket access (prevents packet injection)
  deny network raw,

  # Allow PAM socket
  /run/systemd/private/** rw,

  # Deny /proc/sysrq-trigger (prevents reboot attacks)
  deny /proc/sysrq-trigger w,
}
```

---

## 6. Privilege Escalation Prevention at OS Level

```bash
# Run the Node.js service as a dedicated non-root user
useradd -r -s /sbin/nologin -d /opt/secure-auth secure-auth-svc

# Drop capabilities — only keep what's needed
# CAP_NET_BIND_SERVICE: bind to ports < 1024 (if needed)
# All others dropped
setcap cap_net_bind_service=ep /usr/bin/node

# Systemd service hardening
# /etc/systemd/system/secure-auth.service
[Service]
User=secure-auth-svc
Group=secure-auth-svc
NoNewPrivileges=true          # Process can never gain privileges
ProtectSystem=strict          # /usr, /boot, /etc read-only
ProtectHome=true              # No access to /home
PrivateTmp=true               # Isolated /tmp
RestrictSUIDSGID=true         # Prevent SUID/SGID bits
MemoryDenyWriteExecute=true   # No JIT in unexpected contexts
RestrictNamespaces=true       # No namespace manipulation
SystemCallFilter=@system-service  # Whitelist of allowed syscalls
```

---

## 7. Integration Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                    CLIENT APPLICATION                        │
└──────────────────────────┬──────────────────────────────────┘
                           │ HTTPS / JWT
┌──────────────────────────▼──────────────────────────────────┐
│              SECURE AUTH NODE.JS SERVICE                     │
│                                                              │
│   1. Validate JWT (stateless)                                │
│   2. Check Redis denylist                                    │
│   3. DB: account status, lockout                             │
│   4. [Optional] PAM bridge for system account auth           │
│   5. RBAC enforcement                                        │
└──────┬─────────────────────────────────────────────┬────────┘
       │ SQL (parameterized)                          │ libpam
┌──────▼────────┐                          ┌─────────▼───────┐
│  PostgreSQL   │                          │   Linux PAM     │
│  - users      │                          │   - pam_unix    │
│  - sessions   │                          │   - pam_ldap    │
│  - audit_logs │                          │   - faillock    │
└───────────────┘                          └─────────────────┘
```

---

## 8. When to Use PAM Integration

| Scenario                          | Recommendation              |
|-----------------------------------|-----------------------------|
| Pure web app, self-managed users  | Use our DB-only auth (default) |
| Enterprise with Active Directory  | Add PAM + `pam_ldap`        |
| Mixed web + SSH users             | PAM bridge (unified creds)  |
| High-security government systems  | PAM + smart card (pam_pkcs11)|
| Consumer SaaS                     | Social OAuth + our TOTP MFA |

---

## Summary

Our Node.js auth system and Linux PAM are complementary:
- PAM handles OS-level, system-account authentication
- Our system handles web tokens, MFA, RBAC, and audit logging
- They share concepts (lockout, MFA, complexity rules) that can be
  synchronized for a unified security posture
- Buffer overflow protection comes from multiple layers: V8 memory safety,
  input length limits, compiler stack canaries, ASLR, and AppArmor
