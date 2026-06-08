# STRIDE Threat Modeling Report

## Application Name: Secure Web Application (SecureApp)
## Team Members: [Add your team names here]
## Course: Application Security – MEU CyberSecurity Department
## Date: 2025

---

## 1. Application Overview

**SecureApp** is a multi-role web application built with **Node.js, Express, EJS, and SQLite**. It provides:

- User registration and authentication (session + JWT)
- Role-based access control (Admin / User)
- An **encrypted vault** for storing sensitive user data (AES-256-GCM)
- Administrative user management
- Comprehensive audit logging

---

## 2. Data Flow Diagram (DFD)

```
   ┌─────────────┐                  ┌──────────────────┐
   │   Browser   │  ── HTTPS ───▶   │  Express Server  │
   │   (User)    │  ◀──Response──   │  (Node.js)       │
   └─────────────┘                  └────────┬─────────┘
                                             │
                  ┌──────────────────────────┼──────────────────────────┐
                  │                          │                          │
                  ▼                          ▼                          ▼
         ┌────────────────┐         ┌────────────────┐         ┌────────────────┐
         │ Auth Middleware│         │ SQLite DB      │         │ Encryption     │
         │ (Session/JWT)  │         │ (users,        │         │ (AES-256-GCM)  │
         │                │         │  secrets,      │         │                │
         │                │         │  audit_log)    │         │                │
         └────────────────┘         └────────────────┘         └────────────────┘
                                             │
                                             ▼
                                    ┌────────────────┐
                                    │  Audit Log     │
                                    │  (file + DB)   │
                                    └────────────────┘

  Trust Boundaries:
  ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─
  • Internet  ↔  Express Server      (network boundary)
  • Express   ↔  Database/Filesystem (privilege boundary)
```

---

## 3. Threat Identification (STRIDE per element)

| Threat Category | Description | Potential Impact | Mitigation Strategies |
|-----------------|-------------|------------------|------------------------|
| **Spoofing** | Attacker impersonates a legitimate user by stealing or guessing credentials. | Unauthorized account access, data theft. | bcrypt password hashing (12 rounds), strong password policy, rate limiting on login (5/15 min), account lockout, session regeneration after login, secure HttpOnly cookies, JWT signed with HS256. |
| **Tampering** | Attacker modifies data in transit or at rest (e.g., changing role from "user" to "admin", altering DB rows). | Privilege escalation, data integrity loss. | Parameterized SQL queries (prevents SQL injection), HTTPS in production (HSTS via Helmet), AES-256-**GCM** authenticated encryption (auth tag detects tampering), input validation (express-validator), CSRF tokens on all state-changing requests. |
| **Repudiation** | A user denies performing an action (e.g., "I didn't delete those records"). | Inability to investigate incidents, legal/compliance issues. | All security events logged to `audit.log` file AND `audit_log` table with user_id, IP, user-agent, timestamp; morgan HTTP access logs; logs include both success and failure events. |
| **Information Disclosure** | Sensitive data (passwords, secrets, error details) is leaked. | Privacy violation, account compromise, attacker reconnaissance. | Passwords stored as bcrypt hashes (never plaintext), vault values encrypted with AES-256-GCM, generic error messages (no stack traces in production), generic auth errors prevent user-enumeration, `.env` file gitignored, Helmet hides `X-Powered-By`. |
| **Denial of Service** | Attacker floods the application or exhausts its resources. | Service unavailability for legitimate users. | `express-rate-limit` middleware (global 100 req / 15min, login 5 req / 15min, registration 3 / hour), request body size limit (10 KB), bcrypt cost factor balanced (12), connection pooling via better-sqlite3. |
| **Elevation of Privilege** | A regular user gains admin privileges. | Full administrative compromise. | `requireRole('admin')` middleware on every admin route, `role` field validated as ENUM in DB (`CHECK(role IN ('user','admin'))`), no user-controlled role assignment at registration (always set server-side to `'user'`), CSRF protection on promotion endpoint, IDOR protection (queries scoped by `user_id`). |

---

## 4. STRIDE Categories — Quick Reference

| Threat Type | Description | Example in Our App | Mitigation |
|-------------|-------------|--------------------|------------|
| **S**poofing | Impersonating another user | Stealing session cookie to log in as admin | `httpOnly`, `secure`, `sameSite=strict` cookies; session regeneration after login |
| **T**ampering | Modifying data in transit or storage | Changing `?id=1` to `?id=2` to view another user's vault | Parameterized queries scoped by `user_id`; AES-GCM authenticated encryption |
| **R**epudiation | Denying actions performed | Admin denies deleting a user account | `audit_log` table records every admin action with timestamp + IP |
| **I**nformation Disclosure | Leaking sensitive data | Stack trace in error page reveals DB schema | Generic 500 page in production; encrypted vault; bcrypt passwords |
| **D**enial of Service | Making app unavailable | Brute-forcing login endpoint with millions of attempts | `loginLimiter` (5 attempts/15min), account lockout, body size limit |
| **E**levation of Privilege | Gaining unauthorized access | A user POSTs to `/admin/users/X/promote` | `requireRole('admin')` middleware blocks request before reaching handler |

---

## 5. Detailed Threat Analysis (per attack surface)

### 5.1 Registration Endpoint `/auth/register`

| STRIDE | Threat | Mitigation in code |
|--------|--------|--------------------|
| S | Account creation spam / bots | `registerLimiter` (3/hour per IP) |
| T | Weak passwords stored | `registerValidation` requires 8+ chars, mixed case, number, special char |
| I | User enumeration via "email exists" error | Generic error: "Registration failed. The email or username may already be in use." |
| E | Self-assigning admin role via form field | Server hardcodes `role='user'` in `queries.insertUser.run(...,'user')` |

### 5.2 Login Endpoint `/auth/login`

| STRIDE | Threat | Mitigation in code |
|--------|--------|--------------------|
| S | Brute-force password guessing | `loginLimiter` (5/15min) + DB-tracked `failed_login_attempts` + auto-lock |
| S | Timing attack to enumerate users | Dummy bcrypt.compare runs even when user not found |
| T | Session fixation | `req.session.regenerate()` after successful login issues a new session ID |
| I | "Wrong password" vs "User not found" reveals registered emails | Single generic error: "Invalid email or password." |

### 5.3 Vault Endpoints `/user/vault`

| STRIDE | Threat | Mitigation in code |
|--------|--------|--------------------|
| T | Modifying ciphertext to alter decrypted value | AES-GCM auth tag — `decipher.final()` throws on tampering |
| I | Vault values readable in DB | All values AES-256-GCM encrypted with random IV |
| E | User A deletes/reads User B's secret (IDOR) | `WHERE id = ? AND user_id = ?` in every query |
| R | User denies adding/deleting a secret | `dbAudit({...VAULT_ADD/VAULT_DELETE})` records each operation |

### 5.4 Admin Endpoints `/admin/*`

| STRIDE | Threat | Mitigation in code |
|--------|--------|--------------------|
| E | Regular user accesses admin pages | `requireRole('admin')` middleware on entire router |
| T | CSRF attack — admin tricked into deleting users | `csrfProtection` middleware verifies token on every POST |
| R | Admin denies privileged action | Every admin POST logged: `ADMIN_DELETE_USER`, `ADMIN_PROMOTE_USER` |
| E | Admin deletes their own account leaving no admins | Server-side check: `if (id === req.session.user.id) → 400` |

---

## 6. STRIDE Diagram

```
┌────────────────────────────────────────────────────────────────────┐
│                     ATTACK SURFACE MAP                              │
├────────────────────────────────────────────────────────────────────┤
│                                                                    │
│   Internet                                                         │
│       │                                                            │
│       │  [S] Spoofing here: stolen cookies, credential stuffing    │
│       │  [D] DoS here:      HTTP flood, slowloris                  │
│       │                                                            │
│       ▼                                                            │
│   ┌────────────────────┐                                           │
│   │ Express Server     │                                           │
│   │ ┌────────────────┐ │  [T] Tampering: SQLi, parameter mods      │
│   │ │ Auth/CSRF      │ │  [I] Info Disclosure: stack traces,       │
│   │ │ Middleware     │ │      verbose errors                        │
│   │ └───────┬────────┘ │                                           │
│   │         │          │                                           │
│   │ ┌───────▼────────┐ │  [E] Elevation of Privilege:              │
│   │ │ Route Handler  │ │      bypass RBAC, IDOR                    │
│   │ └───────┬────────┘ │                                           │
│   └─────────┼──────────┘                                           │
│             │                                                       │
│             ▼                                                       │
│   ┌────────────────────┐                                           │
│   │ SQLite Database    │  [T] Tampering: direct file modification  │
│   │ + Filesystem       │  [I] Info Disclosure: unencrypted secrets │
│   └────────────────────┘  [R] Repudiation: no audit trail          │
│                                                                    │
└────────────────────────────────────────────────────────────────────┘
```

---

## 7. Notes

- All STRIDE threats above have corresponding DREAD scores in `DREAD_Risk_Assessment.md`.
- The application uses **defense in depth** — multiple controls overlap (e.g., XSS is mitigated by EJS auto-escape + Helmet CSP + DOMPurify + input validation).
- Threats that fall **outside the application boundary** (e.g., compromised hosting infrastructure, supply chain attacks on npm packages) are addressed at deployment time via dependency scanning (Snyk, `npm audit`) and CodeQL/SonarQube SAST scans.

---

## 8. References

1. Microsoft STRIDE Threat Modeling — https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool-threats
2. OWASP Top 10 (2021) — https://owasp.org/Top10/
3. NIST SP 800-53 Rev. 5 — Security and Privacy Controls
