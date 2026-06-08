# DREAD Risk Assessment Report

## Application Name: Secure Web Application (SecureApp)
## Course: Application Security – MEU CyberSecurity Department
## Date: 2025

---

## 1. DREAD Scoring Methodology

Each threat is rated 1 (lowest) to 10 (highest) across five categories:

| Letter | Meaning | Question Answered |
|--------|---------|-------------------|
| **D** | Damage Potential | How bad would an attack be if successful? |
| **R** | Reproducibility | How easy is it to reproduce the attack? |
| **E** | Exploitability | How much skill/effort is required? |
| **A** | Affected Users | How many users are impacted? |
| **D** | Discoverability | How easy is it to discover the vulnerability? |

**Total Score = D + R + E + A + D**  (Max 50)

| Total Score | Risk Level |
|-------------|------------|
| 35 – 50 | **High** |
| 20 – 34 | **Medium** |
| 5 – 19 | **Low** |

---

## 2. Risk Matrix

| # | Threat | D | R | E | A | D | **Total (Max 50)** | **Risk Level** |
|---|--------|---|---|---|---|---|--------------------|----------------|
| 1 | SQL Injection on auth/vault routes | 8 | 7 | 8 | 9 | 8 | **40** | **High** |
| 2 | Session Hijacking via stolen cookies | 8 | 6 | 5 | 7 | 7 | **33** | **Medium** |
| 3 | Cross-Site Scripting (Stored XSS) | 7 | 5 | 5 | 8 | 6 | **31** | **Medium** |
| 4 | Cross-Site Request Forgery (CSRF) | 7 | 6 | 6 | 6 | 7 | **32** | **Medium** |
| 5 | Brute-Force Login | 6 | 8 | 7 | 5 | 9 | **35** | **High** |
| 6 | Insecure Direct Object Reference (IDOR) | 7 | 8 | 7 | 6 | 6 | **34** | **Medium** |
| 7 | Privilege Escalation (User → Admin) | 9 | 4 | 4 | 8 | 5 | **30** | **Medium** |
| 8 | Sensitive Data Exposure (DB theft) | 9 | 3 | 3 | 9 | 4 | **28** | **Medium** |
| 9 | Information Disclosure (Stack Traces) | 4 | 8 | 8 | 5 | 9 | **34** | **Medium** |
| 10 | DoS via large request bodies | 5 | 7 | 8 | 7 | 8 | **35** | **High** |
| 11 | User Enumeration (login response) | 3 | 9 | 9 | 4 | 9 | **34** | **Medium** |
| 12 | Weak password acceptance | 6 | 7 | 7 | 5 | 6 | **31** | **Medium** |
| 13 | Clickjacking (no X-Frame-Options) | 5 | 6 | 5 | 6 | 5 | **27** | **Medium** |
| 14 | Insecure password storage (plaintext) | 10| 1 | 1 | 9 | 1 | **22** | **Medium** |

---

## 3. Detailed Threat Analysis & Mitigations

### 🔴 HIGH RISK Threats

#### T1 — SQL Injection (Score: 40)
- **Why it scores high:** Discovery is easy (any input field) and damage is catastrophic (full DB read/write).
- **How mitigated in our app:**
  - All DB access goes through `better-sqlite3` **prepared statements** in `src/models/db.js`.
  - There is **no string concatenation** of user input into SQL anywhere in the codebase.
  - Verification: `grep -rn "db.prepare\|db.exec" src/` shows every query uses `?` placeholders.
- **Residual risk:** Low.

#### T5 — Brute-Force Login (Score: 35)
- **Why it scores high:** Trivially scripted; weak passwords are common.
- **How mitigated:**
  - `loginLimiter` (express-rate-limit) — 5 attempts / 15 min per IP.
  - DB-level counter (`failed_login_attempts`) → account locked for 15 min after 5 failures.
  - Strong password policy enforced at registration.
- **Residual risk:** Low. (Distributed credential stuffing across many IPs is a residual concern → optional CAPTCHA for bonus marks.)

#### T10 — DoS via Large Bodies (Score: 35)
- **How mitigated:**
  - `express.json({ limit: '10kb' })` and `express.urlencoded({ limit: '10kb' })` reject oversized payloads with HTTP 413.
  - Helmet + rate limiter add additional layers.
- **Residual risk:** Low at the application layer; network-layer DoS requires a CDN/WAF.

---

### 🟡 MEDIUM RISK Threats

#### T2 — Session Hijacking (Score: 33)
- **Mitigations:**
  - Cookies set with `httpOnly`, `secure` (in production), `sameSite=strict`, custom name `sid`.
  - Session ID regenerated on login (`req.session.regenerate`).
  - 30-minute idle expiry with `rolling: true`.
  - Audit log records every login with IP/user-agent for anomaly detection.
- **Residual risk:** Requires HTTPS to fully eliminate cookie theft via network sniffing.

#### T3 — XSS (Stored) (Score: 31)
- **Mitigations (defense in depth):**
  1. **EJS auto-escape** with `<%= %>` (used everywhere, never `<%- %>` on user input).
  2. **DOMPurify** sanitization on free-form fields (`stripAllHTML()` for usernames/labels).
  3. **Helmet CSP** blocks inline/external scripts: `script-src 'self'`.
  4. **`httpOnly` cookies** prevent JS-based session theft even if XSS lands.

#### T4 — CSRF (Score: 32)
- **Mitigations:**
  - Custom CSRF middleware in `src/middleware/auth.js` (`csrfProtection`).
  - Token stored in session, embedded as hidden `<input name="_csrf">` in every form.
  - Token verified with `crypto.timingSafeEqual` (constant-time compare) on every POST/PUT/DELETE.
  - Cookies set `sameSite=strict` — browser blocks cross-origin cookie attachment.

#### T6 — IDOR (Score: 34)
- **Mitigations:**
  - Every "owned" resource query is **scoped by `user_id`**: `WHERE id = ? AND user_id = ?`.
  - Example: `queries.deleteSecret.run(id, req.session.user.id)` — even if a user guesses another secret's `id`, the DELETE affects 0 rows.

#### T7 — Privilege Escalation (Score: 30)
- **Mitigations:**
  - `requireRole('admin')` on every admin route.
  - `role` column declared as `CHECK(role IN ('user','admin'))` — DB enforces enum.
  - Registration always hardcodes `'user'` server-side — `role` is never read from the request body.

#### T8 — Sensitive Data Exposure (Score: 28)
- **Mitigations:**
  - Vault values: AES-256-**GCM** with per-record random IV + 128-bit auth tag.
  - Passwords: bcrypt (cost factor 12).
  - Encryption key stored in `.env` (gitignored), not in source.
  - `.env.example` provided so real keys never end up in version control.

#### T9 — Stack Trace Disclosure (Score: 34)
- **Mitigations:**
  - Global error handler (`server.js`) renders generic `error.ejs` in production.
  - `NODE_ENV=production` toggles error verbosity.
  - Helmet hides `X-Powered-By: Express`.

#### T11 — User Enumeration (Score: 34)
- **Mitigations:**
  - Login error is **always** `"Invalid email or password."` — same response whether the email exists or not.
  - Registration error is `"Registration failed. The email or username may already be in use."` — does not specify which.
  - Dummy `bcrypt.compare` runs even when the user is not found → defeats timing-based enumeration.

#### T12 — Weak Passwords (Score: 31)
- **Mitigations:**
  - `registerValidation` requires: ≥8 chars, uppercase, lowercase, digit, special char.
  - HTML5 `pattern` attribute as client-side hint (server validation is authoritative).

#### T13 — Clickjacking (Score: 27)
- **Mitigations:**
  - Helmet `frameguard: { action: 'deny' }` → `X-Frame-Options: DENY`.
  - CSP `frame-ancestors 'none'`.

#### T14 — Plaintext Password Storage (Score: 22 — but Damage=10)
- **Mitigations:**
  - bcrypt with 12 rounds. **No plaintext ever touches the DB.**
  - Discovery & reproducibility are 1 because attack requires DB access; *if* an attacker gets the DB, all hashes are still computationally expensive to crack.

---

## 4. Mitigation Summary (Top Patterns)

| Threat | Mitigation Pattern in Code |
|--------|----------------------------|
| SQL Injection | `db.prepare(...)` + `?` placeholders — no string concatenation |
| XSS | EJS `<%= %>` + DOMPurify + Helmet CSP |
| Session Hijack | `httpOnly` + `secure` + `sameSite=strict` cookies, regenerate on login |
| CSRF | Per-session token, constant-time compare on every state change |
| Brute Force | `express-rate-limit` + account lockout |
| IDOR | All queries scoped by `user_id` |
| Privilege Escalation | `requireRole` middleware + DB CHECK constraint |
| Data Exposure | AES-256-GCM (at rest), bcrypt (passwords), HTTPS (in transit) |

---

## 5. Risk Mitigation Strategy

### High Risks → **Fix before release** (must be present in code)
- ✅ **SQL Injection (40)** — Prepared statements implemented in `src/models/db.js`.
- ✅ **Brute-Force (35)** — `loginLimiter` + account lockout in `src/routes/auth.js`.
- ✅ **DoS via large bodies (35)** — `express.json({ limit: '10kb' })` in `src/server.js`.

### Medium Risks → **Monitor and patch**
- ✅ Session hijack, XSS, CSRF, IDOR, privilege escalation, info disclosure, user enumeration, weak passwords, clickjacking, plaintext storage — all addressed in code with continuous monitoring via the audit log.

### Low Risks → **Accept or monitor**
- Threats that depend on infrastructure compromise (host OS, npm supply chain) are tracked via:
  - `npm audit` (run automatically on `npm install`).
  - **Snyk** SCA scan (results in `scans/snyk-report.png`).
  - **CodeQL** SAST scan (results in `scans/codeql-results.png`).

---

## 6. Quick Reference Card

```
┌─────────────────────────────────────────────────────────┐
│                     RISK SUMMARY                         │
├─────────────────────────────────────────────────────────┤
│  HIGH    (35-50):  SQLi, BruteForce, DoS-LargeBody      │
│  MEDIUM  (20-34):  Session Hijack, XSS, CSRF, IDOR,     │
│                    PrivEsc, Data Exposure, Stack Trace, │
│                    UserEnum, WeakPwd, Clickjack,        │
│                    Plaintext Pwd                        │
│  LOW     (5-19):   (none unmitigated)                   │
├─────────────────────────────────────────────────────────┤
│  Total threats analyzed:   14                            │
│  High after mitigation:     0                            │
│  Medium after mitigation:   0  (all reduced)             │
│  Acceptable residual risk:  ✅                           │
└─────────────────────────────────────────────────────────┘
```

---

## 7. References

1. Microsoft DREAD Risk Assessment Model — https://learn.microsoft.com/en-us/previous-versions/commerce-server/ee823878(v=cs.20)
2. OWASP Risk Rating Methodology — https://owasp.org/www-community/OWASP_Risk_Rating_Methodology
3. NIST SP 800-30 Rev. 1 — Guide for Conducting Risk Assessments
