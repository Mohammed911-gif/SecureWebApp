# 🔐 Secure Web Application – SecureApp

[![Node.js](https://img.shields.io/badge/Node.js-18%2B-339933?logo=node.js&logoColor=white)](https://nodejs.org)
[![Express](https://img.shields.io/badge/Express-4.x-000000?logo=express&logoColor=white)](https://expressjs.com)
[![SQLite](https://img.shields.io/badge/SQLite-3-003B57?logo=sqlite&logoColor=white)](https://www.sqlite.org)
[![License](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

## 📖 Description

**SecureApp** is a secure web application developed as part of the **Application Security and Secure Code** course at **Middle East University – CyberSecurity Department**.

It demonstrates strong secure-coding practices and applies secure software development lifecycle principles, including:

- ✅ **STRIDE** threat modeling
- ✅ **DREAD** risk assessment
- ✅ Input validation & output sanitization
- ✅ AES-256-GCM encryption (data at rest)
- ✅ bcrypt password hashing
- ✅ Secure session management (cookies + JWT)
- ✅ Role-based access control (Admin / User)

---

## 🛠 Tech Stack

| Layer | Technology |
|-------|------------|
| **Frontend** | EJS templates + vanilla CSS (no framework — minimizes attack surface) |
| **Backend** | Node.js + Express.js |
| **Database** | SQLite (via `better-sqlite3`) — *easy to swap for MongoDB/Postgres* |
| **Authentication** | Express-session (primary) + JWT (HS256, for API clients) |
| **Password Hashing** | bcryptjs (12 rounds) |
| **Encryption** | AES-256-GCM (authenticated encryption) |
| **Deployment** | Render / Heroku / Railway / Local |

---

## ✨ Features

- 🧑‍💼 **User Registration / Login** with strong password policy
- 👤 **Role-based access**: Admin and User
- 🍪 **Secure session management** (httpOnly, secure, sameSite=strict)
- 🔑 **Password hashing** with bcrypt (12 rounds)
- 🔐 **AES-256-GCM encryption** for the user vault (sensitive data at rest)
- ✅ **Input validation & sanitization** (express-validator + DOMPurify)
- 📊 **STRIDE & DREAD** security models in `/docs`
- 🔍 **Code scanning** via CodeQL, Snyk, and `npm audit`
- 📜 **Audit logging** — every security event written to file + DB
- 🛡 **Account lockout** after 5 failed logins (15-minute lock)
- 🚧 **Rate limiting**: global 100/15min, login 5/15min, registration 3/hour
- 🪖 **Helmet** security headers: CSP, HSTS, X-Frame-Options, X-Content-Type-Options
- 🔒 **CSRF protection** with constant-time token comparison

---

## 🛡 Security Implementations

| Control | Implementation |
|---------|----------------|
| **Input Validation** | `express-validator` + `validator.js` (whitelist regex, length limits, email normalization) |
| **Output Sanitization** | `DOMPurify` + EJS auto-escape (`<%= %>`) — defense in depth |
| **Password Hashing** | `bcryptjs.hash(password, 12)` |
| **Encryption (at rest)** | AES-256-GCM with per-record random 96-bit IV + 128-bit auth tag |
| **Session Management** | `express-session` + SQLite store, regenerated on login, 30-min idle timeout |
| **Cookies** | `httpOnly`, `secure` (prod), `sameSite=strict`, custom name `sid` |
| **Headers** | `helmet()` with strict CSP, HSTS, `frameguard: deny`, `hidePoweredBy` |
| **CORS** | Whitelist-based via `ALLOWED_ORIGINS` env variable |
| **Rate Limiting** | `express-rate-limit` (general + per-endpoint policies) |
| **CSRF Protection** | Custom token middleware (constant-time compare with `crypto.timingSafeEqual`) |
| **Role-Based Authorization** | `requireRole('admin')` middleware + DB-level CHECK constraint |
| **SQL Injection Prevention** | 100% parameterized queries via `better-sqlite3` prepared statements |
| **Audit Logging** | `morgan` (HTTP) + custom file logger + `audit_log` DB table |

---

## 📁 Folder Structure

```
SecureWebApp/
├── src/
│   ├── server.js              # Main Express entry point
│   ├── routes/
│   │   ├── index.js           # Home page
│   │   ├── auth.js            # /auth/register, /auth/login, /auth/logout
│   │   ├── user.js            # /user/dashboard, /user/vault (encrypted secrets)
│   │   └── admin.js           # /admin/dashboard, /admin/users, /admin/audit
│   ├── middleware/
│   │   ├── auth.js            # requireAuth, requireRole, CSRF protection, JWT
│   │   ├── validation.js      # express-validator rules
│   │   └── rateLimiter.js     # express-rate-limit configs
│   ├── models/
│   │   └── db.js              # SQLite + prepared statements
│   ├── utils/
│   │   ├── encryption.js      # AES-256-GCM encrypt/decrypt
│   │   ├── sanitizer.js       # DOMPurify wrappers
│   │   └── logger.js          # Audit logger (file + DB)
│   └── views/                 # EJS templates
├── public/
│   └── css/style.css          # Styles
├── docs/
│   ├── STRIDE_Threat_Model.md # STRIDE document
│   └── DREAD_Risk_Assessment.md # DREAD document
├── scans/                     # Screenshots of CodeQL/Snyk reports
├── scripts/
│   └── generate-keys.js       # Generates SESSION/JWT/ENCRYPTION keys
├── .env.example               # Template — copy to .env
├── .gitignore
├── package.json
└── README.md
```

---

## ⚙️ Setup Instructions

### 1. Prerequisites
- Node.js ≥ 18.0.0
- npm ≥ 9.0.0

### 2. Clone & Install
```bash
git clone https://github.com/<your-username>/SecureWebApp.git
cd SecureWebApp
npm install
```

### 3. Generate Secrets & Configure Environment
```bash
node scripts/generate-keys.js
# Copy the printed values into a new .env file
cp .env.example .env
# Edit .env and paste the generated secrets
```

### 4. Run the App
```bash
# Development (auto-reload)
npm run dev

# Production
NODE_ENV=production npm start
```

The app will be available at **http://localhost:3000**.

### 5. Default Admin Credentials
After first run, a default admin is seeded:
- **Email:** `admin@meu.edu.jo`
- **Password:** `Admin@123456`

> ⚠️ **CHANGE THIS PASSWORD immediately in production.**

---

## 🧪 Testing the Security Features

### Test 1 — Brute Force Protection
Try 6 wrong passwords on `/auth/login`. The 6th attempt returns HTTP 429 and the account is locked for 15 minutes.

### Test 2 — XSS Prevention
Register with username `<script>alert(1)</script>`. The script tag is stripped by DOMPurify; EJS escapes any remaining output.

### Test 3 — SQL Injection
Try `' OR '1'='1` as the email. `better-sqlite3` treats the entire input as a single parameter; nothing is interpreted as SQL.

### Test 4 — IDOR
As User A, try to delete User B's vault item: `POST /user/vault/<B's-id>/delete`. The query returns 0 changes because of the `user_id` scope.

### Test 5 — Privilege Escalation
As a regular user, try `GET /admin/dashboard`. Returns 403 Forbidden.

### Test 6 — CSRF
Submit any POST without `_csrf` token. Returns 403 Forbidden.

---

## 🔐 Threat Modeling

Comprehensive threat analysis is provided in:
- 📄 **`docs/STRIDE_Threat_Model.md`** — STRIDE methodology with per-endpoint analysis + Data Flow Diagram
- 📄 **`docs/DREAD_Risk_Assessment.md`** — 14 threats scored on the DREAD scale with mitigations

### Summary
| Risk Level | Count | Status |
|------------|-------|--------|
| 🔴 High (35–50) | 3 | ✅ All mitigated in code |
| 🟡 Medium (20–34) | 11 | ✅ All mitigated in code |
| 🟢 Low (5–19) | 0 | — |

---

## 🔍 Code Scanning Tools Used

- [x] **GitHub CodeQL** — JavaScript security queries, scans on every push
- [x] **Snyk** — Dependency vulnerability scanning + license check
- [x] **npm audit** — Bundled with npm; run automatically on `npm install`
- [ ] SonarQube _(optional, if available)_
- [ ] Checkmarx _(optional, if available)_

Reports / screenshots are included in the `scans/` directory:
```
scans/
├── codeql-results.png
├── snyk-report.png
└── npm-audit.txt
```

### Setting up CodeQL (free for public repos)
1. Push your repo to GitHub (public).
2. Go to **Settings → Code security → Code scanning → Set up → CodeQL Analysis**.
3. GitHub will create `.github/workflows/codeql.yml` automatically.
4. Wait for the scan; results appear in the **Security** tab.

### Setting up Snyk
```bash
npm install -g snyk
snyk auth
snyk test
snyk test --json > scans/snyk-report.json
```

---

## 🚀 Deployment

### Option A: Render.com (recommended, free tier)
1. Push to GitHub.
2. Create a new **Web Service** on Render → connect your repo.
3. Build command: `npm install`
4. Start command: `npm start`
5. Add the env variables from `.env` in the Render dashboard.
6. Render auto-provisions HTTPS.

### Option B: Local Demo
```bash
git clone https://github.com/<your-username>/SecureWebApp.git
cd SecureWebApp
npm install
node scripts/generate-keys.js  # paste output into .env
cp .env.example .env            # edit with the generated keys
npm start
```

---

## 🎁 Bonus Features (+1 Mark)

- ✅ **Rate-limiting** — implemented for general, login, and registration endpoints.
- ⏳ **CAPTCHA** — optional. Can integrate `express-recaptcha` with Google reCAPTCHA v3.
- ⏳ **MFA** — optional. Can integrate `speakeasy` for TOTP-based 2FA.

---

## 📚 References

- [OWASP Top 10 (2021)](https://owasp.org/Top10/)
- [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/)
- [Microsoft STRIDE Threat Modeling](https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool-threats)
- [Node.js Security Best Practices](https://nodejs.org/en/docs/guides/security/)
- [Express Security Best Practices](https://expressjs.com/en/advanced/best-practice-security.html)
- [Helmet.js](https://helmetjs.github.io/)

---

## 👥 Team

| Name | Role | GitHub |
|------|------|--------|
| _Student 1_ | Backend / Security | `@username1` |
| _Student 2_ | Frontend / Threat Modeling | `@username2` |
| _Student 3_ | Testing / Code Scanning | `@username3` |

**Supervisor:** Dr. Noor Almi'ani
**Institution:** Middle East University – Faculty of Information Technology

---

## 📝 License

This project is licensed under the MIT License — see [LICENSE](LICENSE) for details.
Educational use; no warranty.
