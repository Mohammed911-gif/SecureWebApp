/**
 * Authentication Routes
 * /auth/register, /auth/login, /auth/logout
 */

const express = require('express');
const bcrypt = require('bcryptjs');
const router = express.Router();

const { queries } = require('../models/db');
const { auditLog, dbAudit } = require('../utils/logger');
const { generateToken } = require('../utils/encryption');
const { redirectIfAuthenticated, issueJWT, csrfProtection } = require('../middleware/auth');
const { loginLimiter, registerLimiter } = require('../middleware/rateLimiter');
const {
    registerValidation,
    loginValidation,
    handleValidationErrors
} = require('../middleware/validation');

// ============================================================
// GET /auth/register
// ============================================================
router.get('/register', redirectIfAuthenticated, csrfProtection, (req, res) => {
    res.render('register', { errors: [], old: {}, success: null });
});

// ============================================================
// POST /auth/register
// ============================================================
router.post(
    '/register',
    registerLimiter,
    csrfProtection,
    registerValidation,
    handleValidationErrors('register', { success: null }),
    async (req, res, next) => {
        try {
            const { username, email, password } = req.body;

            // Check duplicates
            const existingEmail = queries.findUserByEmail.get(email);
            const existingUser = queries.findUserByUsername.get(username);

            if (existingEmail || existingUser) {
                // Generic error to avoid user enumeration (Info Disclosure)
                return res.status(400).render('register', {
                    errors: [{ msg: 'Registration failed. The email or username may already be in use.' }],
                    old: { username, email },
                    success: null
                });
            }

            // Hash password with bcrypt
            const rounds = parseInt(process.env.BCRYPT_ROUNDS || '12', 10);
            const hash = await bcrypt.hash(password, rounds);

            const info = queries.insertUser.run(username, email, hash, 'user');
            const userId = info.lastInsertRowid;

            auditLog('AUTH', `New user registered: ${username} (${email})`);
            dbAudit({ userId, action: 'REGISTER', req, success: true });

            return res.render('register', {
                errors: [],
                old: {},
                success: 'Account created successfully. You can now log in.'
            });
        } catch (err) {
            auditLog('ERROR', `Registration error: ${err.message}`);
            next(err);
        }
    }
);

// ============================================================
// GET /auth/login
// ============================================================
router.get('/login', redirectIfAuthenticated, csrfProtection, (req, res) => {
    const error = req.query.error;
    let message = null;
    if (error === 'auth_required') message = 'Please log in to continue.';
    if (error === 'session_expired') message = 'Your session has expired.';
    res.render('login', { errors: [], old: {}, message });
});

// ============================================================
// POST /auth/login
// ============================================================
router.post(
    '/login',
    loginLimiter,
    csrfProtection,
    loginValidation,
    handleValidationErrors('login', { message: null }),
    async (req, res, next) => {
        try {
            const { email, password } = req.body;
            const user = queries.findUserByEmail.get(email);

            // Generic error (no user enumeration)
            const genericError = () => res.status(401).render('login', {
                errors: [{ msg: 'Invalid email or password.' }],
                old: { email },
                message: null
            });

            if (!user) {
                // Still run bcrypt to prevent timing attacks
                await bcrypt.compare(password, '$2b$12$abcdefghijklmnopqrstuv');
                auditLog('AUTH', `Failed login (unknown user) — email: ${email} — IP: ${req.ip}`);
                dbAudit({ action: 'LOGIN_FAILED', req, success: false, details: `Unknown email: ${email}` });
                return genericError();
            }

            // Check lockout
            if (user.locked_until) {
                const lockedUntil = new Date(user.locked_until);
                if (lockedUntil > new Date()) {
                    auditLog('SECURITY', `Login attempt on locked account: ${user.email}`);
                    return res.status(403).render('login', {
                        errors: [{ msg: 'Account temporarily locked due to too many failed attempts. Try again later.' }],
                        old: { email },
                        message: null
                    });
                }
            }

            const valid = await bcrypt.compare(password, user.password_hash);
            if (!valid) {
                queries.incrementFailedAttempts.run(user.id);
                const updated = queries.findUserByEmail.get(email);
                if (updated.failed_login_attempts >= 5) {
                    queries.lockAccount.run(user.id);
                    auditLog('SECURITY', `Account locked: ${user.email} after 5 failed attempts`);
                }
                dbAudit({ userId: user.id, action: 'LOGIN_FAILED', req, success: false });
                return genericError();
            }

            // Successful login — regenerate session to prevent fixation
            req.session.regenerate((err) => {
                if (err) return next(err);

                queries.updateLastLogin.run(user.id);

                req.session.user = {
                    id: user.id,
                    username: user.username,
                    email: user.email,
                    role: user.role
                };
                req.session.csrfToken = generateToken(32);

                // Also issue a JWT (demonstration — could be used for API clients)
                const token = issueJWT(user);
                res.cookie('jwt', token, {
                    httpOnly: true,
                    secure: process.env.NODE_ENV === 'production',
                    sameSite: 'strict',
                    maxAge: 15 * 60 * 1000
                });

                auditLog('AUTH', `Successful login: ${user.username} (${user.role})`);
                dbAudit({ userId: user.id, action: 'LOGIN_SUCCESS', req, success: true });

                const target = user.role === 'admin' ? '/admin/dashboard' : '/user/dashboard';
                res.redirect(target);
            });
        } catch (err) {
            auditLog('ERROR', `Login error: ${err.message}`);
            next(err);
        }
    }
);

// ============================================================
// POST /auth/logout
// ============================================================
router.post('/logout', csrfProtection, (req, res) => {
    const username = req.session.user ? req.session.user.username : 'unknown';
    const userId = req.session.user ? req.session.user.id : null;
    req.session.destroy((err) => {
        if (err) auditLog('ERROR', `Logout error: ${err.message}`);
        res.clearCookie('sid');
        res.clearCookie('jwt');
        auditLog('AUTH', `Logout: ${username}`);
        dbAudit({ userId, action: 'LOGOUT', req, success: true });
        res.redirect('/');
    });
});

module.exports = router;
