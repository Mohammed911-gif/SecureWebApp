/**
 * Authentication & Authorization Middleware
 * Mitigates: Spoofing (STRIDE-S), Elevation of Privilege (STRIDE-E)
 */

const jwt = require('jsonwebtoken');
const { auditLog, dbAudit } = require('../utils/logger');
const { generateToken, safeCompare } = require('../utils/encryption');

/**
 * Require user to be logged in (session-based).
 */
function requireAuth(req, res, next) {
    if (!req.session || !req.session.user) {
        auditLog('AUTH', `Unauthenticated access attempt — ${req.method} ${req.url} — IP: ${req.ip}`);
        return res.redirect('/auth/login?error=auth_required');
    }
    next();
}

/**
 * Require a specific role. Used as: requireRole('admin')
 */
function requireRole(role) {
    return (req, res, next) => {
        if (!req.session || !req.session.user) {
            return res.redirect('/auth/login?error=auth_required');
        }
        if (req.session.user.role !== role) {
            auditLog('SECURITY', `Forbidden access — user ${req.session.user.username} tried ${req.method} ${req.url}`);
            dbAudit({
                userId: req.session.user.id,
                action: 'AUTHORIZATION_DENIED',
                req,
                success: false,
                details: `Tried to access ${role}-only resource ${req.url}`
            });
            return res.status(403).render('error', {
                title: 'Forbidden',
                message: 'You do not have permission to access this resource.',
                statusCode: 403
            });
        }
        next();
    };
}

/**
 * Redirect already-logged-in users away from login/register.
 */
function redirectIfAuthenticated(req, res, next) {
    if (req.session && req.session.user) {
        const target = req.session.user.role === 'admin' ? '/admin/dashboard' : '/user/dashboard';
        return res.redirect(target);
    }
    next();
}

/**
 * Issue a JWT (alternative auth — demonstrates JWT signing).
 */
function issueJWT(user) {
    const payload = {
        sub: user.id,
        username: user.username,
        role: user.role
    };
    return jwt.sign(payload, process.env.JWT_SECRET, {
        expiresIn: process.env.JWT_EXPIRES_IN || '15m',
        algorithm: 'HS256'
    });
}

/**
 * Verify JWT middleware (for API endpoints).
 */
function verifyJWT(req, res, next) {
    const authHeader = req.headers.authorization || '';
    const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7) : null;
    if (!token) {
        return res.status(401).json({ error: 'Missing token' });
    }
    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET, { algorithms: ['HS256'] });
        req.jwtUser = decoded;
        next();
    } catch (err) {
        auditLog('AUTH', `Invalid JWT — IP: ${req.ip} — ${err.message}`);
        return res.status(401).json({ error: 'Invalid or expired token' });
    }
}

/**
 * CSRF token generation & verification (for state-changing requests).
 * Mitigates Cross-Site Request Forgery.
 */
function csrfProtection(req, res, next) {
    // Ensure a CSRF token exists in the session
    if (!req.session.csrfToken) {
        req.session.csrfToken = generateToken(32);
    }
    res.locals.csrfToken = req.session.csrfToken;

    // For state-changing methods, verify the token
    if (['POST', 'PUT', 'DELETE'].includes(req.method)) {
        const submittedToken = req.body._csrf || req.headers['x-csrf-token'];
        if (!submittedToken || !safeCompare(submittedToken, req.session.csrfToken)) {
            auditLog('SECURITY', `CSRF token mismatch — ${req.method} ${req.url} — IP: ${req.ip}`);
            return res.status(403).render('error', {
                title: 'CSRF Error',
                message: 'Invalid or missing CSRF token.',
                statusCode: 403
            });
        }
    }
    next();
}

module.exports = {
    requireAuth,
    requireRole,
    redirectIfAuthenticated,
    issueJWT,
    verifyJWT,
    csrfProtection
};
