/**
 * Rate Limiting Middleware
 * Mitigates: Brute Force (STRIDE-S), Denial of Service (STRIDE-D)
 */

const rateLimit = require('express-rate-limit');

// General API rate limiter
const generalLimiter = rateLimit({
    windowMs: parseInt(process.env.RATE_LIMIT_WINDOW_MS || '900000', 10), // 15 minutes
    max: parseInt(process.env.RATE_LIMIT_MAX_REQUESTS || '100', 10),
    standardHeaders: true,
    legacyHeaders: false,
    message: {
        error: 'Too many requests, please try again later.'
    }
});

// Strict limiter for login (brute-force protection)
const loginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000, // 15 minutes
    max: parseInt(process.env.LOGIN_RATE_LIMIT_MAX || '5', 10),
    standardHeaders: true,
    legacyHeaders: false,
    skipSuccessfulRequests: true, // Don't count successful logins
    message: 'Too many failed login attempts. Please try again in 15 minutes.',
    handler: (req, res, next, options) => {
        const { auditLog } = require('../utils/logger');
        auditLog('SECURITY', `Login rate limit exceeded — IP: ${req.ip}`);
        res.status(options.statusCode).render('error', {
            title: 'Rate Limited',
            message: 'Too many login attempts. Try again in 15 minutes.',
            statusCode: 429
        });
    }
});

// Limiter for registration (prevents spam accounts)
const registerLimiter = rateLimit({
    windowMs: 60 * 60 * 1000, // 1 hour
    max: 3,
    standardHeaders: true,
    legacyHeaders: false,
    message: 'Too many accounts created from this IP. Try again in an hour.'
});

module.exports = { generalLimiter, loginLimiter, registerLimiter };
