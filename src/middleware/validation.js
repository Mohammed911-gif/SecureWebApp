/**
 * Input Validation Middleware
 * Uses express-validator + validator.js
 * Mitigates: Tampering, Injection, XSS
 */

const { body, validationResult } = require('express-validator');
const { stripAllHTML } = require('../utils/sanitizer');

// ============================================================
// Registration validation rules
// ============================================================
const registerValidation = [
    body('username')
        .trim()
        .isLength({ min: 3, max: 30 }).withMessage('Username must be 3-30 characters.')
        .matches(/^[a-zA-Z0-9_]+$/).withMessage('Username can only contain letters, numbers, and underscores.')
        .customSanitizer(v => stripAllHTML(v)),

    body('email')
        .trim()
        .isEmail().withMessage('Invalid email address.')
        .normalizeEmail()
        .isLength({ max: 100 }).withMessage('Email too long.'),

    body('password')
        .isLength({ min: 8, max: 128 }).withMessage('Password must be at least 8 characters.')
        .matches(/[A-Z]/).withMessage('Password must contain an uppercase letter.')
        .matches(/[a-z]/).withMessage('Password must contain a lowercase letter.')
        .matches(/[0-9]/).withMessage('Password must contain a number.')
        .matches(/[^A-Za-z0-9]/).withMessage('Password must contain a special character.'),

    body('confirmPassword')
        .custom((value, { req }) => {
            if (value !== req.body.password) {
                throw new Error('Passwords do not match.');
            }
            return true;
        })
];

// ============================================================
// Login validation rules
// ============================================================
const loginValidation = [
    body('email')
        .trim()
        .isEmail().withMessage('Invalid email.')
        .normalizeEmail(),
    body('password')
        .isLength({ min: 1, max: 128 }).withMessage('Password required.')
];

// ============================================================
// Secret (vault entry) validation rules
// ============================================================
const secretValidation = [
    body('label')
        .trim()
        .isLength({ min: 1, max: 100 }).withMessage('Label must be 1-100 characters.')
        .customSanitizer(v => stripAllHTML(v)),
    body('value')
        .isLength({ min: 1, max: 2000 }).withMessage('Value must be 1-2000 characters.')
];

/**
 * Handle validation results — render the same page with errors,
 * or pass through if all good.
 */
function handleValidationErrors(viewName, extraData = {}) {
    return (req, res, next) => {
        const errors = validationResult(req);
        if (!errors.isEmpty()) {
            return res.status(400).render(viewName, {
                errors: errors.array(),
                old: req.body,
                ...extraData
            });
        }
        next();
    };
}

module.exports = {
    registerValidation,
    loginValidation,
    secretValidation,
    handleValidationErrors
};
