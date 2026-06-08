/**
 * User Routes
 * /user/dashboard, /user/vault (encrypted secrets storage)
 */

const express = require('express');
const router = express.Router();

const { queries } = require('../models/db');
const { encrypt, decrypt } = require('../utils/encryption');
const { auditLog, dbAudit } = require('../utils/logger');
const { requireAuth, csrfProtection } = require('../middleware/auth');
const { secretValidation, handleValidationErrors } = require('../middleware/validation');

// All routes require authentication
router.use(requireAuth);
router.use(csrfProtection);

// ============================================================
// GET /user/dashboard
// ============================================================
router.get('/dashboard', (req, res) => {
    const fullUser = queries.findUserById.get(req.session.user.id);
    res.render('user-dashboard', {
        title: 'User Dashboard',
        userDetails: fullUser
    });
});

// ============================================================
// GET /user/vault
// View encrypted secrets (decrypted in memory only)
// ============================================================
router.get('/vault', (req, res) => {
    const secrets = queries.listUserSecrets.all(req.session.user.id);

    // Decrypt for display (server-side only)
    const decryptedSecrets = secrets.map(s => {
        try {
            return {
                id: s.id,
                label: s.label,
                value: decrypt(s.encrypted_value, s.iv, s.auth_tag),
                created_at: s.created_at
            };
        } catch (err) {
            auditLog('ERROR', `Decryption failed for secret ${s.id}: ${err.message}`);
            return {
                id: s.id,
                label: s.label,
                value: '[Decryption failed — possible tampering detected]',
                created_at: s.created_at
            };
        }
    });

    res.render('vault', {
        title: 'My Encrypted Vault',
        secrets: decryptedSecrets,
        errors: [],
        old: {}
    });
});

// ============================================================
// POST /user/vault — Add encrypted secret
// ============================================================
router.post(
    '/vault',
    secretValidation,
    (req, res, next) => {
        const { validationResult } = require('express-validator');
        const errors = validationResult(req);
        if (!errors.isEmpty()) {
            const secrets = queries.listUserSecrets.all(req.session.user.id).map(s => {
                try {
                    return {
                        id: s.id,
                        label: s.label,
                        value: decrypt(s.encrypted_value, s.iv, s.auth_tag),
                        created_at: s.created_at
                    };
                } catch (e) {
                    return { id: s.id, label: s.label, value: '[Error]', created_at: s.created_at };
                }
            });
            return res.status(400).render('vault', {
                title: 'My Encrypted Vault',
                secrets,
                errors: errors.array(),
                old: req.body
            });
        }
        next();
    },
    (req, res, next) => {
        try {
            const { label, value } = req.body;
            const { encrypted, iv, authTag } = encrypt(value);
            queries.insertSecret.run(req.session.user.id, label, encrypted, iv, authTag);
            auditLog('VAULT', `Secret added by user ${req.session.user.username}`);
            dbAudit({
                userId: req.session.user.id,
                action: 'VAULT_ADD',
                req,
                success: true,
                details: `Label: ${label}`
            });
            res.redirect('/user/vault');
        } catch (err) {
            next(err);
        }
    }
);

// ============================================================
// POST /user/vault/:id/delete
// ============================================================
router.post('/vault/:id/delete', (req, res, next) => {
    try {
        const id = parseInt(req.params.id, 10);
        if (isNaN(id)) return res.status(400).send('Invalid id');

        // queries.deleteSecret ensures user_id matches (IDOR protection)
        const result = queries.deleteSecret.run(id, req.session.user.id);
        if (result.changes === 0) {
            auditLog('SECURITY', `IDOR attempt? user ${req.session.user.username} tried to delete secret ${id}`);
            return res.status(404).render('error', {
                title: 'Not Found',
                message: 'Secret not found.',
                statusCode: 404
            });
        }
        auditLog('VAULT', `Secret ${id} deleted by ${req.session.user.username}`);
        dbAudit({
            userId: req.session.user.id,
            action: 'VAULT_DELETE',
            req,
            success: true,
            details: `Secret ID: ${id}`
        });
        res.redirect('/user/vault');
    } catch (err) {
        next(err);
    }
});

module.exports = router;
