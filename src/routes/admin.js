/**
 * Admin Routes - require role='admin' (RBAC)
 * /admin/dashboard, /admin/users, /admin/audit
 */

const express = require('express');
const router = express.Router();

const { queries } = require('../models/db');
const { auditLog, dbAudit } = require('../utils/logger');
const { requireAuth, requireRole, csrfProtection } = require('../middleware/auth');

// All admin routes require admin role
router.use(requireAuth);
router.use(requireRole('admin'));
router.use(csrfProtection);

// ============================================================
// GET /admin/dashboard
// ============================================================
router.get('/dashboard', (req, res) => {
    const users = queries.listAllUsers.all();
    const stats = {
        totalUsers: users.length,
        admins: users.filter(u => u.role === 'admin').length,
        regularUsers: users.filter(u => u.role === 'user').length
    };
    res.render('admin-dashboard', {
        title: 'Admin Dashboard',
        stats,
        users: users.slice(0, 5)
    });
});

// ============================================================
// GET /admin/users — list all users
// ============================================================
router.get('/users', (req, res) => {
    const users = queries.listAllUsers.all();
    res.render('admin-users', {
        title: 'Manage Users',
        users
    });
});

// ============================================================
// POST /admin/users/:id/delete
// ============================================================
router.post('/users/:id/delete', (req, res, next) => {
    try {
        const id = parseInt(req.params.id, 10);
        if (isNaN(id)) return res.status(400).send('Invalid id');

        // Prevent self-deletion AND prevent deleting other admins
        if (id === req.session.user.id) {
            return res.status(400).render('error', {
                title: 'Forbidden',
                message: 'You cannot delete your own account.',
                statusCode: 400
            });
        }

        const result = queries.deleteUser.run(id, 'admin');
        if (result.changes === 0) {
            return res.status(404).render('error', {
                title: 'Not Found',
                message: 'User not found or cannot be deleted (admins are protected).',
                statusCode: 404
            });
        }

        auditLog('ADMIN', `User ${id} deleted by admin ${req.session.user.username}`);
        dbAudit({
            userId: req.session.user.id,
            action: 'ADMIN_DELETE_USER',
            req,
            success: true,
            details: `Deleted user ID: ${id}`
        });
        res.redirect('/admin/users');
    } catch (err) {
        next(err);
    }
});

// ============================================================
// POST /admin/users/:id/promote
// ============================================================
router.post('/users/:id/promote', (req, res, next) => {
    try {
        const id = parseInt(req.params.id, 10);
        if (isNaN(id)) return res.status(400).send('Invalid id');

        queries.promoteUser.run(id);
        auditLog('ADMIN', `User ${id} promoted to admin by ${req.session.user.username}`);
        dbAudit({
            userId: req.session.user.id,
            action: 'ADMIN_PROMOTE_USER',
            req,
            success: true,
            details: `Promoted user ID: ${id}`
        });
        res.redirect('/admin/users');
    } catch (err) {
        next(err);
    }
});

// ============================================================
// GET /admin/audit — view audit log
// ============================================================
router.get('/audit', (req, res) => {
    const logs = queries.listAuditLogs.all();
    res.render('admin-audit', {
        title: 'Audit Log',
        logs
    });
});

module.exports = router;
