/**
 * Audit Logger
 * Mitigates Repudiation (STRIDE-R) by recording security-relevant events.
 */

const fs = require('fs');
const path = require('path');

const LOGS_DIR = path.join(__dirname, '..', '..', 'logs');
if (!fs.existsSync(LOGS_DIR)) fs.mkdirSync(LOGS_DIR, { recursive: true });

const AUDIT_LOG_FILE = path.join(LOGS_DIR, 'audit.log');

/**
 * Write a line to the audit log file.
 */
function auditLog(level, message) {
    const timestamp = new Date().toISOString();
    const line = `[${timestamp}] [${level}] ${message}\n`;
    fs.appendFile(AUDIT_LOG_FILE, line, (err) => {
        if (err) console.error('Audit log write failed:', err.message);
    });
    if (process.env.NODE_ENV !== 'production') {
        console.log(line.trim());
    }
}

/**
 * Persist event to DB audit_log table.
 * (Imported lazily to avoid circular dep with db.js.)
 */
function dbAudit({ userId = null, action, req = null, success = true, details = null }) {
    try {
        const { queries } = require('../models/db');
        const ip = req ? (req.ip || req.headers['x-forwarded-for'] || 'unknown') : 'system';
        const ua = req ? (req.headers['user-agent'] || 'unknown') : 'system';
        queries.insertAudit.run(userId, action, ip, ua, success ? 1 : 0, details);
    } catch (e) {
        auditLog('ERROR', `dbAudit failed: ${e.message}`);
    }
}

module.exports = { auditLog, dbAudit };
