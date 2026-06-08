/**
 * Database Module - SQLite with prepared statements
 * Secure schema initialization + parameterized queries
 */

const Database = require('better-sqlite3');
const path = require('path');
const fs = require('fs');
const bcrypt = require('bcryptjs');
const { auditLog } = require('../utils/logger');

// =====================
// DB FILE SETUP
// =====================
const DATA_DIR = path.join(__dirname, '..', '..', 'data');
if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
}

const DB_PATH = path.join(DATA_DIR, 'app.sqlite');
const db = new Database(DB_PATH);

// SQLite pragmas
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');

// =====================
// INIT DATABASE
// =====================
function initDatabase() {
    db.exec(`
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'user' CHECK(role IN ('user','admin')),
            failed_login_attempts INTEGER DEFAULT 0,
            locked_until DATETIME,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            last_login DATETIME
        );

        CREATE TABLE IF NOT EXISTS user_secrets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            label TEXT NOT NULL,
            encrypted_value TEXT NOT NULL,
            iv TEXT NOT NULL,
            auth_tag TEXT NOT NULL,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            action TEXT NOT NULL,
            ip_address TEXT,
            user_agent TEXT,
            success INTEGER DEFAULT 1,
            details TEXT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE SET NULL
        );

        CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);
        CREATE INDEX IF NOT EXISTS idx_users_username ON users(username);
        CREATE INDEX IF NOT EXISTS idx_audit_user ON audit_log(user_id);
        CREATE INDEX IF NOT EXISTS idx_audit_time ON audit_log(timestamp);
    `);

    // Seed admin user
    const adminCheck = db.prepare(
        'SELECT id FROM users WHERE email = ?'
    ).get('admin@meu.edu.jo');

    if (!adminCheck) {
        const adminPassword = 'Admin@123456';
        const hash = bcrypt.hashSync(
            adminPassword,
            parseInt(process.env.BCRYPT_ROUNDS || '12')
        );

        db.prepare(`
            INSERT INTO users (username, email, password_hash, role)
            VALUES (?, ?, ?, ?)
        `).run('admin', 'admin@meu.edu.jo', hash, 'admin');

        auditLog('SYSTEM', 'Default admin user seeded');
    }

    auditLog('SYSTEM', 'Database initialized successfully');
}

// =====================
// INITIALIZE DB FIRST
// =====================
initDatabase();

// =====================
// PREPARED QUERIES
// =====================
const queries = {
    // Users
    findUserByEmail: db.prepare('SELECT * FROM users WHERE email = ?'),
    findUserByUsername: db.prepare('SELECT * FROM users WHERE username = ?'),
    findUserById: db.prepare(`
        SELECT id, username, email, role, created_at, last_login
        FROM users WHERE id = ?
    `),
    insertUser: db.prepare(`
        INSERT INTO users (username, email, password_hash, role)
        VALUES (?, ?, ?, ?)
    `),
    updateLastLogin: db.prepare(`
        UPDATE users
        SET last_login = CURRENT_TIMESTAMP,
            failed_login_attempts = 0,
            locked_until = NULL
        WHERE id = ?
    `),
    incrementFailedAttempts: db.prepare(`
        UPDATE users
        SET failed_login_attempts = failed_login_attempts + 1
        WHERE id = ?
    `),
    lockAccount: db.prepare(`
        UPDATE users
        SET locked_until = datetime('now', '+15 minutes')
        WHERE id = ?
    `),
    listAllUsers: db.prepare(`
        SELECT id, username, email, role, created_at, last_login
        FROM users
        ORDER BY created_at DESC
    `),
    deleteUser: db.prepare(`
        DELETE FROM users WHERE id = ? AND role != ?
    `),
    promoteUser: db.prepare(`
        UPDATE users SET role = 'admin' WHERE id = ?
    `),

    // Secrets
    insertSecret: db.prepare(`
        INSERT INTO user_secrets (user_id, label, encrypted_value, iv, auth_tag)
        VALUES (?, ?, ?, ?, ?)
    `),
    listUserSecrets: db.prepare(`
        SELECT id, label, encrypted_value, iv, auth_tag, created_at
        FROM user_secrets
        WHERE user_id = ?
        ORDER BY created_at DESC
    `),
    getSecret: db.prepare(`
        SELECT * FROM user_secrets WHERE id = ? AND user_id = ?
    `),
    deleteSecret: db.prepare(`
        DELETE FROM user_secrets WHERE id = ? AND user_id = ?
    `),

    // Audit logs
    insertAudit: db.prepare(`
        INSERT INTO audit_log (user_id, action, ip_address, user_agent, success, details)
        VALUES (?, ?, ?, ?, ?, ?)
    `),
    listAuditLogs: db.prepare(`
        SELECT a.*, u.username, u.email
        FROM audit_log a
        LEFT JOIN users u ON a.user_id = u.id
        ORDER BY a.timestamp DESC
        LIMIT 200
    `)
};

// =====================
// EXPORT
// =====================
module.exports = {
    db,
    queries,
    initDatabase
};