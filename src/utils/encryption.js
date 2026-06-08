/**
 * Encryption Utility
 * Uses AES-256-GCM (authenticated encryption) for sensitive data at rest.
 * GCM provides both confidentiality AND integrity (auth tag).
 */

const crypto = require('crypto');

const ALGORITHM = 'aes-256-gcm';
const IV_LENGTH = 12;          // 96-bit IV is recommended for GCM
const AUTH_TAG_LENGTH = 16;    // 128-bit auth tag
const KEY_LENGTH = 32;         // 256-bit key

/**
 * Get the encryption key from env (must be 32 bytes / 64 hex chars).
 */
function getKey() {
    const keyHex = process.env.ENCRYPTION_KEY;
    if (!keyHex || keyHex.length !== 64) {
        throw new Error('ENCRYPTION_KEY must be set to a 64-character hex string (32 bytes).');
    }
    const key = Buffer.from(keyHex, 'hex');
    if (key.length !== KEY_LENGTH) {
        throw new Error(`Encryption key must be exactly ${KEY_LENGTH} bytes.`);
    }
    return key;
}

/**
 * Encrypt plaintext using AES-256-GCM.
 * Returns object { encrypted, iv, authTag } — all as hex strings.
 */
function encrypt(plaintext) {
    if (typeof plaintext !== 'string') {
        throw new TypeError('encrypt() expects a string');
    }

    const key = getKey();
    const iv = crypto.randomBytes(IV_LENGTH);           // Fresh random IV per encryption
    const cipher = crypto.createCipheriv(ALGORITHM, key, iv);

    const encrypted = Buffer.concat([
        cipher.update(plaintext, 'utf8'),
        cipher.final()
    ]);

    const authTag = cipher.getAuthTag();

    return {
        encrypted: encrypted.toString('hex'),
        iv: iv.toString('hex'),
        authTag: authTag.toString('hex')
    };
}

/**
 * Decrypt data. Throws if auth tag is invalid (tampering detected).
 */
function decrypt(encryptedHex, ivHex, authTagHex) {
    const key = getKey();
    const iv = Buffer.from(ivHex, 'hex');
    const authTag = Buffer.from(authTagHex, 'hex');
    const encrypted = Buffer.from(encryptedHex, 'hex');

    const decipher = crypto.createDecipheriv(ALGORITHM, key, iv);
    decipher.setAuthTag(authTag);

    const decrypted = Buffer.concat([
        decipher.update(encrypted),
        decipher.final()
    ]);

    return decrypted.toString('utf8');
}

/**
 * Generate a cryptographically secure random token (for CSRF, etc.)
 */
function generateToken(bytes = 32) {
    return crypto.randomBytes(bytes).toString('hex');
}

/**
 * Constant-time string comparison (prevents timing attacks).
 */
function safeCompare(a, b) {
    if (typeof a !== 'string' || typeof b !== 'string') return false;
    const bufA = Buffer.from(a);
    const bufB = Buffer.from(b);
    if (bufA.length !== bufB.length) return false;
    return crypto.timingSafeEqual(bufA, bufB);
}

module.exports = { encrypt, decrypt, generateToken, safeCompare };
