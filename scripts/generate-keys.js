/**
 * Helper script to generate secure secrets for .env
 * Usage: node scripts/generate-keys.js
 */

const crypto = require('crypto');

console.log('\n=== Generated Secure Keys ===');
console.log('Copy these into your .env file:\n');
console.log('SESSION_SECRET=' + crypto.randomBytes(64).toString('hex'));
console.log('JWT_SECRET=' + crypto.randomBytes(64).toString('hex'));
console.log('ENCRYPTION_KEY=' + crypto.randomBytes(32).toString('hex'));
console.log('\n⚠️  Keep these SECRET. Never commit .env to git.\n');
