/**
 * Output Sanitization using DOMPurify.
 * Mitigates XSS (Cross-Site Scripting).
 */

const createDOMPurify = require('dompurify');
const { JSDOM } = require('jsdom');

const window = new JSDOM('').window;
const DOMPurify = createDOMPurify(window);

/**
 * Sanitize untrusted HTML — strips scripts and dangerous attributes.
 */
function sanitizeHTML(dirty) {
    if (typeof dirty !== 'string') return '';
    return DOMPurify.sanitize(dirty, {
        ALLOWED_TAGS: ['b', 'i', 'em', 'strong', 'a', 'p', 'br', 'ul', 'ol', 'li'],
        ALLOWED_ATTR: ['href', 'title'],
        ALLOW_DATA_ATTR: false
    });
}

/**
 * Aggressive sanitization — strips ALL HTML.
 * Use for fields that should be plain text (usernames, labels, etc.)
 */
function stripAllHTML(dirty) {
    if (typeof dirty !== 'string') return '';
    return DOMPurify.sanitize(dirty, { ALLOWED_TAGS: [], ALLOWED_ATTR: [] });
}

/**
 * Escape HTML entities (for displaying in EJS where we already escape).
 * EJS does this by default with <%= %>, but extra defense-in-depth.
 */
function escapeHTML(str) {
    if (typeof str !== 'string') return '';
    return str
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#x27;')
        .replace(/\//g, '&#x2F;');
}

module.exports = { sanitizeHTML, stripAllHTML, escapeHTML };
