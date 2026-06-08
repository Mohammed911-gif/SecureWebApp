/**
 * ============================================================
 * Secure Web Application - Main Server
 * MEU CyberSecurity Department - Application Security Course
 * ============================================================
 * 
 * Security Features Implemented:
 *  - Helmet (Security Headers + CSP)
 *  - CORS with whitelist
 *  - Rate Limiting (Brute-Force protection)
 *  - Secure Session Management
 *  - Input Validation (validator.js + express-validator)
 *  - Output Sanitization (DOMPurify)
 *  - Password Hashing (bcrypt)
 *  - Data Encryption (AES-256-GCM)
 *  - Role-Based Access Control (RBAC)
 *  - CSRF Protection
 *  - Audit Logging (morgan)
 * ============================================================
 */

require('dotenv').config();

const express = require('express');
const session = require('express-session');
const SQLiteStore = require('connect-sqlite3')(session);
const helmet = require('helmet');
const cors = require('cors');
const cookieParser = require('cookie-parser');
const morgan = require('morgan');
const path = require('path');
const fs = require('fs');

// Custom modules
const { generalLimiter } = require('./middleware/rateLimiter');
const { initDatabase } = require('./models/db');
const { auditLog } = require('./utils/logger');

// Routes
const authRoutes = require('./routes/auth');
const userRoutes = require('./routes/user');
const adminRoutes = require('./routes/admin');
const indexRoutes = require('./routes/index');

const app = express();
const PORT = process.env.PORT || 3000;

// ============================================================
// 1. INITIALIZE DATABASE
// ============================================================
initDatabase();

// ============================================================
// 2. TRUST PROXY (for rate limiting behind reverse proxies)
// ============================================================
app.set('trust proxy', 1);

// ============================================================
// 3. VIEW ENGINE
// ============================================================
app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));

// ============================================================
// 4. SECURITY HEADERS (Helmet)
// Mitigates: XSS, Clickjacking, MIME-sniffing, etc.
// ============================================================
app.use(helmet({
    contentSecurityPolicy: {
        directives: {
            defaultSrc: ["'self'"],
            scriptSrc: ["'self'"],
            styleSrc: ["'self'", "'unsafe-inline'"],
            imgSrc: ["'self'", "data:"],
            connectSrc: ["'self'"],
            fontSrc: ["'self'"],
            objectSrc: ["'none'"],
            mediaSrc: ["'self'"],
            frameSrc: ["'none'"],
            frameAncestors: ["'none'"],
            formAction: ["'self'"],
            baseUri: ["'self'"],
            upgradeInsecureRequests: []
        }
    },
    crossOriginEmbedderPolicy: false,
    hsts: {
        maxAge: 31536000,
        includeSubDomains: true,
        preload: true
    },
    referrerPolicy: { policy: 'strict-origin-when-cross-origin' },
    xssFilter: true,
    noSniff: true,
    frameguard: { action: 'deny' },
    hidePoweredBy: true
}));

// ============================================================
// 5. CORS Policy
// ============================================================
const allowedOrigins = (process.env.ALLOWED_ORIGINS || 'http://localhost:3000').split(',');
app.use(cors({
    origin: function (origin, callback) {
        if (!origin) return callback(null, true);
        if (allowedOrigins.indexOf(origin) !== -1) {
            return callback(null, true);
        }
        return callback(new Error('CORS policy violation'), false);
    },
    credentials: true,
    methods: ['GET', 'POST', 'PUT', 'DELETE'],
    allowedHeaders: ['Content-Type', 'Authorization']
}));

// ============================================================
// 6. BODY PARSERS (with size limits to prevent DoS)
// ============================================================
app.use(express.json({ limit: '10kb' }));
app.use(express.urlencoded({ extended: true, limit: '10kb' }));
app.use(cookieParser(process.env.SESSION_SECRET));

// ============================================================
// 7. LOGGING (audit trail)
// ============================================================
const logsDir = path.join(__dirname, '..', 'logs');
if (!fs.existsSync(logsDir)) fs.mkdirSync(logsDir, { recursive: true });
const accessLogStream = fs.createWriteStream(
    path.join(logsDir, 'access.log'),
    { flags: 'a' }
);
app.use(morgan('combined', { stream: accessLogStream }));
if (process.env.NODE_ENV !== 'production') app.use(morgan('dev'));

// ============================================================
// 8. SESSION MANAGEMENT (secure cookies)
// ============================================================
app.use(session({
    store: new SQLiteStore({
        db: 'sessions.sqlite',
        dir: path.join(__dirname, '..', 'data')
    }),
    name: 'sid', // Don't use the default name (avoid fingerprinting)
    secret: process.env.SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    rolling: true, // Reset expiry on every request
    cookie: {
        httpOnly: true, // Mitigates XSS (cookie not accessible to JS)
        secure: process.env.NODE_ENV === 'production', // HTTPS only in prod
        sameSite: 'strict', // Mitigates CSRF
        maxAge: 1000 * 60 * 30 // 30 minutes
    }
}));

// ============================================================
// 9. RATE LIMITING (mitigates DoS / Brute Force)
// ============================================================
app.use(generalLimiter);

// ============================================================
// 10. STATIC FILES
// ============================================================
app.use(express.static(path.join(__dirname, '..', 'public'), {
    maxAge: '1d',
    setHeaders: (res) => {
        res.setHeader('X-Content-Type-Options', 'nosniff');
    }
}));

// ============================================================
// 11. MAKE USER AVAILABLE IN VIEWS
// ============================================================
app.use((req, res, next) => {
    res.locals.user = req.session.user || null;
    res.locals.csrfToken = req.session.csrfToken || '';
    next();
});

// ============================================================
// 12. ROUTES
// ============================================================
app.use('/', indexRoutes);
app.use('/auth', authRoutes);
app.use('/user', userRoutes);
app.use('/admin', adminRoutes);

// ============================================================
// 13. 404 HANDLER
// ============================================================
app.use((req, res) => {
    res.status(404).render('error', {
        title: 'Not Found',
        message: 'The page you are looking for does not exist.',
        statusCode: 404
    });
});

// ============================================================
// 14. GLOBAL ERROR HANDLER (does NOT leak stack traces in prod)
// ============================================================
app.use((err, req, res, next) => {
    auditLog('ERROR', `${err.message} - ${req.method} ${req.url} - IP: ${req.ip}`);

    // Generic error response (Information Disclosure prevention)
    const isProd = process.env.NODE_ENV === 'production';
    res.status(err.status || 500).render('error', {
        title: 'Error',
        message: isProd ? 'An unexpected error occurred.' : err.message,
        statusCode: err.status || 500
    });
});

// ============================================================
// 15. START SERVER
// ============================================================
app.listen(PORT, () => {
    console.log('\n╔════════════════════════════════════════════════════════╗');
    console.log('║   Secure Web Application — MEU CyberSecurity          ║');
    console.log('╠════════════════════════════════════════════════════════╣');
    console.log(`║   Environment: ${(process.env.NODE_ENV || 'development').padEnd(40)}║`);
    console.log(`║   Server running on: http://localhost:${PORT}            ║`);
    console.log('║   Default admin: admin@meu.edu.jo / Admin@123456      ║');
    console.log('╚════════════════════════════════════════════════════════╝\n');
});

// Graceful error handling for unhandled rejections
process.on('unhandledRejection', (reason) => {
    auditLog('FATAL', `Unhandled Rejection: ${reason}`);
});

process.on('uncaughtException', (err) => {
    auditLog('FATAL', `Uncaught Exception: ${err.message}`);
    process.exit(1);
});

module.exports = app;
