/**
 * Index Routes - Home page
 */

const express = require('express');
const router = express.Router();

router.get('/', (req, res) => {
    res.render('home', { title: 'Secure Web Application' });
});

module.exports = router;
