const express = require('express');
const router = express.Router();

const {
  register,
  login,
  refreshToken,
  logout,
  getMe,
} = require('../controllers/auth.controller');

const { authenticate } = require('../middleware/auth.middleware');
const { authLimiter } = require('../middleware/rateLimiter.middleware');
const {
  registerValidation,
  loginValidation,
  refreshTokenValidation,
  validate,
} = require('../validators/auth.validator');

// Public routes
router.post('/register', authLimiter, registerValidation, validate, register);
router.post('/login',    authLimiter, loginValidation,    validate, login);
router.post('/refresh-token', authLimiter, refreshTokenValidation, validate, refreshToken);

// Protected routes
router.post('/logout', authenticate, logout);
router.get('/me',      authenticate, getMe);

module.exports = router;