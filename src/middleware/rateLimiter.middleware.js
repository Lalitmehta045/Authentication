const rateLimit = require('express-rate-limit');
const ApiResponse = require('../utils/apiResponse');

const createLimiter = (windowMs, max, message) =>
  rateLimit({
    windowMs,
    max,
    standardHeaders: true,
    legacyHeaders: false,
    handler: (req, res) => ApiResponse.error(res, message, 429),
  });

// General API limiter
const apiLimiter = createLimiter(
  parseInt(process.env.RATE_LIMIT_WINDOW_MS) || 15 * 60 * 1000, // 15 min
  parseInt(process.env.RATE_LIMIT_MAX) || 100,
  'Too many requests, please try again later'
);

// Strict limiter for auth endpoints
const authLimiter = createLimiter(
  15 * 60 * 1000, // 15 min
  10,
  'Too many authentication attempts, please try again in 15 minutes'
);

module.exports = { apiLimiter, authLimiter };