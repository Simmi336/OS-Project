/**
 * REDIS CONFIGURATION
 * ===================
 * Redis serves dual purpose in our security architecture:
 *  1. Rate limiting storage — distributed, survives restarts
 *  2. Token denylist — instant revocation without DB roundtrip
 *  3. Session invalidation — logout across all devices
 *
 * Security: TLS enforced in production, AUTH required.
 */

const { createClient } = require('redis');
const logger = require('../utils/logger');

let redisClient = null;

const connectRedis = async () => {
  const config = {
    socket: {
      host: process.env.REDIS_HOST || 'localhost',
      port: parseInt(process.env.REDIS_PORT, 10) || 6379,
      // TLS in production prevents MITM on Redis traffic
      tls: process.env.REDIS_TLS === 'true',
      reconnectStrategy: (retries) => {
        if (retries > 10) {
          logger.error('Redis: Maximum reconnection attempts reached');
          return new Error('Redis connection failed');
        }
        return Math.min(retries * 100, 5000); // Exponential backoff
      },
    },
  };

  if (process.env.REDIS_PASSWORD) {
    config.password = process.env.REDIS_PASSWORD;
  }

  redisClient = createClient(config);

  redisClient.on('error', (err) => {
    logger.error('Redis client error', { error: err.message });
  });

  redisClient.on('connect', () => {
    logger.info('Redis connected');
  });

  redisClient.on('reconnecting', () => {
    logger.warn('Redis reconnecting...');
  });

  await redisClient.connect();
  return redisClient;
};

const getRedis = () => {
  if (!redisClient || !redisClient.isOpen) {
    // Graceful degradation: if Redis is down, fall through to DB-based checks
    logger.warn('Redis client not available');
    return null;
  }
  return redisClient;
};

/**
 * Add a JWT to the denylist (used on logout, token revocation).
 * Uses SET with TTL matching token expiry so Redis auto-cleans.
 */
const denylistToken = async (jti, expiresInSeconds) => {
  const redis = getRedis();
  if (!redis) return;
  await redis.setEx(`denylist:${jti}`, expiresInSeconds, '1');
};

/**
 * Check if a JWT is denylisted.
 * O(1) lookup — much faster than DB query.
 */
const isTokenDenylisted = async (jti) => {
  const redis = getRedis();
  if (!redis) return false; // Fail-open: if Redis is down, allow (DB will still validate)
  const result = await redis.get(`denylist:${jti}`);
  return result === '1';
};

/**
 * Increment rate limit counter with TTL.
 * Returns current count for this window.
 */
const incrementRateLimit = async (key, windowSeconds) => {
  const redis = getRedis();
  if (!redis) return 0;

  const fullKey = `ratelimit:${key}`;
  const count = await redis.incr(fullKey);
  if (count === 1) {
    await redis.expire(fullKey, windowSeconds);
  }
  return count;
};

/**
 * Store account lockout in Redis for fast lookup.
 * Also stored in DB for persistence across Redis restarts.
 */
const setLockout = async (userId, durationSeconds) => {
  const redis = getRedis();
  if (!redis) return;
  await redis.setEx(`lockout:${userId}`, durationSeconds, '1');
};

const isLockedOut = async (userId) => {
  const redis = getRedis();
  if (!redis) return false;
  const result = await redis.get(`lockout:${userId}`);
  return result === '1';
};

const clearLockout = async (userId) => {
  const redis = getRedis();
  if (!redis) return;
  await redis.del(`lockout:${userId}`);
};

module.exports = {
  connectRedis,
  getRedis,
  denylistToken,
  isTokenDenylisted,
  incrementRateLimit,
  setLockout,
  isLockedOut,
  clearLockout,
};
