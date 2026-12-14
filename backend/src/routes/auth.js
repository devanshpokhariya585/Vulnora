import { Router } from 'express';
import { z } from 'zod';
import { getDatabase } from '../db/mongo.js';
import { checkRateLimit } from '../middleware/rateLimit.js';
import {
  MAX_BCRYPT_BYTES,
  createAccessToken,
  hashPassword,
  requireAuth,
  verifyPassword,
} from '../middleware/auth.js';
import { HttpError, asyncHandler, validateSchema } from '../utils/errors.js';

const router = Router();

const registerSchema = z.object({
  name: z.string().min(2).max(80),
  email: z.string().email(),
  password: z
    .string()
    .min(6)
    .max(72)
    .refine((pw) => Buffer.byteLength(pw, 'utf8') <= MAX_BCRYPT_BYTES, {
      message: 'Password must not exceed 72 bytes.',
    }),
});

const loginSchema = z.object({
  email: z.string().email(),
  password: z.string().min(1).max(72),
});

function clientKey(req, action) {
  const ip = req.ip || req.socket?.remoteAddress || 'unknown';
  return `auth:${action}:${ip}`;
}

router.post(
  '/register',
  asyncHandler(async (req, res) => {
    checkRateLimit(clientKey(req, 'register'), 10, 60);
    const payload = validateSchema(registerSchema, req.body);

    const db = getDatabase();
    const userDoc = {
      name: payload.name.trim(),
      email: payload.email.toLowerCase().trim(),
      password_hash: await hashPassword(payload.password),
      created_at: new Date().toISOString(),
    };

    let result;
    try {
      result = await db.collection('users').insertOne(userDoc);
    } catch (err) {
      if (err?.code === 11000) {
        throw new HttpError(400, 'An account with this email already exists');
      }
      throw err;
    }

    const userId = result.insertedId.toString();
    const token = createAccessToken({ sub: userId });

    res.status(201).json({
      access_token: token,
      token_type: 'bearer',
      user: {
        id: userId,
        name: userDoc.name,
        email: userDoc.email,
      },
    });
  })
);

router.post(
  '/login',
  asyncHandler(async (req, res) => {
    checkRateLimit(clientKey(req, 'login'), 15, 60);
    const payload = validateSchema(loginSchema, req.body);

    const db = getDatabase();
    const user = await db.collection('users').findOne({ email: payload.email.toLowerCase().trim() });
    if (!user || !(await verifyPassword(payload.password, user.password_hash))) {
      throw new HttpError(401, 'Invalid email or password');
    }

    const userId = user._id.toString();
    const token = createAccessToken({ sub: userId });

    res.json({
      access_token: token,
      token_type: 'bearer',
      user: {
        id: userId,
        name: user.name,
        email: user.email,
      },
    });
  })
);

router.get('/me', requireAuth, (req, res) => {
  res.json(req.user);
});

export default router;
