import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import { ObjectId } from 'mongodb';
import { settings } from '../config/env.js';
import { getDatabase } from '../db/mongo.js';
import { HttpError } from '../utils/errors.js';

export const MAX_BCRYPT_BYTES = 72;

export async function hashPassword(password) {
  if (Buffer.byteLength(password, 'utf8') > MAX_BCRYPT_BYTES) {
    throw new HttpError(400, 'Password must not exceed 72 bytes.');
  }
  const salt = await bcrypt.genSalt(10);
  return bcrypt.hash(password, salt);
}

export async function verifyPassword(plainPassword, hashedPassword) {
  if (Buffer.byteLength(plainPassword, 'utf8') > MAX_BCRYPT_BYTES) {
    return false;
  }
  try {
    return await bcrypt.compare(plainPassword, hashedPassword);
  } catch {
    return false;
  }
}

export function createAccessToken(data) {
  return jwt.sign({ ...data }, settings.JWT_SECRET, {
    algorithm: settings.JWT_ALGORITHM,
    expiresIn: settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
  });
}

export async function requireAuth(req, res, next) {
  const authHeader = req.headers.authorization || '';
  const match = authHeader.match(/^Bearer\s+(.+)$/i);
  const authError = new HttpError(
    401,
    'Invalid or expired authentication token',
    { 'WWW-Authenticate': 'Bearer' }
  );

  if (!match) {
    return next(authError);
  }

  const token = match[1];
  let userId;
  try {
    const payload = jwt.verify(token, settings.JWT_SECRET, {
      algorithms: [settings.JWT_ALGORITHM],
    });
    if (!payload || typeof payload !== 'object' || !payload.exp) {
      return next(authError);
    }
    userId = payload.sub;
    if (!userId || typeof userId !== 'string' || !ObjectId.isValid(userId)) {
      return next(authError);
    }
  } catch {
    return next(authError);
  }

  try {
    const db = getDatabase();
    const user = await db.collection('users').findOne({ _id: new ObjectId(userId) });
    if (!user) {
      return next(authError);
    }
    req.user = {
      id: user._id.toString(),
      name: user.name,
      email: user.email,
    };
    return next();
  } catch (err) {
    return next(err);
  }
}
