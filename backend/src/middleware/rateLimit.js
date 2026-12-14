import { HttpError } from '../utils/errors.js';

const requestLog = new Map();
const MAX_TRACKED_KEYS = 10000;

export function checkRateLimit(key, limit = 30, windowSeconds = 60) {
  const now = Date.now() / 1000;
  if (requestLog.size > MAX_TRACKED_KEYS) {
    for (const [k, tsList] of requestLog.entries()) {
      if (!tsList.length || now - tsList[tsList.length - 1] >= windowSeconds) {
        requestLog.delete(k);
      }
    }
  }

  const prev = requestLog.get(key) || [];
  const timestamps = prev.filter((t) => now - t < windowSeconds);
  if (timestamps.length >= limit) {
    throw new HttpError(429, 'Rate limit exceeded. Please wait before trying again.');
  }
  timestamps.push(now);
  requestLog.set(key, timestamps);
}
