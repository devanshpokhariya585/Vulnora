import path from 'node:path';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
dotenv.config({ path: path.resolve(__dirname, '../../.env') });

const rawAiUrl = (process.env.AI_INFERENCE_URL || '').trim();

export const settings = {
  PORT: Number(process.env.PORT || 8000),
  MONGODB_URI: process.env.MONGODB_URI || 'mongodb://localhost:27017',
  DATABASE_NAME: process.env.DATABASE_NAME || 'vulnora_ai_db',
  JWT_SECRET: process.env.JWT_SECRET || 'vulnora_dev_secret_key_change_me',
  JWT_ALGORITHM: process.env.JWT_ALGORITHM || 'HS256',
  ACCESS_TOKEN_EXPIRE_MINUTES: Number(process.env.ACCESS_TOKEN_EXPIRE_MINUTES || 1440),
  CORS_ORIGINS: (process.env.CORS_ORIGINS || 'http://localhost:5173,http://127.0.0.1:5173')
    .split(',')
    .map((origin) => origin.trim())
    .filter(Boolean),
  AI_INFERENCE_URL:
    rawAiUrl.startsWith('http://') || rawAiUrl.startsWith('https://') ? rawAiUrl : '',
  AI_INFERENCE_API_KEY: (process.env.AI_INFERENCE_API_KEY || '').trim(),
  AI_MODEL_NAME: process.env.AI_MODEL_NAME || 'vulnora-qwen2.5-coder-3b-lora',
};
