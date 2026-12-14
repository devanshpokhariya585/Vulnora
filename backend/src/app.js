import express from 'express';
import cors from 'cors';
import { settings } from './config/env.js';
import { securityHeaders } from './middleware/securityHeaders.js';
import authRoutes from './routes/auth.js';
import scanRoutes from './routes/scans.js';
import autofixRoutes from './routes/autofix.js';
import threatModelRoutes from './routes/threatModel.js';
import dashboardRoutes from './routes/dashboard.js';
import { HttpError } from './utils/errors.js';

export function createApp() {
  const app = express();

  app.use(
    cors({
      origin: settings.CORS_ORIGINS,
      credentials: true,
      methods: ['GET', 'POST', 'PATCH', 'DELETE', 'OPTIONS'],
      allowedHeaders: ['Authorization', 'Content-Type'],
    })
  );

  app.use(securityHeaders);
  app.use(express.json({ limit: '1mb' }));

  app.get('/api/health', (_req, res) => {
    res.json({
      status: 'ok',
      service: 'Vulnora AI API (Node.js + Express)',
      ai_model: settings.AI_MODEL_NAME,
    });
  });

  app.use('/api/auth', authRoutes);
  app.use('/api/scans', scanRoutes);
  app.use('/api/autofix', autofixRoutes);
  app.use('/api/threat-model', threatModelRoutes);
  app.use('/api/dashboard', dashboardRoutes);

  app.use((err, _req, res, _next) => {
    if (err instanceof HttpError) {
      for (const [key, val] of Object.entries(err.headers || {})) {
        res.setHeader(key, val);
      }
      return res.status(err.status).json({ detail: err.detail });
    }

    if (err?.type === 'entity.parse.failed') {
      return res.status(400).json({ detail: 'Invalid JSON request body.' });
    }

    console.error('Unhandled API error:', err);
    return res.status(500).json({ detail: 'Internal server error' });
  });

  return app;
}
