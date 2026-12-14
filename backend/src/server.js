import { settings } from './config/env.js';
import { connectToMongo, closeMongoConnection } from './db/mongo.js';
import { createApp } from './app.js';

const INSECURE_DEFAULT_SECRETS = new Set([
  'vulnora_dev_secret_key_change_me',
  'change_this_to_a_long_random_secret_key_in_production',
]);

async function startServer() {
  if (INSECURE_DEFAULT_SECRETS.has(settings.JWT_SECRET) || settings.JWT_SECRET.length < 32) {
    console.warn(
      'SECURITY WARNING: JWT_SECRET is using a weak or default placeholder value. ' +
        'Set a strong 32+ character JWT_SECRET in backend/.env before production deployment.'
    );
  }

  await connectToMongo(settings.MONGODB_URI, settings.DATABASE_NAME);
  console.log(`Connected to MongoDB database: ${settings.DATABASE_NAME}`);

  const app = createApp();
  const server = app.listen(settings.PORT, () => {
    console.log(`Vulnora AI Express API running at http://localhost:${settings.PORT}`);
  });

  const shutdown = async () => {
    console.log('Shutting down Vulnora AI API...');
    server.close(async () => {
      await closeMongoConnection();
      process.exit(0);
    });
  };

  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

startServer().catch((err) => {
  console.error('Failed to start Vulnora AI backend:', err);
  process.exit(1);
});
