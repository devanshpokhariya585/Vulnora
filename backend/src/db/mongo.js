import { MongoClient } from 'mongodb';
import { settings } from '../config/env.js';

let client = null;
let database = null;

export async function connectToMongo(uri = settings.MONGODB_URI, dbName = settings.DATABASE_NAME) {
  if (client) {
    await client.close();
  }
  client = new MongoClient(uri);
  await client.connect();
  database = client.db(dbName);

  await database.collection('users').createIndex({ email: 1 }, { unique: true });
  await database.collection('scans').createIndex({ user_id: 1, created_at: -1 });
  await database
    .collection('contract_versions')
    .createIndex({ user_id: 1, contract_family: 1, version_number: -1 });
  await database
    .collection('remediation_patches')
    .createIndex({ user_id: 1, scan_id: 1, created_at: -1 });
  await database.collection('threat_models').createIndex({ user_id: 1, scan_id: 1, created_at: -1 });
  await database
    .collection('attack_paths')
    .createIndex({ user_id: 1, scan_id: 1, threat_model_id: 1 });

  return database;
}

export async function closeMongoConnection() {
  if (client) {
    await client.close();
    client = null;
    database = null;
  }
}

export function getDatabase() {
  if (!database) {
    throw new Error('MongoDB connection has not been initialized.');
  }
  return database;
}
