import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const defaultCertsDir = path.resolve(__dirname, '../../certs');

const extraOrigins = (process.env.CORS_ORIGINS ?? '')
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean);

export const config = {
  bindHost: process.env.BIND_HOST ?? '0.0.0.0',
  restPort: Number(process.env.PORT || process.env.REST_PORT) || 3001,
  wsPort: Number(process.env.WS_PORT) || 3002,
  tlsEnabled: process.env.TLS_ENABLED === 'true',
  tlsCertPath: process.env.TLS_CERT_PATH ?? path.join(defaultCertsDir, 'server.crt'),
  tlsKeyPath: process.env.TLS_KEY_PATH ?? path.join(defaultCertsDir, 'server.key'),
  databaseUrl:
    process.env.DATABASE_URL ??
    'postgres://postgres:postgres@localhost:5433/standarddispatch',
  jwtSecret:
    process.env.JWT_SECRET ?? 'standarddispatch-jwt-secret-2026',
  allowedOrigins: new Set([
    'http://localhost:5175',
    'http://127.0.0.1:5175',
    'https://localhost:5175',
    'https://127.0.0.1:5175',
    'http://192.168.19.1:5175',
    'https://192.168.19.1:5175',
    ...extraOrigins,
  ]),
};
