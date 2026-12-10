import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import cors from 'cors';
import express, { type Express, type NextFunction, type Request, type Response } from 'express';
import { config } from './config.js';
import { ENTITY_SCHEMAS, ROUTE_MANIFEST } from './routeManifest.js';
import { createAiRouter } from './routes/aiRoutes.js';
import { createAuthRouter } from './routes/authRoutes.js';
import { createHealthRouter } from './routes/healthRoutes.js';
import { createPostRouter } from './routes/postRoutes.js';
import type { BlogWsServer } from './wsServer.js';

export function createRestApp(wsServer: BlogWsServer): Express {
  const app = express();

  app.use(
    cors({
      origin(origin, callback) {
        if (!origin || config.allowedOrigins.has(origin)) {
          callback(null, true);
        } else {
          callback(new Error(`CORS origin blocked: ${origin}`));
        }
      },
      methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
      allowedHeaders: ['Content-Type', 'Authorization', 'X-Idempotency-Key'],
    }),
  );

  app.use(express.json({ limit: '2mb' }));

  app.use('/api/ai', createAiRouter(wsServer));
  app.use('/api/auth', createAuthRouter());
  app.use('/api/health', createHealthRouter(wsServer));
  app.use('/api/posts', createPostRouter(wsServer));
  app.get('/api/routes', (_req, res) => {
    res.json({ ok: true, routes: ROUTE_MANIFEST, entities: ENTITY_SCHEMAS });
  });

  // Always return JSON errors (never HTML stack traces) when Burp injects malformed JSON or blocked origins
  app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    if (err instanceof SyntaxError && 'body' in err) {
      res.status(400).json({ ok: false, error: 'Malformed JSON request body.' });
      return;
    }
    const message = err instanceof Error ? err.message : 'Unexpected server error.';
    const status = message.startsWith('CORS origin blocked:') ? 403 : 500;
    res.status(status).json({ ok: false, error: message });
  });

  return app;
}

export function loadTlsOptions(): { key: Buffer; cert: Buffer } | undefined {
  if (!config.tlsEnabled) return undefined;
  return {
    key: fs.readFileSync(config.tlsKeyPath),
    cert: fs.readFileSync(config.tlsCertPath),
  };
}

export function createRestServer(wsServer: BlogWsServer): http.Server | https.Server {
  const app = createRestApp(wsServer);
  const tls = loadTlsOptions();
  return tls ? https.createServer(tls, app) : http.createServer(app);
}
