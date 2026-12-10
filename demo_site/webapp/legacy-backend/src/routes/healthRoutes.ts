import { Router, type Request, type Response } from 'express';
import { getDbHealthSummary } from '../db.js';
import type { BlogWsServer } from '../wsServer.js';

export function createHealthRouter(wsServer: BlogWsServer): Router {
  const router = Router();

  router.get('/', async (_req: Request, res: Response) => {
    const postgres = await getDbHealthSummary();
    res.status(postgres.connected ? 200 : 503).json({
      ok: postgres.connected,
      service: 'StandardDispatch Blog',
      postgres,
      activeWsClients: wsServer.clientCount,
    });
  });

  return router;
}
