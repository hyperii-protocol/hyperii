import { config } from './config.js';
import { ensureBlogSchema, pool } from './db.js';
import { createRestServer, loadTlsOptions } from './restServer.js';
import { BlogWsServer } from './wsServer.js';

const tlsOptions = loadTlsOptions();
const wsServer = new BlogWsServer(tlsOptions);
const restServer = createRestServer(wsServer);

async function start(): Promise<void> {
  try {
    await ensureBlogSchema();
  } catch (err) {
    console.error('[StandardDispatch] Failed to initialize blog schema:', err);
  }

  const httpScheme = tlsOptions ? 'https' : 'http';
  const wsScheme = tlsOptions ? 'wss' : 'ws';

  restServer.listen(config.restPort, config.bindHost, () => {
    console.log(
      `[StandardDispatch] Legacy REST backend listening on ${httpScheme}://${config.bindHost}:${config.restPort}`,
    );
  });

  wsServer.listen(config.wsPort, config.bindHost, () => {
    console.log(
      `[StandardDispatch] Legacy WS backend listening on ${wsScheme}://${config.bindHost}:${config.wsPort}/ws`,
    );
  });
}

void start();

function shutdown(): void {
  wsServer.close(() => {
    void pool.end();
    restServer.close(() => process.exit(0));
  });
}

process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
