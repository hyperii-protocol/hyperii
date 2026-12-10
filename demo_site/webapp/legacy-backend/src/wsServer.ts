import http from 'node:http';
import https from 'node:https';
import { WebSocketServer } from 'ws';

export type BlogEventType = 'POST_PUBLISHED' | 'POST_UPDATED' | 'POST_DELETED';

export class BlogWsServer {
  private readonly server: http.Server | https.Server;
  private readonly wss: WebSocketServer;

  constructor(tls?: { key: Buffer; cert: Buffer }) {
    this.server = tls ? https.createServer(tls) : http.createServer();
    this.wss = new WebSocketServer({
      server: this.server,
      path: '/ws',
      perMessageDeflate: false,
    });

    this.wss.on('error', (err) => {
      console.error('[StandardDispatch] WS server error (non-fatal):', err.message);
    });

    this.wss.on('connection', (socket) => {
      socket.on('error', (err) => {
        console.error('[StandardDispatch] WS client socket error (non-fatal):', err.message);
      });
    });
  }

  public get clientCount(): number {
    return this.wss.clients.size;
  }

  public listen(port: number, host = '0.0.0.0', cb?: () => void): void {
    this.server.listen(port, host, cb);
  }

  public broadcast(type: BlogEventType, payload: Record<string, unknown>): void {
    const message = JSON.stringify({
      type,
      timestamp: new Date().toISOString(),
      ...payload,
    });
    for (const client of this.wss.clients) {
      if (client.readyState === 1) {
        try {
          client.send(message);
        } catch (err) {
          console.error('[StandardDispatch] WS broadcast send error:', err);
        }
      }
    }
  }

  public close(cb?: () => void): void {
    this.wss.close(() => {
      this.server.close(() => cb?.());
    });
  }
}
