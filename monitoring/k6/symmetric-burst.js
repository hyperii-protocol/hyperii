import http from 'k6/http';
import ws from 'k6/ws';
import { check, sleep } from 'k6';

const TARGET = (__ENV.TARGET || 'legacy').toLowerCase();
const LEGACY_API = __ENV.LEGACY_API_URL || 'https://127.0.0.1:3001';
const LEGACY_WS = __ENV.LEGACY_WS_URL || 'wss://127.0.0.1:3002/ws';
const HYPERII_API = __ENV.HYPERII_API_URL || 'https://127.0.0.1:4000';
const HYPERII_WS = __ENV.HYPERII_WS_URL || 'wss://127.0.0.1:4000/hyperii';

export const options = {
  insecureSkipTLSVerify: true,
  scenarios: {
    symmetric_burst: {
      executor: 'ramping-vus',
      startVUs: 0,
      stages: [
        { duration: '3s', target: 40 },
        { duration: '9s', target: 40 },
        { duration: '3s', target: 0 },
      ],
      gracefulRampDown: '1s',
    },
  },
  thresholds: {
    http_req_failed: ['rate<0.01'],
  },
};

export default function () {
  const isHyperii = TARGET === 'hyperii';
  const baseUrl = isHyperii ? HYPERII_API : LEGACY_API;
  const wsUrl = isHyperii ? HYPERII_WS : LEGACY_WS;

  const healthPath = isHyperii ? '/api/hyperii/health' : '/api/health';
  const statsPath = isHyperii ? '/api/hyperii/telemetry' : '/api/stats';

  const r1 = http.get(`${baseUrl}${healthPath}`, { tags: { endpoint: 'health' } });
  const r2 = http.get(`${baseUrl}/api/routes`, { tags: { endpoint: 'routes' } });
  const r3 = http.get(`${baseUrl}${statsPath}`, { tags: { endpoint: 'stats' } });

  check(r1, { 'health 200': (r) => r.status === 200 });
  check(r2, { 'routes 200': (r) => r.status === 200 });
  check(r3, { 'stats 200': (r) => r.status === 200 });

  // Periodically exercise WebSocket upgrade + ping exchange without exhausting Windows ephemeral ports
  if (__ITER % 10 === 0) {
    ws.connect(wsUrl, {}, (socket) => {
      socket.on('open', () => {
        if (isHyperii) {
          socket.ping();
        } else {
          socket.send(JSON.stringify({ type: 'ping', ts: Date.now() }));
        }
        socket.close();
      });
      socket.setTimeout(() => {
        socket.close();
      }, 400);
    });
  }

  sleep(0.02);
}
