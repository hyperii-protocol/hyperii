import http from 'k6/http';
import { check, sleep } from 'k6';

export const options = {
  scenarios: {
    viva_burst: {
      executor: 'constant-vus',
      vus: 25,
      duration: '15s',
    },
  },
  insecureSkipTLSVerify: true,
  thresholds: {
    http_req_failed: ['rate<0.01'],
    http_req_duration: ['p(95)<500'],
  },
};

const BASE_URL = __ENV.TARGET_URL || 'https://localhost:3001';

export default function () {
  const healthRes = http.get(`${BASE_URL}/api/health`);
  check(healthRes, {
    'health status 200': (r) => r.status === 200,
  });

  const postsRes = http.get(`${BASE_URL}/api/posts?page=1&limit=9`);
  check(postsRes, {
    'posts status 200': (r) => r.status === 200,
  });

  sleep(0.1);
}
