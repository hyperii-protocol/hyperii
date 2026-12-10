import { spawn } from 'node:child_process';
import readline from 'node:readline';

const isWin = process.platform === 'win32';

const RESET = '\x1b[0m';
const services = [
  { name: 'legacy-backend', color: '\x1b[36m', workspace: 'legacy-backend' },
  { name: 'frontend      ', color: '\x1b[35m', workspace: 'frontend' },
];

const children = [];
let shuttingDown = false;

function pipePrefixed(stream, prefix, target) {
  if (!stream) return;
  const rl = readline.createInterface({ input: stream, crlfDelay: Infinity });
  rl.on('line', (line) => {
    target.write(`${prefix} ${line}\n`);
  });
}

function killTree(child) {
  if (!child.pid) return;
  if (isWin) {
    spawn('taskkill', ['/pid', String(child.pid), '/T', '/F'], { stdio: 'ignore' });
  } else {
    child.kill('SIGTERM');
  }
}

function shutdown(exitCode = 0) {
  if (shuttingDown) return;
  shuttingDown = true;
  for (const { proc } of children) {
    killTree(proc);
  }
  setTimeout(() => process.exit(exitCode), 250);
}

for (const svc of services) {
  const args = [`--workspace=${svc.workspace}`, 'run', 'dev'];
  const svcEnv = {
    ...process.env,
    FORCE_COLOR: '1',
    ...(svc.workspace === 'legacy-backend'
      ? { TLS_ENABLED: process.env.TLS_ENABLED ?? 'false' }
      : {}),
    ...(svc.workspace === 'frontend'
      ? { VITE_TLS_ENABLED: process.env.VITE_TLS_ENABLED ?? 'false' }
      : {}),
  };
  const proc = isWin
    ? spawn('cmd.exe', ['/c', 'npm', ...args], {
        stdio: ['ignore', 'pipe', 'pipe'],
        env: svcEnv,
      })
    : spawn('npm', args, {
        stdio: ['ignore', 'pipe', 'pipe'],
        env: svcEnv,
      });

  const prefix = `${svc.color}[${svc.name}]${RESET}`;
  pipePrefixed(proc.stdout, prefix, process.stdout);
  pipePrefixed(proc.stderr, prefix, process.stderr);

  proc.on('exit', (code) => {
    if (!shuttingDown) {
      console.error(`${prefix} exited with code ${code ?? 0}; stopping other services...`);
      shutdown(code ?? 1);
    }
  });

  children.push({ name: svc.name, color: svc.color, proc });
}

process.on('SIGINT', () => shutdown(0));
process.on('SIGTERM', () => shutdown(0));
