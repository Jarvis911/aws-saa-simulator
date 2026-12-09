import { spawn } from 'node:child_process';
import path from 'node:path';

console.log('Starting AWS SAA-C03 Local Simulator...');
console.log('  API Server : http://localhost:3001');
console.log('  Console UI : http://localhost:5173');

const tsxCli = path.resolve('node_modules', 'tsx', 'dist', 'cli.mjs');
const viteCli = path.resolve('node_modules', 'vite', 'bin', 'vite.js');

const server = spawn(process.execPath, [tsxCli, 'watch', 'server/index.ts'], {
  stdio: ['ignore', 'inherit', 'inherit'],
  env: { ...process.env, PORT: process.env.PORT || '3001' },
});

const client = spawn(process.execPath, [viteCli, '--port', '5173'], {
  stdio: ['ignore', 'inherit', 'inherit'],
});

function shutdown() {
  server.kill();
  client.kill();
  process.exit(0);
}

process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
server.on('exit', (code) => {
  if (code !== null && code !== 0) {
    client.kill();
    process.exit(code);
  }
});
client.on('exit', (code) => {
  if (code !== null && code !== 0) {
    server.kill();
    process.exit(code);
  }
});
