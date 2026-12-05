/* Serve src/worker.js under Miniflare with the fake E2B behind it,
 * for the MCP stdio test (test_mcp_worker.py).
 *
 *   node serve_worker.mjs --mode exec|canned
 *
 * exec   - fake E2B really runs the uploaded runner.py (real engines,
 *          callback lands back on this Worker) -> true end-to-end.
 * canned - fake E2B answers instantly and never runs anything; pair
 *          with a callback fired by the test itself when needed.
 *
 * Prints one JSON line: {"workerUrl": "...", "fakeUrl": "..."} then
 * stays alive until killed. PUBLIC_BASE_URL is set to the worker URL
 * so job.json points the runner's callback at this Worker instance.
 */
import { Miniflare } from 'miniflare';
import { spawn } from 'node:child_process';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, '..');
const args = process.argv.slice(2);
const mode = args.includes('--mode') ? args[args.indexOf('--mode') + 1] : 'exec';
const port = parseInt(args.includes('--port') ? args[args.indexOf('--port') + 1] : '18795', 10);

async function startFake(script, key) {
  const child = spawn('node', [join(HERE, script), '--port', '0',
    ...(script.includes('e2b') ? ['--mode', mode] : [])],
    { stdio: ['ignore', 'pipe', 'inherit'] });
  const url = await new Promise((resolve, reject) => {
    let buf = '';
    child.stdout.on('data', (d) => {
      buf += d;
      const m = buf.match(new RegExp(`\\{"${key}":\\s*"([^"]+)"\\}`));
      if (m) resolve(m[1]);
    });
    child.on('exit', () => reject(new Error(script + ' exited')));
    setTimeout(() => reject(new Error(script + ' start timeout')), 15000);
  });
  return { child, url };
}

const fakeBox = await startFake('fake_e2b.mjs', 'fakeUrl');
const fake = fakeBox.child;
const fakeUrl = fakeBox.url;
const verifyBox = await startFake('fake_verify.mjs', 'verifyUrl');
const verifyUrl = verifyBox.url;

const mf = new Miniflare({
  modules: [
    { type: 'ESModule', path: join(ROOT, 'src/worker.js') },
    { type: 'ESModule', path: join(ROOT, 'src/engines.js') },
  ],
  kvNamespaces: ['SCAN_KV'],
  bindings: {
    E2B_API_KEY: 'test-key-not-real',
    E2B_API_BASE: fakeUrl,
    E2B_ENVD_BASE: fakeUrl,
    E2B_TEMPLATE_ID: 'base',
    PUBLIC_BASE_URL: `http://127.0.0.1:${port}`,
    VERIFY_DOH_URL: verifyUrl + '/dns-query',
    VERIFY_FILE_BASE: verifyUrl,
  },
  host: '127.0.0.1',
  port,
});
const url = await mf.ready;
console.log(JSON.stringify({ workerUrl: String(url), fakeUrl, verifyUrl }));
process.on('SIGTERM', async () => {
  fake.kill(); verifyBox.child.kill(); await mf.dispose(); process.exit(0);
});
