/* Fake E2B control plane + envd for LOCAL TESTS ONLY.
 *
 * Implements just the wire surface src/worker.js uses:
 *   POST   /sandboxes                 (control plane, api.e2b.app shape)
 *   DELETE /sandboxes/:id
 *   POST   /files?username&path       (envd upload)
 *   POST   /process.Process/Start     (envd Connect-JSON, framed)
 *
 * Modes:
 *   canned - Start immediately returns framed start+end(exit 0) events.
 *   exec   - Start materialises the uploaded files into a temp dir and
 *            really launches the uploaded runner.py against the
 *            uploaded job.json (whose callback_url points back at the
 *            Worker under test), then returns the framed events. This
 *            makes the MCP end-to-end test run the REAL engines on
 *            this machine while only the E2B transport is faked.
 *
 * Introspection for tests: GET /__state -> recorded calls.
 * Usage: node fake_e2b.mjs --port 0 --mode canned|exec
 * Prints one JSON line: {"fakeUrl": "http://127.0.0.1:<port>"}
 */
import http from 'node:http';
import { createHash } from 'node:crypto';
import { spawn } from 'node:child_process';
import { mkdtempSync, mkdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';

const args = process.argv.slice(2);
const opt = (k, d) => { const i = args.indexOf(k); return i >= 0 ? args[i + 1] : d; };
const MODE = opt('--mode', 'canned');
const PORT = parseInt(opt('--port', '0'), 10);

const state = {
  mode: MODE,
  creates: [], uploads: [], starts: [], deletes: [],
  files: new Map(), // path -> Buffer
  counter: 0,
};

function frame(payload, flag = 0) {
  const body = Buffer.from(JSON.stringify(payload));
  const out = Buffer.alloc(5 + body.length);
  out[0] = flag;
  out.writeUInt32BE(body.length, 1);
  body.copy(out, 5);
  return out;
}

function parseFrames(buf) {
  const msgs = [];
  let off = 0;
  while (buf.length - off >= 5) {
    const flag = buf[off];
    const len = buf.readUInt32BE(off + 1);
    if (buf.length - off < 5 + len) break;
    const payload = buf.subarray(off + 5, off + 5 + len);
    off += 5 + len;
    if (flag & 2) { msgs.push({ endStream: true }); continue; }
    try { msgs.push(JSON.parse(payload.toString('utf8'))); } catch (e) { msgs.push({ unparsed: true }); }
  }
  return msgs;
}

function execStart(cmd) {
  // Materialise uploads: /home/user/zg/<name> -> <tmp>/zg/<name>
  const dir = mkdtempSync(join(tmpdir(), 'zg-fake-'));
  const zg = join(dir, 'zg');
  mkdirSync(zg, { recursive: true });
  for (const [path, bytes] of state.files) {
    const name = path.split('/').pop();
    writeFileSync(join(zg, name), bytes);
  }
  state.execDir = dir;
  const child = spawn('python3', [join(zg, 'runner.py'), join(zg, 'job.json')],
    { cwd: zg, detached: true, stdio: ['ignore', 'pipe', 'pipe'] });
  state.execLog = '';
  child.stdout.on('data', (d) => { state.execLog += d; });
  child.stderr.on('data', (d) => { state.execLog += d; });
  child.on('exit', (code) => { state.execExit = code; });
  child.unref();
}

const server = http.createServer((req, res) => {
  const u = new URL(req.url, 'http://fake');
  const chunks = [];
  req.on('data', (c) => chunks.push(c));
  req.on('end', () => {
    const body = Buffer.concat(chunks);
    if (u.pathname === '/__state') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        mode: state.mode, creates: state.creates, deletes: state.deletes,
        starts: state.starts.map((s) => ({ cmd: s.cmd })),
        uploads: state.uploads, execDir: state.execDir,
        execLog: state.execLog, execExit: state.execExit,
        jobJson: state.jobJson || null,
      }));
      return;
    }
    if (req.method === 'POST' && u.pathname === '/sandboxes') {
      state.counter += 1;
      const id = 'fake' + String(state.counter).padStart(4, '0');
      state.creates.push({ id, body: JSON.parse(body.toString('utf8') || '{}') });
      res.writeHead(201, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        sandboxID: id, templateID: 'base', envdVersion: 'fake-0',
        envdAccessToken: 'fake-envd-token', trafficAccessToken: null,
        domain: 'e2b.app',
      }));
      return;
    }
    if (req.method === 'DELETE' && u.pathname.startsWith('/sandboxes/')) {
      state.deletes.push(u.pathname.split('/').pop());
      res.writeHead(204); res.end();
      return;
    }
    if (req.method === 'POST' && u.pathname === '/files') {
      const path = u.searchParams.get('path');
      state.files.set(path, body);
      state.uploads.push({
        path, bytes: body.length,
        sha256: createHash('sha256').update(body).digest('hex'),
      });
      if (path.endsWith('job.json')) {
        try { state.jobJson = JSON.parse(body.toString('utf8')); } catch (e) {}
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ name: path.split('/').pop(), type: 'file', path }));
      return;
    }
    if (req.method === 'POST' && u.pathname === '/process.Process/Start') {
      const msgs = parseFrames(body);
      const startReq = msgs.find((m) => m.process);
      const cmd = startReq && startReq.process.args
        ? startReq.process.args[startReq.process.args.length - 1] : '';
      state.starts.push({ cmd });
      if (MODE === 'exec') { try { execStart(cmd); } catch (e) { state.execLog = 'exec failed: ' + e; } }
      res.writeHead(200, { 'Content-Type': 'application/connect+json' });
      // Shapes mirror the real envd 0.12.1 wire (verified live):
      // events wrapped in "event", end carries no exitCode on success.
      res.end(Buffer.concat([
        frame({ event: { start: { pid: 4242 } } }),
        frame({ event: { end: { exited: true, status: 'exit status 0' } } }),
        frame({}, 2),
      ]));
      return;
    }
    res.writeHead(404); res.end('{}');
  });
});

server.listen(PORT, '127.0.0.1', () => {
  console.log(JSON.stringify({ fakeUrl: `http://127.0.0.1:${server.address().port}` }));
});
