/* Fake ownership-verification endpoints for LOCAL TESTS ONLY.
 *
 * Stands in for the two public verification channels the Worker
 * checks, so the miniflare suite can run offline and deterministically:
 *   GET  /dns-query?name=_secuscan.<domain>&type=TXT
 *        -> Cloudflare DoH dns-json shape; answers only for primed
 *           domains (a primed domain returns its token as a TXT
 *           record "secuscan-verify=<token>").
 *   GET  /.well-known/secuscan-verify.txt   (header X-Verify-Target)
 *        -> the primed token as plain text, or 404.
 *
 * Control: POST /__prime {"domain": "...", "token": "...", "via":
 * "dns"|"file"|"both"} stores the token a domain is expected to prove
 * and which channel(s) may prove it (default "both"); GET /__state
 * dumps the map.
 *
 * Usage: node fake_verify.mjs --port 0
 * Prints one JSON line: {"verifyUrl": "http://127.0.0.1:<port>"}
 */
import http from 'node:http';

const args = process.argv.slice(2);
const opt = (k, d) => { const i = args.indexOf(k); return i >= 0 ? args[i + 1] : d; };
const PORT = parseInt(opt('--port', '0'), 10);

const primed = new Map(); // domain -> {token, via}

const server = http.createServer((req, res) => {
  const u = new URL(req.url, 'http://fake');
  const chunks = [];
  req.on('data', (c) => chunks.push(c));
  req.on('end', () => {
    const body = Buffer.concat(chunks).toString('utf8');
    if (req.method === 'POST' && u.pathname === '/__prime') {
      try {
        const j = JSON.parse(body || '{}');
        if (j.domain && j.token) {
          primed.set(j.domain, { token: j.token, via: j.via || 'both' });
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true, domains: [...primed.keys()] }));
      } catch (e) {
        res.writeHead(400); res.end('{}');
      }
      return;
    }
    if (req.method === 'GET' && u.pathname === '/__state') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ primed: Object.fromEntries(primed) }));
      return;
    }
    if (req.method === 'GET' && u.pathname === '/dns-query') {
      const name = (u.searchParams.get('name') || '').replace(/\.$/, '');
      const domain = name.startsWith('_secuscan.') ? name.slice('_secuscan.'.length) : null;
      const entry = domain ? primed.get(domain) : null;
      const token = entry && (entry.via === 'dns' || entry.via === 'both')
        ? entry.token : null;
      res.writeHead(200, { 'Content-Type': 'application/dns-json' });
      if (!token) {
        res.end(JSON.stringify({ Status: 0, Question: [{ name, type: 16 }] }));
        return;
      }
      res.end(JSON.stringify({
        Status: 0,
        Question: [{ name, type: 16 }],
        Answer: [{ name, type: 16, TTL: 60, data: `"secuscan-verify=${token}"` }],
      }));
      return;
    }
    if (req.method === 'GET' && u.pathname === '/.well-known/secuscan-verify.txt') {
      const domain = req.headers['x-verify-target'] || '';
      const entry = primed.get(domain);
      const token = entry && (entry.via === 'file' || entry.via === 'both')
        ? entry.token : null;
      if (!token) { res.writeHead(404); res.end('not found'); return; }
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.end(token + '\n');
      return;
    }
    res.writeHead(404); res.end('{}');
  });
});

server.listen(PORT, '127.0.0.1', () => {
  console.log(JSON.stringify({ verifyUrl: `http://127.0.0.1:${server.address().port}` }));
});
