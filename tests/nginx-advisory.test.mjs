import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import vm from 'node:vm';

const read = (path) => readFileSync(new URL('../' + path, import.meta.url), 'utf8');
const feed = JSON.parse(read('feed.json'));
const advisory = feed.featured.find((item) => item.id === 'nginx2root');
const browser = vm.createContext({ window: {} });
vm.runInContext(read('extension/src/match.js'), browser);
vm.runInContext(read('data.js'), browser);

test('featured advisory is consistent across all published feed formats', () => {
  const authored = JSON.parse(read('data/featured.json')).find((item) => item.id === advisory.id);
  assert.deepEqual(advisory, authored);
  assert.deepEqual(JSON.parse(JSON.stringify(browser.window.ZERONT_DATA.featured)), feed.featured);
  for (const text of [advisory.fix_vi, advisory.fix_en]) {
    assert.match(text, /stable (?:từ )?1\.30\.7/);
    assert.match(text, /mainline (?:từ )?1\.31\.9/);
  }
  for (const path of ['feed.md', 'feed.xml']) {
    assert.ok(read(path).includes(advisory.affected_en));
    assert.ok(read(path).includes(advisory.fix_en));
  }
});

const cases = [
  ['nginx/1.9.4', 'clear'],
  ['nginx/1.9.5', 'match'],
  ['nginx/1.30.6', 'match'],
  ['nginx/1.30.7', 'patched'],
  ['nginx/1.30.8', 'patched'],
  ['nginx/1.30.9', 'patched'],
  ['nginx/1.31.0', 'match'],
  ['nginx/1.31.8', 'match'],
  ['nginx/1.31.9', 'patched'],
  ['nginx/1.31.10', 'clear'],
  ['nginx', undefined],
  ['nginx/1.30', undefined],
  ['Apache/2.4.66', undefined],
];

test('extension matches only the correct ranges from synthetic banners', () => {
  for (const [server, expected] of cases) {
    assert.equal(browser.zEvalFingerprint({ server }, feed.featured)[0]?.verdict, expected, server);
  }
  const legacy = { ...advisory, match: { ...advisory.match, patched_ranges: undefined } };
  assert.equal(browser.zEvalFingerprint({ server: 'nginx/1.30.8' }, [legacy])[0]?.verdict, 'patched');
  for (const expr of ['', 'junk', '>=1.30.7 junk', '>=1.30.7junk']) {
    assert.equal(browser.zInRange('1.30.8', expr), false, expr);
  }
});

test('MCP stdio tool agrees with extension on alert and no-alert cases', () => {
  const requests = cases.map(([server_header], id) => JSON.stringify({
    jsonrpc: '2.0', id, method: 'tools/call',
    params: { name: 'zeront_check_site', arguments: { server_header } },
  }));
  const run = spawnSync('python3', ['mcp/server.py'], {
    cwd: new URL('../', import.meta.url),
    input: requests.join('\n') + '\n',
    env: { ...process.env, ZERONT_FEED_FILE: 'feed.json' },
    encoding: 'utf8',
  });
  assert.equal(run.status, 0, run.stderr);
  const replies = run.stdout.trim().split('\n').map(JSON.parse);
  assert.equal(replies.length, cases.length);
  for (const { id, result } of replies) {
    assert.equal(result.isError, undefined, JSON.stringify(result));
    const resultText = JSON.parse(result.content[0].text);
    assert.deepEqual(resultText.matches.map((m) => m.flaw), cases[id][1] === 'match' ? [advisory.id] : [], cases[id][0]);
  }
});
