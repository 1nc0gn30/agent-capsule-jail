import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const imported = await import('../public/verdict_format.js');
const VF = imported.default || globalThis.VerdictFormat;
const { verdictMarkdown } = VF;

function sampleRuns() {
  const a = { capsule_id: 'ab12cd34ef', exit_code: 0, status: 'ok', duration_ms: 120.5, cpu_time_user_s: 0.4, cpu_time_sys_s: 0.1, max_rss_kb: 9000, stdout: 'line1\nline2\n', fs_diff: { created: [{ path: '/tmp/x' }], modified: [], deleted: [] } };
  const b = { capsule_id: 'ef56gh78ij', exit_code: 0, status: 'ok', duration_ms: 150.2, cpu_time_user_s: 0.5, cpu_time_sys_s: 0.1, max_rss_kb: 9200, stdout: 'line1\nlineX\n', fs_diff: { created: [], modified: [], deleted: [] } };
  return { a, b };
}

test('identical runs produce an IDENTICAL verdict within limits', () => {
  const r = { capsule_id: 'same0001', exit_code: 0, status: 'ok', duration_ms: 10, cpu_time_user_s: 0.1, cpu_time_sys_s: 0, max_rss_kb: 1000, stdout: 'same\n', fs_diff: {} };
  const c = { sameExit: true, sameStatus: true, added: 0, removed: 0, addSamp: [], remSamp: [], exitA: 0, exitB: 0, statusA: 'ok', statusB: 'ok', durDelta: 0.5, cpuDelta: 0.001, rssDelta: 12 };
  const md = verdictMarkdown(r, r, c);
  assert.ok(md.includes('IDENTICAL OBSERVABLE BEHAVIOR'));
  assert.ok(md.split('\n').every((l) => l.length <= 320), 'no runaway lines');
});

test('diverged runs name both sides with deltas and samples', () => {
  const { a, b } = sampleRuns();
  const c = { sameExit: true, sameStatus: true, added: 1, removed: 1, addSamp: ['lineX'], remSamp: ['line2'], exitA: 0, exitB: 0, statusA: 'ok', statusB: 'ok', durDelta: 29.7, cpuDelta: 0.1, rssDelta: 200 };
  const md = verdictMarkdown(a, b, c);
  assert.ok(md.includes('DIVERGED'));
  assert.ok(md.includes('ab12cd34ef'));
  assert.ok(md.includes('ef56gh78ij'));
  assert.ok(md.includes('+29.7'));
  assert.ok(md.includes('+lineX') || md.includes('lineX'));
});

test('nulls and hostile capsules never throw and stay bounded', () => {
  // Markdown output is plain text (clipboard/file only, never injected as HTML
  // — see the wiring test); hostile ids may appear verbatim but truncated.
  const md = verdictMarkdown(null, { capsule_id: '<script>alert(1)</script>', exit_code: 1 }, {});
  assert.ok(typeof md === 'string' && md.length > 0);
  assert.ok(md.includes('run') || md.includes('script'));
  const evil = verdictMarkdown({ capsule_id: 'x'.repeat(500) }, null, { addSamp: ['y'.repeat(2000)] });
  assert.ok(evil.split('\n').every((l) => l.length <= 320));
});

test('deck wires verdict export with textContent-safe handlers', () => {
  for (const f of ['public/verdict_format.js', 'public/capsule_engine.js', 'public/index.html']) {
    assert.ok(fs.existsSync(path.join(ROOT, f)), `missing ${f}`);
  }
  const html = fs.readFileSync(path.join(ROOT, 'public/index.html'), 'utf8');
  for (const needle of ['verdict_format.js', 'btnCopyVerdict', 'btnDownloadVerdict', 'Copy Verdict', 'Download .md']) {
    assert.ok(html.includes(needle), `index.html missing: ${needle}`);
  }
  const js = fs.readFileSync(path.join(ROOT, 'public/capsule_engine.js'), 'utf8');
  for (const needle of ['VerdictFormat.verdictMarkdown', 'state.lastVerdictMd', 'copyText(state.lastVerdictMd', 'capsule_']) {
    assert.ok(js.includes(needle), `capsule_engine.js missing: ${needle}`);
  }
  const span = js.slice(js.indexOf('state.lastVerdictMd ='), js.indexOf('state.lastVerdictMd =') + 1500);
  assert.ok(!/innerHTML\s*=/.test(span), 'verdict handoff must not use innerHTML');
});
