import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const imported = await import('../public/preset_share.js');
const PS = imported.default || globalThis.PresetShare;

test('parses preset deep links and rejects hostile input', () => {
  assert.equal(PS.parsePresetQuery('?preset=network'), 'network');
  assert.equal(PS.parsePresetQuery('?theme=dark&preset=cpu_timeout'), 'cpu_timeout');
  assert.equal(PS.parsePresetQuery('?preset='), null);
  assert.equal(PS.parsePresetQuery('?preset=<script>'), null);
  assert.equal(PS.parsePresetQuery('?preset=../../etc'), null);
  assert.equal(PS.parsePresetQuery('?preset=not_a_preset'), null);
  assert.equal(PS.parsePresetQuery(''), null);
  assert.equal(PS.parsePresetQuery('?theme=dark'), null);
  assert.equal(PS.parsePresetQuery(null), null);
});

test('builds links preserving theme/embed params', () => {
  assert.equal(PS.buildPresetQuery('', 'network'), '?preset=network');
  assert.equal(PS.buildPresetQuery('?theme=dark', 'env_leak'), '?theme=dark&preset=env_leak');
  assert.equal(PS.buildPresetQuery('?preset=old&theme=dark', 'memory_cap'), '?theme=dark&preset=memory_cap');
  assert.equal(PS.buildPresetQuery('?preset=old', null), '');
  assert.equal(PS.buildPresetQuery('?preset=old', 'bad preset!'), '');
});

test('deck wires preset deep links with textContent-safe handlers', () => {
  for (const f of ['public/preset_share.js', 'public/capsule_engine.js', 'public/index.html']) {
    assert.ok(fs.existsSync(path.join(ROOT, f)), `missing ${f}`);
  }
  const html = fs.readFileSync(path.join(ROOT, 'public', 'index.html'), 'utf8');
  for (const needle of ['preset_share.js', 'btnCopyPresetLink', 'Copy Share Link']) {
    assert.ok(html.includes(needle), `index.html missing: ${needle}`);
  }
  const js = fs.readFileSync(path.join(ROOT, 'public', 'capsule_engine.js'), 'utf8');
  for (const needle of ['syncPresetUrl', 'deepLinkedPreset', 'PresetShare.parsePresetQuery', 'PresetShare.buildPresetQuery', 'btnCopyPresetLink']) {
    assert.ok(js.includes(needle), `capsule_engine.js missing: ${needle}`);
  }
  const span = js.slice(js.indexOf('function syncPresetUrl'), js.indexOf('function syncPresetUrl') + 2000);
  assert.ok(!/\.innerHTML\s*=/.test(span), 'deep-link path must not use innerHTML');
});
