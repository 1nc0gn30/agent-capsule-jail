/**
 * A/B verdict formatter for the capsule run comparator.
 * Browser: <script src="verdict_format.js"></script> exposes window.VerdictFormat
 * (load before capsule_engine.js). Node: require('./verdict_format.js') returns
 * the same API (unit-tested). Pure functions: no DOM, no network, no secrets.
 * All values are plain text; the caller renders them with textContent only.
 */
(function (root, factory) {
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = factory();
  } else {
    root.VerdictFormat = factory();
  }
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  var MAX_SAMPLES = 12;
  var MAX_LINE = 300;

  function short(s, n) {
    s = String(s == null ? '' : s);
    return s.length > n ? s.slice(0, n) + '…' : s;
  }

  function runLabel(r, fallback) {
    if (!r) return fallback;
    var v = r.capsule_id || r.command || fallback || 'run';
    return short(String(v), 48);
  }

  function num(v) {
    var n = Number(v);
    return isFinite(n) ? n : 0;
  }

  function fmtDelta(v, digits) {
    var n = num(v);
    return (n >= 0 ? '+' : '') + n.toFixed(digits);
  }

  function verdictMarkdown(a, b, c) {
    c = c || {};
    var same = !!(c.sameExit && c.sameStatus && !num(c.added) && !num(c.removed));
    var lines = ['# A/B Compare Verdict', ''];
    lines.push('- A: ' + runLabel(a, 'baseline'));
    lines.push('- B: ' + runLabel(b, 'candidate'));
    lines.push('- verdict: ' + (same ? 'IDENTICAL OBSERVABLE BEHAVIOR' : 'DIVERGED'));
    lines.push('- exit: ' + (c.exitA == null ? '?' : c.exitA) + ' -> ' + (c.exitB == null ? '?' : c.exitB));
    lines.push('- status: ' + (c.statusA || '?') + ' -> ' + (c.statusB || '?'));
    lines.push('- wall Δ ms: ' + fmtDelta(c.durDelta, 1));
    lines.push('- cpu Δ s: ' + fmtDelta(c.cpuDelta, 3));
    lines.push('- rss Δ kB: ' + fmtDelta(Math.round(num(c.rssDelta)), 0));
    lines.push('- stdout: +' + num(c.added) + ' / -' + num(c.removed));
    var samps = [];
    (c.remSamp || []).slice(0, MAX_SAMPLES).forEach(function (l) { samps.push('- ' + short(l, MAX_LINE)); });
    (c.addSamp || []).slice(0, MAX_SAMPLES).forEach(function (l) { samps.push('+ ' + short(l, MAX_LINE)); });
    if (samps.length) { lines.push('', '## stdout sample'); lines = lines.concat(samps); }
    return lines.join('\n');
  }

  return {
    verdictMarkdown: verdictMarkdown,
    runLabel: runLabel
  };
});
