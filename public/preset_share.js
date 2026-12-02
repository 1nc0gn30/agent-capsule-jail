/**
 * Shareable capsule preset links: `?preset=<name>` deep links.
 * Browser: <script src="preset_share.js"></script> exposes window.PresetShare.
 * Node: require('./preset_share.js') returns the same API (unit-tested).
 * Only the six built-in probe presets are accepted; anything else resolves
 * to null and the page falls back to its default preset.
 * Existing params (theme, embed) are preserved when building links.
 */
(function (root, factory) {
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = factory();
  } else {
    root.PresetShare = factory();
  }
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  var PRESETS = [
    'file_writer',
    'env_leak',
    'network',
    'cpu_timeout',
    'fork_ceiling',
    'memory_cap'
  ];

  function cleanPreset(value) {
    if (typeof value !== 'string') return null;
    var t = value.trim();
    return PRESETS.indexOf(t) !== -1 ? t : null;
  }

  function parsePresetQuery(search) {
    try {
      var q = String(search == null ? '' : search);
      if (q.charAt(0) === '?') q = q.slice(1);
      var parts = q.split('&');
      for (var i = 0; i < parts.length; i++) {
        var kv = parts[i].split('=');
        if (kv.length < 2) continue;
        var k = decodeURIComponent(kv[0].replace(/\+/g, ' '));
        if (k !== 'preset') continue;
        var v = decodeURIComponent(kv.slice(1).join('=').replace(/\+/g, ' '));
        var clean = cleanPreset(v);
        if (clean) return clean;
        return null;
      }
      return null;
    } catch (e) {
      return null;
    }
  }

  function buildPresetQuery(search, preset) {
    var q = String(search == null ? '' : search);
    if (q.charAt(0) === '?') q = q.slice(1);
    var kept = [];
    var parts = q ? q.split('&') : [];
    for (var i = 0; i < parts.length; i++) {
      var kv = parts[i].split('=');
      var k = '';
      try { k = decodeURIComponent(kv[0].replace(/\+/g, ' ')); } catch (e) { continue; }
      if (k === 'preset' || k === '') continue;
      kept.push(parts[i]);
    }
    var clean = cleanPreset(preset);
    if (clean) kept.push('preset=' + encodeURIComponent(clean));
    return kept.length ? '?' + kept.join('&') : '';
  }

  return {
    PRESETS: PRESETS.slice(),
    parsePresetQuery: parsePresetQuery,
    buildPresetQuery: buildPresetQuery,
    cleanPreset: cleanPreset
  };
});
