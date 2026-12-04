const test = require('node:test');
const assert = require('node:assert');
const { runEval } = require('../eval/run');

test('eval: overall includes unsupported formats; zero leaks on supported formats, zero false positives, structure intact', () => {
  const r = runEval({ count: 50, injectionCount: 5, seed: 7 });
  assert.strictEqual(r.supportedFormats.beforeScrubLeakPct, 100);
  assert.strictEqual(r.supportedFormats.leaked, 0, JSON.stringify(r.leaks));
  // Overall must include unsupported formats, and their leaks must be counted, not hidden.
  const unsupported = Object.values(r.unsupportedFormats).reduce((a, v) => a + v.planted, 0);
  assert.strictEqual(r.overall.plantedValues, r.supportedFormats.plantedValues + unsupported);
  assert.strictEqual(r.overall.leaked, Object.values(r.unsupportedFormats).reduce((a, v) => a + v.leaked, 0));
  // Flagged-for-review values that remain in the export are counted as leaks.
  assert.ok(r.flaggedNotRemoved.count <= r.overall.leaked);
  assert.strictEqual(r.promptInjection.leaked, 0);
  assert.strictEqual(r.falsePositives.altered, 0);
  assert.strictEqual(r.tokenConsistency.pct, 100);
  assert.strictEqual(r.structurePreserved.pct, 100);
});
