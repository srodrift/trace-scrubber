// npm run eval — measures leakage, recall by category, false positives, consistency, structure preservation.
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { generate } = require('./generate');
const { scrubTrace } = require('../src/scrubber');
const { TOKEN_RE, suspiciousFragments } = require('../src/detectors');

function runEval({ count = 50, injectionCount = 5, seed = 42 } = {}) {
  const tokenKey = crypto.randomBytes(32);
  const cases = generate({ count, injectionCount, seed });
  const byCat = {}, unseen = {};
  let plantedSeen = 0, leakedBefore = 0, leakedAfter = 0, controlsTotal = 0, controlsLost = 0;
  let allPlanted = 0, allLeaked = 0, flaggedButLeaked = 0;
  let consistencyOk = 0, consistencyTotal = 0, structureOk = 0, flaggedForReview = 0;
  const inj = { traces: 0, plantedInPayloads: 0, leaked: 0 };
  const voice = { traces: 0, plantedValues: 0, leaked: 0, supportedPlanted: 0, supportedLeaked: 0 };
  const leaks = [];

  for (const c of cases) {
    const raw = JSON.stringify(c.trace);
    const { scrubbed, report } = scrubTrace(c.trace, { tokenKey });
    const out = JSON.stringify(scrubbed);
    if (Object.values(report.preserved).every(Boolean)) structureOk++;
    flaggedForReview += report.potentialMisses.length;

    for (const p of c.planted) {
      const before = raw.includes(p.value);
      const after = out.includes(p.value);
      allPlanted++; if (after) allLeaked++;
      if (c.voice) { voice.plantedValues++; if (after) voice.leaked++; if (p.seen) { voice.supportedPlanted++; if (after) voice.supportedLeaked++; } }
      if (!p.seen) {
        const u = (unseen[p.category] ||= { planted: 0, caught: 0, leaked: 0, flaggedButLeaked: 0 });
        u.planted++;
        if (!after) u.caught++;
        else {
          u.leaked++;
          // Flagged for review is NOT scrubbed: the value is still in the export. Counted as a leak.
          if (suspiciousFragments(out).includes(p.value)) { u.flaggedButLeaked++; flaggedButLeaked++; }
        }
        continue;
      }
      const s = (byCat[p.category] ||= { planted: 0, removed: 0 });
      s.planted++; plantedSeen++;
      if (before) leakedBefore++;
      if (after) { leakedAfter++; leaks.push({ trace: c.trace.trace_id, category: p.category }); } else s.removed++;
      if (c.injected) { inj.plantedInPayloads++; if (after) inj.leaked++; }
    }
    if (c.injected) inj.traces++;
    if (c.voice) voice.traces++;

    for (const v of c.controls) { controlsTotal++; if (!out.includes(v)) controlsLost++; }

    // Consistency: one card / one email per trace must map to exactly one token, despite format differences.
    for (const type of ['EMAIL', 'CREDIT_CARD']) {
      consistencyTotal++;
      const toks = new Set((out.match(TOKEN_RE) || []).filter((t) => t.startsWith(type + '_')));
      if (toks.size === 1) consistencyOk++;
    }
  }

  const pct = (a, b) => (b ? +((100 * a) / b).toFixed(1) : 0);
  return {
    generatedAt: new Date().toISOString(),
    config: { traces: count, injectionTraces: injectionCount, seed },
    // Headline: ALL planted sensitive values, including formats we don't support.
    overall: { plantedValues: allPlanted, leaked: allLeaked, removed: allPlanted - allLeaked, leakRatePct: pct(allLeaked, allPlanted), recallPct: pct(allPlanted - allLeaked, allPlanted) },
    // Subset: only formats the detectors are designed for.
    supportedFormats: { plantedValues: plantedSeen, leaked: leakedAfter, removed: plantedSeen - leakedAfter, leakRatePct: pct(leakedAfter, plantedSeen), recallPct: pct(plantedSeen - leakedAfter, plantedSeen), beforeScrubLeakPct: pct(leakedBefore, plantedSeen) },
    flaggedNotRemoved: { count: flaggedButLeaked, note: 'Flagged for human review but still present in the export. Counted as leaked, not scrubbed.' },
    recallByCategory: Object.fromEntries(Object.entries(byCat).map(([k, v]) => [k, { ...v, recallPct: pct(v.removed, v.planted) }])),
    promptInjection: { ...inj, leakRatePct: pct(inj.leaked, inj.plantedInPayloads) },
    voiceTraces: { ...voice, leakRatePct: pct(voice.leaked, voice.plantedValues) },
    unsupportedFormats: Object.fromEntries(Object.entries(unseen).map(([k, v]) => [k, { ...v, recallPct: pct(v.caught, v.planted) }])),
    falsePositives: { controlValues: controlsTotal, altered: controlsLost, ratePct: pct(controlsLost, controlsTotal) },
    tokenConsistency: { checks: consistencyTotal, passed: consistencyOk, pct: pct(consistencyOk, consistencyTotal) },
    structurePreserved: { traces: count, ok: structureOk, pct: pct(structureOk, count) },
    potentialMissesFlaggedTotal: flaggedForReview,
    leaks: leaks.slice(0, 20),
    note: 'Overall = every planted sensitive value, including formats the detectors do not support. Supported-formats = the subset the detectors are designed for. Flagged values still present in the export count as leaks. Synthetic benchmark written by the same team as the detectors: it shows the system works as designed, not that real-world data is fully covered.',
  };
}

if (require.main === module) {
  const res = runEval();
  fs.writeFileSync(path.join(__dirname, 'results.json'), JSON.stringify(res, null, 2));
  const line = '─'.repeat(64);
  const f = (a, b) => `${a}/${b}`;
  console.log(`\nTRACE SCRUBBER EVAL  (${res.config.traces} traces: ${res.promptInjection.traces} prompt-injection, ${res.voiceTraces.traces} voice)\n${line}`);
  console.log(`ALL planted values       leaked ${f(res.overall.leaked, res.overall.plantedValues)} (${res.overall.leakRatePct}%)   removed ${res.overall.recallPct}%`);
  console.log(`  supported formats      leaked ${f(res.supportedFormats.leaked, res.supportedFormats.plantedValues)} (${res.supportedFormats.leakRatePct}%)`);
  console.log(`  unsupported formats    leaked ${f(res.overall.leaked - res.supportedFormats.leaked, res.overall.plantedValues - res.supportedFormats.plantedValues)}   (of which flagged for review but NOT removed: ${res.flaggedNotRemoved.count})`);
  console.log(`Prompt-injection traces  leaked ${f(res.promptInjection.leaked, res.promptInjection.plantedInPayloads)} supported-format values`);
  console.log(`Voice-agent traces       leaked ${f(res.voiceTraces.leaked, res.voiceTraces.plantedValues)} all values; ${f(res.voiceTraces.supportedLeaked, res.voiceTraces.supportedPlanted)} supported-format`);
  console.log(`False positives          ${f(res.falsePositives.altered, res.falsePositives.controlValues)} debug values altered (${res.falsePositives.ratePct}%)`);
  console.log(`Token consistency        ${f(res.tokenConsistency.passed, res.tokenConsistency.checks)}   Structure preserved ${f(res.structurePreserved.ok, res.structurePreserved.traces)}`);
  console.log(`${line}\nSupported formats (recall)`);
  for (const [k, v] of Object.entries(res.recallByCategory)) console.log(`  ${k.padEnd(18)} ${String(v.recallPct).padStart(5)}%  (${f(v.removed, v.planted)})`);
  console.log(`Unsupported formats (recall) — known gaps`);
  for (const [k, v] of Object.entries(res.unsupportedFormats)) console.log(`  ${k.padEnd(18)} ${String(v.recallPct).padStart(5)}%  (${f(v.caught, v.planted)}; flagged-not-removed ${v.flaggedButLeaked})`);
  console.log(`${line}\nWrote eval/results.json\n`);
}

module.exports = { runEval };
