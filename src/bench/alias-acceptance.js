import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execute } from '../cli.js';

const directory = await mkdtemp(join(tmpdir(), 'vent-alias-acceptance-'));

async function trial(id, mode, evidence) {
  return execute(['alias-run', '--store', directory, '--id', id,
    '--mode', mode, '--evidence', evidence]);
}

function summarize(body) {
  return {
    id: body.id,
    mode: body.mode,
    evidenceMode: body.capture.evidenceMode,
    outcome: body.verdict.outcome,
    modernAcceptance: body.verdict.modernAcceptance,
    phases: body.verdict.phases.map((p) => ({
      phase: p.phase,
      decided: p.decided,
      interface: p.interface,
      evidence: p.evidence,
    })),
    sharedEntry: {
      relative: body.sharedEntry.relative,
      names: body.sharedEntry.names,
      bytes: body.sharedEntry.entry.bytes,
    },
  };
}

try {
  // Two distinguishable real-call trials under one entry address and output.
  const legacy = await trial('legacy-run', 'legacy', 'both');
  const modern = await trial('modern-run', 'modern', 'both');
  const switchRun = await trial('switch-run', 'switch', 'both');

  assert.equal(legacy.verdict.modernAcceptance, false);
  assert.equal(modern.verdict.modernAcceptance, true);
  assert.equal(switchRun.verdict.modernAcceptance, false);

  // Same image-relative entry address and entry bytes across all three runs.
  const ref = legacy.sharedEntry;
  for (const body of [modern, switchRun]) {
    assert.equal(body.sharedEntry.relative, ref.relative);
    assert.equal(body.sharedEntry.entry.bytes, ref.entry.bytes);
  }
  // The blower output is identical between the legacy and modern invocations.
  const duty = (body) => body.capture.samples.map((s) => s.entry.readings.duty);
  assert.deepEqual(duty(legacy), duty(modern));

  // The switch keeps the early legacy attribution despite the later modern call.
  assert.equal(switchRun.verdict.phases[0].interface, 'legacy_profile');
  assert.equal(switchRun.verdict.phases[1].interface, 'modern_profile');

  // Missing-evidence benches: what can still be re-checked.
  const entryOnly = await trial('entry-only', 'modern', 'entry');
  assert.equal(entryOnly.verdict.outcome, 'review-indeterminate');
  assert.equal(entryOnly.verdict.modernAcceptance, false);
  assert.ok(entryOnly.verdict.phases.every((p) => p.decided === 'interface-indeterminate'));
  assert.equal(entryOnly.capture.audit, null);

  const callOnly = await trial('call-only', 'modern', 'call');
  assert.equal(callOnly.verdict.modernAcceptance, true);
  assert.ok(callOnly.verdict.phases.every((p) => p.evidence.entry === false));

  // Sealed records remain viewable and independently re-attestable.
  for (const id of ['legacy-run', 'modern-run', 'switch-run', 'entry-only', 'call-only']) {
    const shown = await execute(['alias-show', '--store', directory, '--id', id]);
    const attestation = await execute(['alias-attest', '--store', directory, '--id', id]);
    assert.equal(attestation.result, 'confirmed', 'attestation failed for ' + id);
    assert.equal(shown.id, id);
  }

  // Reused identifiers are refused.
  await assert.rejects(trial('entry-only', 'modern', 'entry'), { code: 'CONFLICT' });

  // The single-entry workflow on the same store stays fully usable.
  const single = await execute(['run', '--store', directory, '--id', 'single-normal',
    '--site', 'nursery', '--condition', 'normal']);
  assert.equal(single.verdict.outcome, 'accepted');
  assert.equal((await execute(['attest', '--store', directory, '--id', 'single-normal'])).result,
    'confirmed');

  const index = await execute(['alias-list', '--store', directory]);
  console.log(JSON.stringify({
    trials: [legacy, modern, switchRun, entryOnly, callOnly].map(summarize),
    aliasIndex: index.items.map((i) => ({ id: i.id, outcome: i.outcome, modern: i.modernAcceptance })),
  }, null, 2));
} finally {
  await rm(directory, { recursive: true, force: true });
}
