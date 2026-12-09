import assert from 'node:assert/strict';
import { test } from 'node:test';
import { withAliasBench, LEGACY_NAME, MODERN_NAME } from '../src/alias/build.js';
import { EVIDENCE_MODES, captureAliasRun, intendedInterface } from '../src/alias/capture.js';
import { parseAliasInventory, sharedAliasEntry } from '../src/alias/elf.js';
import { readAuditLog, interfaceCallRecords, validateAuditRecords } from '../src/alias/audit.js';
import { adjudicateTrial, phaseCallSlices, INTERFACE_VERDICTS } from '../src/alias/verdict.js';

async function withShared(callback) {
  await withAliasBench(async (bench) => {
    const duo = parseAliasInventory(bench).find(({ role }) => role === 'duo');
    const shared = sharedAliasEntry(duo);
    await callback(bench, shared);
  });
}

test('same entry address, bytes and blower output still produce distinguishable real calls', async () => {
  await withShared(async (bench, shared) => {
    const legacy = await captureAliasRun(bench, 'legacy', { evidenceMode: EVIDENCE_MODES.BOTH });
    const modern = await captureAliasRun(bench, 'modern', { evidenceMode: EVIDENCE_MODES.BOTH });
    assert.deepEqual(legacy.termination, { code: 0, signal: null });
    for (const [a, b] of legacy.samples.map((s, i) => [s, modern.samples[i]])) {
      // Absolute addresses differ across processes (ASLR); the image-relative
      // entry, entry bytes and blower output are what must be identical.
      assert.equal(a.entry.relative, b.entry.relative);
      assert.equal(a.entry.entry, b.entry.entry);
      assert.equal(a.entry.readings.duty, b.entry.readings.duty);
    }
    const legacyCalls = interfaceCallRecords(legacy.audit.records).map((r) => r.symbol);
    const modernCalls = interfaceCallRecords(modern.audit.records).map((r) => r.symbol);
    assert.deepEqual(legacyCalls, [LEGACY_NAME, LEGACY_NAME]);
    assert.deepEqual(modernCalls, [MODERN_NAME, MODERN_NAME]);
    const lv = adjudicateTrial(legacy, shared);
    const mv = adjudicateTrial(modern, shared);
    assert.equal(lv.modernAcceptance, false);
    assert.equal(mv.modernAcceptance, true);
    assert.deepEqual(mv.phases.map((p) => p.interface), [MODERN_NAME, MODERN_NAME]);
  });
});

test('a later modern phase cannot rewrite the earlier legacy attribution in a switch trial', async () => {
  await withShared(async (bench, shared) => {
    const cap = await captureAliasRun(bench, 'switch', { evidenceMode: EVIDENCE_MODES.BOTH });
    const calls = interfaceCallRecords(cap.audit.records);
    assert.deepEqual(calls.map((r) => r.symbol), [LEGACY_NAME, MODERN_NAME]);
    const slices = phaseCallSlices(cap.audit.records);
    assert.equal(slices[0].calls[0].symbol, LEGACY_NAME);
    assert.equal(slices[1].calls[0].symbol, MODERN_NAME);
    const verdict = adjudicateTrial(cap, shared);
    assert.equal(verdict.phases[0].decided, INTERFACE_VERDICTS.LEGACY);
    assert.equal(verdict.phases[0].interface, LEGACY_NAME);
    assert.equal(verdict.phases[1].decided, INTERFACE_VERDICTS.MODERN);
    assert.equal(verdict.phases[1].interface, MODERN_NAME);
    // A switch is not a new-interface acceptance: the opening ran the old one.
    assert.equal(verdict.modernAcceptance, false);
    assert.equal(verdict.outcome, 'legacy-run');
  });
});

test('entry-only evidence proves execution but must retain interface uncertainty', async () => {
  await withShared(async (bench, shared) => {
    const cap = await captureAliasRun(bench, 'modern', { evidenceMode: EVIDENCE_MODES.ENTRY });
    assert.equal(cap.audit, null);
    for (const sample of cap.samples) assert.ok(sample.entry);
    const verdict = adjudicateTrial(cap, shared);
    assert.deepEqual(verdict.phases.map((p) => p.decided),
      [INTERFACE_VERDICTS.INDETERMINATE, INTERFACE_VERDICTS.INDETERMINATE]);
    assert.equal(verdict.modernAcceptance, false);
    assert.equal(verdict.outcome, 'review-indeterminate');
    for (const phase of verdict.phases) {
      assert.equal(phase.interface, null);
      assert.match(phase.reasons[0], /shared by both interface names/);
    }
  });
});

test('entry-only evidence on a switch stays indeterminate at both phases', async () => {
  await withShared(async (bench, shared) => {
    const cap = await captureAliasRun(bench, 'switch', { evidenceMode: EVIDENCE_MODES.ENTRY });
    const verdict = adjudicateTrial(cap, shared);
    assert.equal(verdict.modernAcceptance, false);
    assert.equal(verdict.outcome, 'review-indeterminate');
    assert.ok(verdict.phases.every((p) => p.decided === INTERFACE_VERDICTS.INDETERMINATE));
  });
});

test('call-only evidence still adjudicates the interface and records what is not covered', async () => {
  await withShared(async (bench, shared) => {
    const cap = await captureAliasRun(bench, 'modern', { evidenceMode: EVIDENCE_MODES.CALL });
    for (const sample of cap.samples) assert.equal(sample.entry, null);
    const verdict = adjudicateTrial(cap, shared);
    assert.equal(verdict.modernAcceptance, true);
    assert.deepEqual(verdict.phases.map((p) => p.evidence.entry), [false, false]);
    assert.deepEqual(verdict.phases.map((p) => p.interface), [MODERN_NAME, MODERN_NAME]);
    // The audit module identity is recorded so the call evidence stays attributable.
    assert.ok(cap.auditModule.sha256 && cap.auditModule.buildId);
  });
});

test('the audit log is an ordered, bounded append-only stream with strict grammar', async () => {
  await withAliasBench(async (bench) => {
    const cap = await captureAliasRun(bench, 'switch', { evidenceMode: EVIDENCE_MODES.BOTH });
    const records = validateAuditRecords(cap.audit.records);
    assert.deepEqual(records.map((r) => r.seq), records.map((_, i) => i));
    const badKinds = ['CALL legacy_profile\nmodern_profile\n', 'BOGUS x\n', 'CALL bad name\n', ''];
    for (const text of badKinds.slice(0, 3)) {
      const { writeFile, mkdtemp, rm } = await import('node:fs/promises');
      const { tmpdir } = await import('node:os');
      const { join } = await import('node:path');
      const dir = await mkdtemp(join(tmpdir(), 'alias-audit-bad-'));
      const path = join(dir, 'bad.log');
      await writeFile(path, text);
      await assert.rejects(readAuditLog(path), { code: 'AUDIT' });
      await rm(dir, { recursive: true, force: true });
    }
  });
});

test('intended interface mapping matches the bench construction for every mode', () => {
  assert.equal(intendedInterface('legacy', 1), LEGACY_NAME);
  assert.equal(intendedInterface('legacy', 2), LEGACY_NAME);
  assert.equal(intendedInterface('modern', 1), MODERN_NAME);
  assert.equal(intendedInterface('modern', 2), MODERN_NAME);
  assert.equal(intendedInterface('switch', 1), LEGACY_NAME);
  assert.equal(intendedInterface('switch', 2), MODERN_NAME);
});

test('an unexpected extra interface call is a hard failure, not a silent truncation', async () => {
  await withShared(async (bench, shared) => {
    const cap = await captureAliasRun(bench, 'modern', { evidenceMode: EVIDENCE_MODES.BOTH });
    const tampered = structuredClone(cap);
    const lastSeq = tampered.audit.records.at(-1).seq;
    tampered.audit.records.push({ seq: lastSeq + 1, kind: 'CALL', symbol: MODERN_NAME });
    assert.throws(() => adjudicateTrial(tampered, shared), { code: 'EVIDENCE' });

    // If the interface calls are replaced by calls to an unknown name, the
    // audit stream no longer accounts for every checkpoint, so adjudication
    // refuses rather than crediting either published interface.
    const foreign = structuredClone(cap);
    foreign.audit.records = foreign.audit.records
      .map((r) => r.kind === 'CALL' && (r.symbol === LEGACY_NAME || r.symbol === MODERN_NAME)
        ? { ...r, symbol: 'stranger_profile' } : r);
    assert.throws(() => adjudicateTrial(foreign, shared), { code: 'EVIDENCE' });
  });
});
