import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { promisify } from 'node:util';
import { withAliasBench } from '../src/alias/build.js';
import { EVIDENCE_MODES, captureAliasRun } from '../src/alias/capture.js';
import { parseAliasInventory, sharedAliasEntry } from '../src/alias/elf.js';
import { AliasVault, makeAliasCase, encodeAliasCase, decodeAliasCase } from '../src/alias/vault.js';
import { attestAliasCase } from '../src/alias/attest.js';

const cli = promisify(execFile);
function command(...args) {
  return cli(process.execPath, ['src/cli.js', ...args], { encoding: 'utf8', timeout: 20_000 });
}

async function buildCase(bench, id, mode, evidenceMode) {
  const duo = parseAliasInventory(bench).find(({ role }) => role === 'duo');
  const capture = await captureAliasRun(bench, mode, { evidenceMode });
  return makeAliasCase({ id, mode, capture, sharedEntry: sharedAliasEntry(duo) });
}

test('sealed alias trials round-trip and reject verdict or evidence forgery', async () => {
  await withAliasBench(async (bench) => {
    const modern = await buildCase(bench, 'modern-sealed', 'modern', EVIDENCE_MODES.ENTRY);
    assert.equal(modern.verdict.modernAcceptance, false);
    const text = encodeAliasCase(modern);
    assert.deepEqual(decodeAliasCase(text, 'modern-sealed'), modern);
    const forged = structuredClone(modern);
    forged.verdict.modernAcceptance = true;
    forged.verdict.outcome = 'modern-accepted';
    assert.throws(() => encodeAliasCase(forged), { code: 'EVIDENCE' });

    const switchCase = await buildCase(bench, 'switch-sealed', 'switch', EVIDENCE_MODES.BOTH);
    const tampered = structuredClone(switchCase);
    const call = tampered.capture.audit.records.find((r) => r.kind === 'CALL');
    call.symbol = MODERN_NAME_PLACEHOLDER(call.symbol);
    assert.throws(() => encodeAliasCase(tampered), { code: 'EVIDENCE' });
  });
});

function MODERN_NAME_PLACEHOLDER(current) {
  return current === 'legacy_profile' ? 'modern_profile' : 'legacy_profile';
}

test('attestation re-checks current bench bytes and flags a tampered entry', async () => {
  await withAliasBench(async (bench) => {
    const record = await buildCase(bench, 'attest-me', 'modern', EVIDENCE_MODES.BOTH);
    assert.equal(attestAliasCase(record, bench).result, 'confirmed');
    const compromised = structuredClone(record);
    compromised.capture.samples[1].entry.entry = 'de'.repeat(16);
    const report = attestAliasCase(compromised, bench);
    assert.equal(report.result, 'unconfirmed');
    assert.ok(report.findings.some((f) => f.status === 'entry-mismatch' && f.phase === 2));
  });
});

test('alias and single-entry trials coexist in one store with distinct files', async () => {
  const store = await mkdtemp(join(tmpdir(), 'vent-mixed-'));
  try {
    const single = await command('run', '--store', store, '--id', 'single',
      '--site', 'nursery', '--condition', 'normal');
    assert.equal(JSON.parse(single.stdout).verdict.outcome, 'accepted');
    const alias = await command('alias-run', '--store', store, '--id', 'alias',
      '--mode', 'modern', '--evidence', 'both');
    assert.equal(JSON.parse(alias.stdout).verdict.modernAcceptance, true);
    const files = (await readdir(store)).filter((n) => n.endsWith('.json')).sort();
    assert.deepEqual(files, ['alias.alias.json', 'single.json']);
    const singleList = JSON.parse((await command('list', '--store', store)).stdout);
    const aliasList = JSON.parse((await command('alias-list', '--store', store)).stdout);
    assert.deepEqual(singleList.items.map((i) => i.id), ['single']);
    assert.deepEqual(aliasList.items.map((i) => i.id), ['alias']);
    // Existing single-entry case remains viewable and attestable.
    assert.equal(JSON.parse((await command('attest', '--store', store, '--id', 'single')).stdout)
      .result, 'confirmed');
  } finally {
    await rm(store, { recursive: true, force: true });
  }
});

test('alias CLI end-to-end keeps modern acceptance gated on call-name evidence', async () => {
  const store = await mkdtemp(join(tmpdir(), 'vent-alias-cli-'));
  try {
    const run = async (id, mode, evidence) => {
      const result = await command('alias-run', '--store', store, '--id', id,
        '--mode', mode, '--evidence', evidence);
      assert.equal(result.stderr, '');
      return JSON.parse(result.stdout);
    };
    const entryModern = await run('entry-modern', 'modern', 'entry');
    assert.equal(entryModern.verdict.outcome, 'review-indeterminate');
    assert.equal(entryModern.verdict.modernAcceptance, false);
    const callModern = await run('call-modern', 'modern', 'call');
    assert.equal(callModern.verdict.modernAcceptance, true);
    const bothSwitch = await run('both-switch', 'switch', 'both');
    assert.equal(bothSwitch.verdict.phases[0].interface, 'legacy_profile');
    assert.equal(bothSwitch.verdict.phases[1].interface, 'modern_profile');
    assert.equal(bothSwitch.verdict.modernAcceptance, false);
    const shown = JSON.parse((await command('alias-show', '--store', store, '--id', 'entry-modern')).stdout);
    assert.deepEqual(shown.verdict, entryModern.verdict);
    const attestation = JSON.parse((await command('alias-attest', '--store', store,
      '--id', 'both-switch')).stdout);
    assert.equal(attestation.result, 'confirmed');
    await assert.rejects(command('alias-run', '--store', store, '--id', 'entry-modern',
      '--mode', 'modern', '--evidence', 'entry'), (error) => {
      assert.equal(error.code, 73);
      assert.equal(JSON.parse(error.stderr).error, 'CONFLICT');
      return true;
    });
  } finally {
    await rm(store, { recursive: true, force: true });
  }
});

test('a corrupted sealed alias trial stays visible but unreadable', async () => {
  const store = await mkdtemp(join(tmpdir(), 'vent-alias-bad-'));
  try {
    await withAliasBench(async (bench) => {
      const vault = new AliasVault(join(store));
      const record = await buildCase(bench, 'corrupt', 'modern', EVIDENCE_MODES.BOTH);
      await vault.insert(record);
      const path = vault.path('corrupt');
      const envelope = JSON.parse(await readFile(path, 'utf8'));
      envelope.body.recordedAt = '2026-12-09T00:00:01.000Z';
      await writeFile(path, JSON.stringify(envelope));
      await assert.rejects(vault.get('corrupt'), { code: 'EVIDENCE' });
      const listing = await vault.list();
      assert.deepEqual(listing.items, [{ id: 'corrupt', unreadable: 'EVIDENCE' }]);
    });
  } finally {
    await rm(store, { recursive: true, force: true });
  }
});
