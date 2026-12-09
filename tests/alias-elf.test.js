import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import { withAliasBench } from '../src/alias/build.js';
import { LEGACY_NAME, MODERN_NAME } from '../src/alias/build.js';
import { parseAliasInventory, sharedAliasEntry, publicFunctionNamesAt, bytesAt,
  inspectAliasInventory } from '../src/alias/elf.js';
import { functionNamesAt } from '../src/binary/elf.js';

let bench;
let release;
let lifetime;

before(async () => {
  const ready = Promise.withResolvers();
  const done = Promise.withResolvers();
  release = done.resolve;
  lifetime = withAliasBench(async (built) => {
    bench = built;
    ready.resolve();
    await done.promise;
  });
  lifetime.catch(ready.reject);
  await ready.promise;
});

after(async () => {
  release();
  await lifetime;
});

test('the dual-interface bench publishes two public names over one machine entry', () => {
  const inventory = parseAliasInventory(bench);
  const duo = inventory.find(({ role }) => role === 'duo');
  const shared = sharedAliasEntry(duo);
  assert.deepEqual(shared.names, [MODERN_NAME, LEGACY_NAME].sort());
  const legacy = duo.elf.symbols.find((s) => s.name === LEGACY_NAME);
  const modern = duo.elf.symbols.find((s) => s.name === MODERN_NAME);
  assert.equal(legacy.address, modern.address);
  assert.equal(legacy.size, modern.size);
  // The internal LOCAL implementation symbol exists but is not a public name.
  const allNames = functionNamesAt(duo.elf, legacy.address);
  assert.ok(allNames.length >= 3);
  assert.ok(allNames.includes('shared_profile'));
  assert.deepEqual(publicFunctionNamesAt(duo, legacy.address), [MODERN_NAME, LEGACY_NAME].sort());
  // Both public names carry identical entry bytes.
  const bytes = bytesAt(duo, legacy.address).bytes.toString('hex');
  assert.equal(bytes, shared.entry.bytes);
  assert.equal(bytesAt(duo, modern.address).bytes.toString('hex'), bytes);
});

test('commissioned images keep distinct build identities and the audit module is separate', () => {
  const inventory = parseAliasInventory(bench);
  const commissioned = inventory.filter(({ role }) => role !== 'audit');
  assert.equal(new Set(commissioned.map(({ elf }) => elf.buildId)).size, 2);
  assert.ok(inventory.find(({ role }) => role === 'audit'));
  const report = inspectAliasInventory(bench);
  assert.deepEqual(report.images.map(({ role }) => role).sort(), ['controller', 'duo']);
  const duo = report.images.find(({ role }) => role === 'duo');
  assert.equal(duo.sharedEntry.names.length, 2);
  assert.equal(duo.symbols[0].entry.bytes, duo.symbols[1].entry.bytes);
  assert.equal(duo.symbols[0].relative, duo.symbols[1].relative);
});

test('rebuilding the alias bench reproduces artifact identity', async () => {
  await withAliasBench(async (other) => {
    assert.notEqual(bench.directory, other.directory);
    for (const artifact of bench.images) {
      const sibling = other.images.find(({ role }) => role === artifact.role);
      assert.equal(artifact.sha256, sibling.sha256);
    }
  });
});
