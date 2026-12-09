import { parseElf, hex, symbolByName } from '../binary/elf.js';
import { need } from '../error.js';
import { ALIAS_ROLES, LEGACY_NAME, MODERN_NAME } from './build.js';

const aliasSymbols = {
  controller: [{ name: 'live_state', type: 'object' }],
  duo: [{ name: LEGACY_NAME, type: 'function' }, { name: MODERN_NAME, type: 'function' }],
};

/*
 * Loads and self-checks the dual-interface bench.  Unlike the single-entry
 * bench, the two commissioned images must keep distinct build identifiers
 * even though both exported strategy names share one address and one byte
 * sequence.  The audit module is a bench tool, not a commissioned image.
 */
export function parseAliasInventory(bench) {
  need(Array.isArray(bench.images), 'ELF', 'Missing alias bench artifacts');
  const wanted = new Set([...ALIAS_ROLES, 'audit']);
  need(bench.images.length === wanted.size, 'ELF', 'Unexpected alias artifact inventory');
  const roles = new Set();
  const inventory = bench.images.map((artifact) => {
    need(wanted.has(artifact.role) && !roles.has(artifact.role), 'ELF',
      'Unknown or repeated alias image role');
    roles.add(artifact.role);
    need(Buffer.isBuffer(artifact.bytes) && artifact.bytes.length >= 64 &&
      artifact.bytes.subarray(0, 4).equals(Buffer.from([0x7f, 0x45, 0x4c, 0x46])),
    'ELF', 'Alias artifact is not a valid ELF image');
    const elf = parseElf(artifact.bytes);
    need(elf.kind === 'dynamic', 'ELF', 'Alias bench artifact must be position-independent');
    return { ...artifact, elf };
  });
  const commissioned = inventory.filter(({ role }) => ALIAS_ROLES.includes(role));
  need(new Set(commissioned.map(({ elf }) => elf.buildId)).size === commissioned.length,
    'ELF', 'Two alias bench images share a build identifier');
  return inventory;
}

/* Entry bytes for an image-relative address, independent of symbol uniqueness. */
export function bytesAt(artifact, relative) {
  const width = entryWidth(artifact, relative);
  const segment = artifact.elf.segments.find(({ address, fileSize, flags }) =>
    relative >= address && relative + width <= address + fileSize && (flags & 1));
  need(segment, 'SYMBOL', 'Entry bytes exceed file-backed executable content');
  const offset = segment.offset + (relative - segment.address);
  const bytes = artifact.bytes.subarray(Number(offset), Number(offset + width));
  need(bytes.length === Number(width), 'SYMBOL', 'Incomplete entry bytes');
  return { offset, bytes, width };
}

function entryWidth(artifact, relative) {
  const symbols = artifact.elf.symbols.filter(({ type, address, size }) =>
    type === 'function' && address === relative && size > 0n);
  need(symbols.length >= 1, 'SYMBOL', 'No declared function extent at image address ' + hex(relative));
  const sizes = new Set(symbols.map(({ size }) => size));
  need(sizes.size === 1, 'SYMBOL', 'Aliased entries disagree on declared extent');
  const size = symbols[0].size;
  return size > 16n ? 16n : size;
}

/* Public, dynamically visible names at an address (excludes LOCAL aliases
   such as the internal implementation symbol). */
export function publicFunctionNamesAt(artifact, address) {
  const names = artifact.elf.symbols
    .filter((symbol) => symbol.type === 'function' && symbol.address === address &&
      (symbol.bind === 'global' || symbol.bind === 'weak'))
    .map(({ name }) => name);
  return [...new Set(names)].sort();
}

/*
 * The structural fact the whole bench is built around: both public names
 * resolve to one image address with one declared extent and one byte string.
 * The internal LOCAL implementation symbol is intentionally excluded because
 * it is not a published interface entry.
 */
export function sharedAliasEntry(duoArtifact) {
  const legacy = symbolByName(duoArtifact.elf, LEGACY_NAME, 'function');
  const modern = symbolByName(duoArtifact.elf, MODERN_NAME, 'function');
  need(legacy.address === modern.address && legacy.size === modern.size,
    'SYMBOL', 'Dual interface names do not share one machine-code entry');
  const names = publicFunctionNamesAt(duoArtifact, legacy.address);
  need(names.length === 2 && names.includes(LEGACY_NAME) && names.includes(MODERN_NAME),
    'SYMBOL', 'Expected exactly the legacy and modern public names at the shared entry');
  const signature = bytesAt(duoArtifact, legacy.address);
  return {
    relative: legacy.address,
    size: legacy.size,
    names,
    entry: { offset: hex(signature.offset), bytes: signature.bytes.toString('hex'), width: signature.width },
  };
}

export function inspectAliasInventory(bench) {
  const inventory = parseAliasInventory(bench);
  return {
    architecture: 'x86-64',
    images: inventory.filter(({ role }) => ALIAS_ROLES.includes(role)).map((entry) => {
      const { role, sha256, elf } = entry;
      const symbols = aliasSymbols[role].map(({ name, type }) => {
        const symbol = symbolByName(elf, name, type);
        const detail = { name, type, relative: hex(symbol.address), size: hex(symbol.size) };
        if (type === 'function') {
          const signature = bytesAt(entry, symbol.address);
          detail.entry = { offset: hex(signature.offset), bytes: signature.bytes.toString('hex') };
        }
        return detail;
      });
      const detail = { role, sha256, buildId: elf.buildId, kind: elf.kind, symbols };
      if (role === 'duo') {
        const shared = sharedAliasEntry(entry);
        detail.sharedEntry = {
          relative: '0x' + shared.relative.toString(16),
          size: '0x' + shared.size.toString(16),
          names: shared.names,
          entry: { offset: shared.entry.offset, bytes: shared.entry.bytes, width: '0x' + shared.entry.width.toString(16) },
        };
      }
      return detail;
    }),
  };
}
