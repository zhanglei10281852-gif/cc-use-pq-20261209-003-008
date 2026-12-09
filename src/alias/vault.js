import { createHash, randomUUID, timingSafeEqual } from 'node:crypto';
import { constants } from 'node:fs';
import { link, lstat, mkdir, open, readdir, unlink } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { contextualError, exactKeys, identifier, need, TraceError } from '../error.js';
import { adjudicateTrial } from './verdict.js';
import { sharedAliasEntry } from './elf.js';

const SCHEMA = 'vent-trace/alias-case-1';
const MAX_BYTES = 196_608;
const CASE_SUFFIX = '.alias.json';

function ordered(value) {
  if (Array.isArray(value)) return value.map(ordered);
  if (value !== null && typeof value === 'object') {
    return Object.fromEntries(Object.keys(value).sort().map((key) => [key, ordered(value[key])]));
  }
  return value;
}

function canonical(value) {
  return JSON.stringify(ordered(value));
}

function checksum(body) {
  return createHash('sha256').update(canonical(body)).digest('hex');
}

function validateTime(time) {
  need(typeof time === 'string' && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(time),
    'EVIDENCE', 'Invalid archive timestamp');
  const parsed = new Date(time);
  need(Number.isFinite(parsed.getTime()) && parsed.toISOString() === time, 'EVIDENCE',
    'Invalid archive timestamp');
}

export function makeAliasCase({ id, mode, capture, sharedEntry, recordedAt = new Date().toISOString() }) {
  identifier(id, 'trial identifier');
  validateTime(recordedAt);
  const body = {
    schema: SCHEMA,
    id,
    kind: 'dual-interface',
    mode,
    recordedAt,
    capture,
    sharedEntry: {
      relative: '0x' + sharedEntry.relative.toString(16),
      size: '0x' + sharedEntry.size.toString(16),
      names: [...sharedEntry.names].sort(),
      entry: {
        offset: sharedEntry.entry.offset,
        bytes: sharedEntry.entry.bytes,
        width: '0x' + sharedEntry.entry.width.toString(16),
      },
    },
    verdict: adjudicateTrial(capture, sharedEntry),
  };
  validateAliasBody(body, id);
  return body;
}

export function validateAliasBody(body, expectedId) {
  exactKeys(body, ['schema', 'id', 'kind', 'mode', 'recordedAt', 'capture', 'sharedEntry', 'verdict'],
    'alias case', 'EVIDENCE');
  need(body.schema === SCHEMA && body.id === expectedId && body.kind === 'dual-interface',
    'EVIDENCE', 'Alias archive schema or identity mismatch');
  identifier(body.id, 'trial identifier', 'EVIDENCE');
  validateTime(body.recordedAt);
  exactKeys(body.sharedEntry, ['relative', 'size', 'names', 'entry'], 'shared entry', 'EVIDENCE');
  need(Array.isArray(body.sharedEntry.names) && body.sharedEntry.names.length === 2,
    'EVIDENCE', 'Shared entry must carry both interface names');
  const reconstructed = adjudicateTrial(body.capture, {
    relative: BigInt(body.sharedEntry.relative),
    size: BigInt(body.sharedEntry.size),
    names: body.sharedEntry.names,
    entry: { bytes: body.sharedEntry.entry.bytes },
  });
  need(canonical(reconstructed) === canonical(body.verdict), 'EVIDENCE',
    'Stored alias verdict disagrees with the recorded evidence');
  return body;
}

export function encodeAliasCase(body) {
  validateAliasBody(body, body.id);
  const text = JSON.stringify({ body, sha256: checksum(body) }, null, 2) + '\n';
  need(Buffer.byteLength(text) <= MAX_BYTES, 'EVIDENCE', 'Alias trial exceeds archive size budget');
  return text;
}

export function decodeAliasCase(text, expectedId) {
  need(Buffer.byteLength(text) <= MAX_BYTES, 'EVIDENCE', 'Stored alias trial exceeds archive size budget');
  let envelope;
  try {
    envelope = JSON.parse(text);
  } catch (error) {
    throw new TraceError('EVIDENCE', 'Stored alias trial is not valid JSON', { cause: error });
  }
  exactKeys(envelope, ['body', 'sha256'], 'alias archive envelope', 'EVIDENCE');
  need(typeof envelope.sha256 === 'string' && /^[a-f0-9]{64}$/.test(envelope.sha256),
    'EVIDENCE', 'Invalid alias archive seal');
  const body = validateAliasBody(envelope.body, expectedId);
  need(timingSafeEqual(Buffer.from(envelope.sha256, 'hex'), Buffer.from(checksum(body), 'hex')),
    'EVIDENCE', 'Alias archive seal did not match trial contents');
  return body;
}

/*
 * Alias trials live alongside single-entry trials in the same store but use
 * a distinct suffix, so neither vault enumerates or opens the other's records.
 */
export class AliasVault {
  constructor(root) {
    need(typeof root === 'string' && root.trim().length > 0, 'INPUT', 'Case directory is required');
    this.root = resolve(root);
  }

  path(id) {
    return join(this.root, identifier(id, 'trial identifier') + CASE_SUFFIX);
  }

  async checkRoot(create = false) {
    if (create) await mkdir(this.root, { recursive: true, mode: 0o700 });
    const info = await lstat(this.root);
    need(info.isDirectory() && !info.isSymbolicLink(), 'STORAGE', 'Case path must be a directory');
  }

  async insert(body) {
    const destination = this.path(body.id);
    const text = encodeAliasCase(body);
    const temp = join(this.root, '.pending-alias-' + randomUUID());
    let handle;
    let created = false;
    try {
      await this.checkRoot(true);
      handle = await open(temp, 'wx', 0o600);
      created = true;
      await handle.writeFile(text, 'utf8');
      await handle.sync();
      await handle.close();
      handle = undefined;
      try {
        await link(temp, destination);
      } catch (error) {
        if (error.code === 'EEXIST') throw new TraceError('CONFLICT', 'Alias trial already archived: ' + body.id);
        throw error;
      }
      const directory = await open(this.root, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
      try {
        await directory.sync();
      } finally {
        await directory.close();
      }
      return body;
    } catch (error) {
      throw contextualError('STORAGE', 'Could not archive alias trial ' + body.id, error);
    } finally {
      try {
        if (handle) await handle.close();
      } finally {
        if (created) await unlink(temp).catch(() => {});
      }
    }
  }

  async get(id) {
    const path = this.path(id);
    try {
      await this.checkRoot();
      const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
      try {
        const info = await file.stat();
        need(info.isFile() && info.size <= MAX_BYTES, 'EVIDENCE', 'Alias trial is not a bounded regular file');
        const data = Buffer.alloc(info.size + 1);
        let offset = 0;
        while (offset < data.length) {
          const { bytesRead } = await file.read(data, offset, data.length - offset);
          if (bytesRead === 0) break;
          offset += bytesRead;
        }
        need(offset === info.size, 'EVIDENCE', 'Alias trial length changed during read');
        return decodeAliasCase(new TextDecoder('utf-8', { fatal: true }).decode(data.subarray(0, offset)), id);
      } finally {
        await file.close();
      }
    } catch (error) {
      if (error.code === 'ENOENT') throw new TraceError('NOT_FOUND', 'Alias trial not found: ' + id);
      throw contextualError('STORAGE', 'Could not read alias trial ' + id, error);
    }
  }

  async list({ after = '', limit = 100 } = {}) {
    if (after) identifier(after, 'cursor');
    need(Number.isSafeInteger(limit) && limit >= 1 && limit <= 100, 'INPUT', 'Invalid list limit');
    let entries;
    try {
      await this.checkRoot();
      entries = await readdir(this.root, { withFileTypes: true });
    } catch (error) {
      if (error.code === 'ENOENT') return { items: [], next: null };
      throw contextualError('STORAGE', 'Could not list alias cases', error);
    }
    const visible = entries
      .filter(({ name }) => /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}\.alias\.json$/.test(name))
      .map(({ name }) => name.slice(0, -CASE_SUFFIX.length))
      .filter((id) => id > after)
      .sort();
    const ids = visible.slice(0, limit);
    const items = [];
    for (const id of ids) {
      try {
        const { mode, recordedAt, verdict, evidenceMode } = await this.get(id);
        items.push({ id, mode, recordedAt, outcome: verdict.outcome, modernAcceptance: verdict.modernAcceptance,
          evidenceMode });
      } catch (error) {
        items.push({ id, unreadable: error.code ?? 'STORAGE' });
      }
    }
    return { items, next: visible.length > limit ? ids.at(-1) : null };
  }
}
