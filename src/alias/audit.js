import { readFile } from 'node:fs/promises';
import { exactKeys, need } from '../error.js';
import { LEGACY_NAME, MODERN_NAME } from './build.js';

export const CALL_KIND = 'CALL';
export const BIND_KIND = 'BIND';
const MAX_AUDIT_BYTES = 65_536;
const MAX_AUDIT_LINES = 1024;
const NAME_PATTERN = /^[A-Za-z_][A-Za-z0-9_]{0,63}$/;
const INTERFACE_NAMES = new Set([LEGACY_NAME, MODERN_NAME]);

/*
 * Parses the append-only ld.so audit log.  Records are kept in program order
 * and nothing is merged, so a later interface switch cannot rewrite the
 * attribution of an earlier physical call.  Only BIND and CALL lines are
 * accepted and the file size plus line count are bounded.
 */
export async function readAuditLog(path) {
  const raw = await readFile(path);
  need(raw.length <= MAX_AUDIT_BYTES, 'AUDIT', 'Audit evidence exceeded the read budget');
  const text = raw.toString('utf8');
  if (text.length > 0 && !text.endsWith('\n')) {
    throw Object.assign(new Error('Audit evidence is not newline terminated'), { code: 'AUDIT' });
  }
  const lines = text === '' ? [] : text.split('\n').slice(0, -1);
  need(lines.length <= MAX_AUDIT_LINES, 'AUDIT', 'Audit evidence exceeded its line budget');
  const records = [];
  for (const [index, line] of lines.entries()) {
    const parts = line.split(' ');
    need(parts.length === 2 && (parts[0] === CALL_KIND || parts[0] === BIND_KIND) &&
      NAME_PATTERN.test(parts[1]), 'AUDIT', 'Invalid audit record at line ' + (index + 1));
    records.push({ seq: index, kind: parts[0], symbol: parts[1] });
  }
  return records;
}

/* Stored records use the same shape as parsed records and are re-validated. */
export function validateAuditRecords(records) {
  need(Array.isArray(records) && records.length <= MAX_AUDIT_LINES, 'AUDIT',
    'Invalid stored audit evidence');
  records.forEach((record, index) => {
    exactKeys(record, ['seq', 'kind', 'symbol'], 'audit record', 'AUDIT');
    need(record.seq === index && (record.kind === CALL_KIND || record.kind === BIND_KIND) &&
      typeof record.symbol === 'string' && NAME_PATTERN.test(record.symbol),
    'AUDIT', 'Stored audit record disagrees with its ordered position');
  });
  return records;
}

export function interfaceCallRecords(records) {
  return records.filter(({ kind, symbol }) => kind === CALL_KIND && INTERFACE_NAMES.has(symbol));
}

export function interfaceBindRecords(records) {
  return records.filter(({ kind, symbol }) => kind === BIND_KIND && INTERFACE_NAMES.has(symbol));
}
