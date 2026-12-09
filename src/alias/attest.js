import { hex, symbolByName } from '../binary/elf.js';
import { bytesAt, parseAliasInventory, sharedAliasEntry } from './elf.js';
import { interfaceCallRecords, validateAuditRecords } from './audit.js';
import { LEGACY_NAME, MODERN_NAME } from './build.js';

function finding(status, role, expected, observed, phase) {
  const entry = { status, role, expected, observed };
  if (phase !== undefined) entry.phase = phase;
  return entry;
}

function sameImage(recorded, artifact) {
  return artifact && recorded.buildId === artifact.elf.buildId && recorded.sha256 === artifact.sha256;
}

/*
 * Independently re-checks a sealed alias trial against the current bench:
 *   - commissioned image identity (duo + controller build IDs and hashes)
 *   - the structural shared-entry fact (both names, one address, one body)
 *   - per-phase entry bytes against the loaded duo image
 *   - audit module identity when call-name evidence was recorded
 * A failure never silently downgrades a modern acceptance; it is reported as
 * an explicit unconfirmed finding.
 */
export function attestAliasCase(body, bench) {
  const inventory = new Map(parseAliasInventory(bench).map((artifact) => [artifact.role, artifact]));
  const findings = [];
  const confirmedImages = [];

  const current = sharedAliasEntry(inventory.get('duo'));
  const recorded = body.sharedEntry;
  if (hex(current.relative) !== recorded.relative ||
      hex(current.size) !== recorded.size ||
      JSON.stringify(current.names) !== JSON.stringify([...recorded.names].sort()) ||
      current.entry.bytes !== recorded.entry.bytes) {
    findings.push(finding('shared-entry-mismatch', 'duo',
      { relative: hex(current.relative), names: current.names, entry: current.entry.bytes },
      { relative: recorded.relative, names: recorded.names, entry: recorded.entry.bytes }));
  }

  for (const sample of body.capture.samples) {
    if (!sample.entry) continue;
    for (const imageEvidence of sample.entry.images) {
      const artifact = inventory.get(imageEvidence.role);
      if (!sameImage(imageEvidence, artifact)) {
        findings.push(finding('image-mismatch', imageEvidence.role,
          artifact ? { buildId: artifact.elf.buildId, sha256: artifact.sha256 } : null,
          { buildId: imageEvidence.buildId, sha256: imageEvidence.sha256 }, sample.phase));
      } else if (!confirmedImages.includes(imageEvidence.role)) {
        confirmedImages.push(imageEvidence.role);
      }
    }
    const duo = inventory.get('duo');
    if (sameImage(sample.entry.images.find(({ role }) => role === 'duo'), duo)) {
      const expected = bytesAt(duo, BigInt(sample.entry.relative));
      if (expected.bytes.toString('hex') !== sample.entry.entry) {
        findings.push(finding('entry-mismatch', 'duo', expected.bytes.toString('hex'),
          sample.entry.entry, sample.phase));
      }
      for (const name of [LEGACY_NAME, MODERN_NAME]) {
        const symbol = symbolByName(duo.elf, name, 'function');
        if (hex(symbol.address) !== sample.entry.relative) {
          findings.push(finding('alias-address-mismatch', 'duo', sample.entry.relative,
            hex(symbol.address), sample.phase));
        }
      }
    }
  }

  const useCall = body.capture.evidenceMode !== 'entry';
  let auditConfirmed = null;
  if (useCall) {
    const recordedAudit = body.capture.auditModule;
    const audit = inventory.get('audit');
    auditConfirmed = sameImage(recordedAudit, audit);
    if (!auditConfirmed) {
      findings.push(finding('audit-module-mismatch', 'audit',
        { buildId: audit.elf.buildId, sha256: audit.sha256 },
        { buildId: recordedAudit.buildId, sha256: recordedAudit.sha256 }));
    }
    const records = validateAuditRecords(body.capture.audit.records);
    const calls = interfaceCallRecords(records);
    const expectedCalls = body.capture.samples.length;
    if (calls.length !== expectedCalls) {
      findings.push(finding('audit-count-mismatch', 'audit', expectedCalls, calls.length));
    }
    for (const phase of body.verdict.phases) {
      const decided = phase.interface;
      const slice = calls[phase.phase - 1];
      if (decided && (!slice || slice.symbol !== decided)) {
        findings.push(finding('audit-attribution-mismatch', 'audit', decided,
          slice ? slice.symbol : null, phase.phase));
      }
    }
  }

  return {
    id: body.id,
    grounds: 'current dual-interface bench bytes and ordered call-name evidence',
    result: findings.length ? 'unconfirmed' : 'confirmed',
    confirmedImages: confirmedImages.sort(),
    auditConfirmed,
    sharedEntry: {
      relative: hex(current.relative),
      names: current.names,
      entry: current.entry.bytes,
    },
    findings,
  };
}
