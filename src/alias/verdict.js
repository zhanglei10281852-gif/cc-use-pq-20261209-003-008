import { hex } from '../binary/elf.js';
import { need, whole } from '../error.js';
import { interfaceBindRecords, interfaceCallRecords, validateAuditRecords } from './audit.js';
import { LEGACY_NAME, MODERN_NAME } from './build.js';

export const INTERFACE_VERDICTS = Object.freeze({
  LEGACY: 'legacy-interface',
  MODERN: 'modern-interface',
  INDETERMINATE: 'interface-indeterminate',
  CONFLICT: 'evidence-conflict',
  UNSUPPORTED: 'unsupported-name',
});

/* A trial only counts as a new-interface acceptance when every checkpoint is
   independently grounded on call-name evidence naming the modern entry. */
const MODERN_ACCEPTANCE = INTERFACE_VERDICTS.MODERN;

const FRAME_SIZE = 40;
const MAGIC = 0x544e4556;
const NAMES = new Set([LEGACY_NAME, MODERN_NAME]);

function parseAddress(value, field) {
  need(typeof value === 'string' && /^0x(?:0|[1-9a-f][0-9a-f]{0,15})$/.test(value),
    'EVIDENCE', 'Invalid ' + field);
  return BigInt(value);
}

/* Decode the sealed commissioning frame without depending on the single-entry
   bench's provider attribution, which cannot represent two names per address. */
export function decodeAliasFrame(raw) {
  need(typeof raw === 'string' && /^[a-f0-9]{80}$/.test(raw), 'FRAME', 'Invalid dual frame bytes');
  const bytes = Buffer.from(raw, 'hex');
  need(bytes.readUInt32LE(0) === MAGIC && bytes.readUInt16LE(4) === 1 &&
    bytes.readUInt16LE(6) === FRAME_SIZE, 'FRAME', 'Unknown dual frame envelope');
  const generation = whole(bytes.readUInt32LE(8), 1, 2, 'generation', 'FRAME');
  const ambient = whole(bytes.readInt32LE(12), -500, 800, 'ambient reading', 'FRAME');
  const inlet = whole(bytes.readInt32LE(16), -500, 800, 'inlet reading', 'FRAME');
  const duty = whole(bytes.readInt32LE(20), 0, 100, 'blower duty', 'FRAME');
  const flags = bytes.readUInt32LE(24);
  need((flags & ~3) === 0 && bytes.readUInt32LE(28) === 0, 'FRAME', 'Unsupported dual flag bits');
  const pointer = bytes.readBigUInt64LE(32);
  need(pointer !== 0n, 'FRAME', 'Controller did not select a provider');
  return {
    generation,
    readings: { ambient, inlet, duty, warmup: (flags & 1) !== 0, obstructed: (flags & 2) !== 0 },
    pointer,
  };
}

function validateEntryEvidence(entry, phase) {
  need(entry !== null && typeof entry === 'object', 'EVIDENCE', 'Missing entry-channel evidence');
  const raw = decodeAliasFrame(entry.raw);
  need(raw.generation === phase, 'FRAME', 'Frame generation disagrees with checkpoint');
  const pointer = parseAddress(entry.pointer, 'provider pointer');
  need(pointer === raw.pointer, 'EVIDENCE', 'Pointer disagrees with raw frame');
  const relative = parseAddress(entry.relative, 'provider image address');
  need(typeof entry.entry === 'string' && /^(?:[a-f0-9]{2}){1,16}$/.test(entry.entry),
    'EVIDENCE', 'Invalid provider entry bytes');
  need(BigInt(entry.width) === BigInt(entry.entry.length / 2) && entry.width > 0n && entry.width <= 16n,
    'EVIDENCE', 'Entry width disagrees with recorded bytes');
  const frameAddress = parseAddress(entry.frame.address, 'frame address');
  const frameRelative = parseAddress(entry.frame.relative, 'frame image address');
  need(frameAddress >= 0n && frameRelative >= 0n, 'EVIDENCE', 'Frame addresses must be non-negative');
  need(Array.isArray(entry.images) && entry.images.length === 2, 'EVIDENCE',
    'Dual bench expects controller and duo image evidence');
  const roles = new Set();
  let duoBias;
  for (const image of entry.images) {
    need(['controller', 'duo'].includes(image.role) && !roles.has(image.role), 'EVIDENCE',
      'Unexpected dual image role');
    roles.add(image.role);
    const bias = parseAddress(image.bias, 'image bias');
    need(bias % 4096n === 0n, 'EVIDENCE', 'Image bias is not page aligned');
    need(typeof image.sha256 === 'string' && /^[a-f0-9]{64}$/.test(image.sha256), 'EVIDENCE',
      'Invalid image SHA-256');
    need(typeof image.buildId === 'string' && /^(?:[a-f0-9]{2}){8,64}$/.test(image.buildId),
      'EVIDENCE', 'Invalid build ID');
    need(Array.isArray(image.mappings) && image.mappings.length > 0 && image.mappings.length <= 32,
      'EVIDENCE', 'Invalid stored mappings');
    if (image.role === 'duo') {
      duoBias = bias;
      need(image.mappings.some(({ permissions }) => permissions[2] === 'x'), 'EVIDENCE',
        'Duo image has no executable mapping');
    }
  }
  need(roles.size === 2, 'EVIDENCE', 'Missing dual image role');
  need(pointer === duoBias + relative, 'EVIDENCE',
    'Provider pointer does not land at its recorded duo image address');
  const duo = entry.images.find(({ role }) => role === 'duo');
  const extent = BigInt(entry.entry.length / 2);
  need(duo.mappings.some(({ start, end, permissions }) =>
    parseAddress(start) <= pointer && pointer + extent <= parseAddress(end) &&
    permissions[2] === 'x'), 'EVIDENCE', 'Provider has no executable duo-backed mapping');
  need(entry.readings && typeof entry.readings === 'object', 'EVIDENCE',
    'Entry evidence is missing decoded frame readings');
  for (const field of ['ambient', 'inlet', 'duty', 'warmup', 'obstructed']) {
    need(Object.hasOwn(entry.readings, field) && entry.readings[field] === raw.readings[field],
      'EVIDENCE', 'Recorded reading disagrees with the raw frame: ' + field);
  }
  return { ...entry, decoded: raw };
}

/*
 * Splits the ordered audit stream at each checkpoint boundary.  The
 * controller makes exactly one interface call while a checkpoint is held, so
 * the interface CALL events are consumed one per phase in program order.
 * Each slice is a strict prefix view; later events are never folded back into
 * an earlier phase, so a switch cannot rewrite the earlier attribution.
 */
export function phaseCallSlices(records, phaseCount = 2) {
  validateAuditRecords(records);
  const calls = interfaceCallRecords(records);
  const slices = [];
  let cursor = 0;
  for (let phase = 1; phase <= phaseCount; phase++) {
    const slice = cursor < calls.length ? [calls[cursor]] : [];
    slices.push({ phase, calls: slice });
    cursor += slice.length;
  }
  return slices;
}

/*
 * Adjudicates one checkpoint from the evidence actually present.
 *
 * entry-only  -> the shared machine-code entry is proven executed, but both
 *                interface names alias it, so the interface stays indeterminate
 * call-only   -> the ordered call name decides, provided it is a known name
 * both        -> the call name decides and must agree with the entry evidence
 * missing all -> hard failure, there is nothing re-checkable
 */
export function adjudicatePhase({ phase, entry, callRecords, sharedEntry, expectedName }) {
  const hasEntry = entry !== null && entry !== undefined;
  const calls = (callRecords ?? []).filter((record) => NAMES.has(record.symbol));
  const result = {
    phase,
    evidence: { entry: hasEntry, calls: calls.length },
    entryNames: hasEntry ? [...sharedEntry.names].sort() : [],
    decided: INTERFACE_VERDICTS.INDETERMINATE,
    interface: null,
    reasons: [],
  };

  if (hasEntry) {
    const checked = validateEntryEvidence(entry, phase);
    const sharedRelative = typeof sharedEntry.relative === 'string'
      ? sharedEntry.relative.toLowerCase()
      : hex(sharedEntry.relative);
    const sharedBytes = typeof sharedEntry.entry === 'string'
      ? sharedEntry.entry
      : sharedEntry.entry.bytes;
    need(checked.relative.toLowerCase() === sharedRelative, 'EVIDENCE',
      'Recorded provider address is not the shared dual-interface entry');
    need(checked.entry === sharedBytes, 'EVIDENCE',
      'Recorded entry bytes are not the shared dual-interface bytes');
    result.pointer = checked.pointer;
    result.readings = checked.decoded.readings;
  }

  if (!hasEntry && calls.length === 0) {
    need(false, 'EVIDENCE', 'Phase ' + phase + ' has neither entry nor call-name evidence');
  }

  if (calls.length > 1) {
    const names = [...new Set(calls.map(({ symbol }) => symbol))].sort();
    result.decided = INTERFACE_VERDICTS.CONFLICT;
    result.reasons.push('multiple interface calls inside one checkpoint: ' + names.join(','));
    return result;
  }

  if (calls.length === 1) {
    const [{ symbol }] = calls;
    if (!NAMES.has(symbol)) {
      result.decided = INTERFACE_VERDICTS.UNSUPPORTED;
      result.reasons.push('call-name evidence names an unsupported interface: ' + symbol);
      return result;
    }
    result.interface = symbol;
    result.decided = symbol === MODERN_NAME ? INTERFACE_VERDICTS.MODERN : INTERFACE_VERDICTS.LEGACY;
    if (hasEntry && expectedName && symbol !== expectedName) {
      result.decided = INTERFACE_VERDICTS.CONFLICT;
      result.reasons.push('call name ' + symbol + ' disagrees with bench construction ' + expectedName);
    }
    return result;
  }

  /* Entry evidence alone: the executed machine-code entry is established, yet
     both names resolve to it, so the interface itself cannot be adjudicated. */
  result.reasons.push('entry address and bytes are shared by both interface names');
  return result;
}

/* Cross-checks BIND evidence: a modern acceptance needs the modern name bound. */
function bindGrounds(records) {
  const binds = interfaceBindRecords(validateAuditRecords(records));
  return {
    bound: [...new Set(binds.map(({ symbol }) => symbol))].sort(),
    legacyBinds: binds.filter(({ symbol }) => symbol === LEGACY_NAME).length,
    modernBinds: binds.filter(({ symbol }) => symbol === MODERN_NAME).length,
  };
}

/*
 * Whole-trial adjudication.  Each phase is decided independently from its own
 * evidence slice and stored separately, so a later modern phase cannot change
 * an earlier legacy or indeterminate attribution.
 */
export function adjudicateTrial(capture, sharedEntry) {
  const mode = capture.mode;
  const useCall = capture.evidenceMode !== 'entry';
  const records = useCall ? validateAuditRecords(capture.audit.records) : [];
  const phaseCount = capture.samples.length;
  if (useCall) {
    /* The bench makes exactly one interface call per held checkpoint; extra
       calls must never be silently truncated into a per-phase slice. */
    const total = interfaceCallRecords(records).length;
    need(total === phaseCount, 'EVIDENCE',
      'Expected ' + phaseCount + ' interface calls, the audit stream records ' + total);
  }
  const slices = phaseCallSlices(records, phaseCount);
  const phases = capture.samples.map((sample) => {
    need(sample.phase === slices[sample.phase - 1].phase, 'EVIDENCE',
      'Audit slices do not line up with checkpoints');
    const expected = expectedInterfaceName(mode, sample.phase);
    return adjudicatePhase({
      phase: sample.phase,
      entry: sample.entry,
      callRecords: slices[sample.phase - 1].calls,
      sharedEntry,
      expectedName: expected,
    });
  });

  const modernPhases = phases.filter(({ decided }) => decided === MODERN_ACCEPTANCE).length;
  const indeterminatePhases = phases.filter(({ decided }) =>
    decided === INTERFACE_VERDICTS.INDETERMINATE).length;
  const conflictPhases = phases.filter(({ decided }) =>
    decided === INTERFACE_VERDICTS.CONFLICT || decided === INTERFACE_VERDICTS.UNSUPPORTED).length;

  /* New-interface acceptance requires call-name grounding at every phase. */
  const modernAcceptance = modernPhases === phases.length &&
    phases.every(({ evidence }) => evidence.calls >= 1);
  const outcome = modernAcceptance ? 'modern-accepted'
    : conflictPhases > 0 ? 'review-conflict'
    : indeterminatePhases > 0 ? 'review-indeterminate'
    : 'legacy-run';

  return {
    policy: 'vent-dual-interface/1',
    mode,
    evidenceMode: capture.evidenceMode,
    outcome,
    modernAcceptance,
    phases: phases.map(({ phase, decided, interface: name, reasons, evidence }) =>
      ({ phase, decided, interface: name, reasons, evidence })),
    audit: useCall ? { ...bindGrounds(records), totalCalls: interfaceCallRecords(records).length } : null,
  };
}

export function expectedInterfaceName(mode, phase) {
  if (mode === 'legacy') return LEGACY_NAME;
  if (mode === 'modern') return MODERN_NAME;
  return phase === 1 ? LEGACY_NAME : MODERN_NAME;
}
