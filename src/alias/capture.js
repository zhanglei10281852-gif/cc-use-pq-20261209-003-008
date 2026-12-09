import { spawn } from 'node:child_process';
import { access, open, rm } from 'node:fs/promises';
import { performance } from 'node:perf_hooks';
import { join } from 'node:path';
import { hex } from '../binary/elf.js';
import { coveringMapping, locateFrame, locateImages, matchesFile, parseMaps } from '../binary/maps.js';
import { contextualError, need, TraceError, whole } from '../error.js';
import { readAuditLog } from './audit.js';
import { bytesAt, parseAliasInventory } from './elf.js';
import { ALIAS_ROLES, LEGACY_NAME, MODERN_NAME } from './build.js';
import { decodeAliasFrame } from './verdict.js';

const EXPECTED_PHASES = [1, 2];
const MODES = new Set(['legacy', 'modern', 'switch']);
const MAP_BUDGET = 524_288;
const MAX_TRANSCRIPT = 4096;
const MAX_DIAGNOSTICS = 16_384;

export const EVIDENCE_MODES = Object.freeze({
  ENTRY: 'entry', // only pointer/mapping/entry-byte evidence: cannot adjudicate interface
  CALL: 'call', // only ordered call-name evidence from the audit module
  BOTH: 'both', // both channels, allowing a fully grounded adjudication
});

export function checkMode(mode) {
  need(MODES.has(mode), 'INPUT', 'Alias mode must be legacy, modern or switch');
  return mode;
}

/* Which interface the bench itself drives at each checkpoint, by construction. */
export function intendedInterface(mode, phase) {
  if (mode === 'legacy') return LEGACY_NAME;
  if (mode === 'modern') return MODERN_NAME;
  return phase === 1 ? LEGACY_NAME : MODERN_NAME;
}

async function readBounded(path, limit) {
  const file = await open(path, 'r');
  try {
    const chunks = [];
    let size = 0;
    while (size <= limit) {
      const buffer = Buffer.allocUnsafe(Math.min(8192, limit - size + 1));
      const { bytesRead } = await file.read(buffer, 0, buffer.length);
      if (bytesRead === 0) return Buffer.concat(chunks, size).toString('utf8');
      chunks.push(buffer.subarray(0, bytesRead));
      size += bytesRead;
    }
    need(false, 'CAPTURE', 'Kernel evidence exceeded the read budget');
  } finally {
    await file.close();
  }
}

async function readMemory(handle, address, width) {
  need(address >= 0n && address <= BigInt(Number.MAX_SAFE_INTEGER - width), 'CAPTURE',
    'Address is outside exact Node file positioning range');
  const bytes = Buffer.alloc(width);
  let offset = 0;
  while (offset < bytes.length) {
    const { bytesRead } = await handle.read(bytes, offset, bytes.length - offset, Number(address) + offset);
    need(bytesRead > 0, 'CAPTURE', 'Short read from controller memory');
    offset += bytesRead;
  }
  return bytes;
}

function checkpointChannel(child, timeoutMs) {
  let carry = '';
  let seen = 0;
  let pending;
  let failure;
  let closed;
  let transcriptBytes = 0;
  let diagnostics = Buffer.alloc(0);

  function fail(error) {
    failure ??= error;
    pending?.settle(failure);
  }

  function consume(line) {
    const expected = EXPECTED_PHASES[seen];
    if (expected === undefined || line !== 'HOLD ' + expected || !pending) {
      fail(new TraceError('PROTOCOL', 'Unexpected controller checkpoint announcement'));
      return;
    }
    seen++;
    pending.settle(undefined, expected);
  }

  child.stdout.on('data', (chunk) => {
    transcriptBytes += chunk.length;
    if (transcriptBytes > MAX_TRANSCRIPT) {
      fail(new TraceError('PROTOCOL', 'Checkpoint transcript exceeded its budget'));
      return;
    }
    carry += chunk.toString('latin1');
    let newline = carry.indexOf('\n');
    while (newline !== -1 && !failure) {
      const line = carry.slice(0, newline);
      carry = carry.slice(newline + 1);
      consume(line);
      newline = carry.indexOf('\n');
    }
  });

  child.stderr.on('data', (chunk) => {
    const remaining = MAX_DIAGNOSTICS - diagnostics.length;
    if (remaining > 0) diagnostics = Buffer.concat([diagnostics, chunk.subarray(0, remaining)]);
  });
  child.on('error', (error) => fail(contextualError('CAPTURE', 'Could not launch controller', error)));
  child.stdin.on('error', (error) => {
    /* A controller that has already run to completion can race the final
       release write; the close handler below is the authoritative check. */
    if (error.code !== 'EPIPE') fail(contextualError('PROTOCOL', 'Could not release controller', error));
  });

  const closedPromise = new Promise((resolve) => {
    child.on('close', (code, signal) => {
      closed = { code, signal };
      if (pending || seen !== EXPECTED_PHASES.length || carry.length) {
        const detail = diagnostics.toString('utf8').trim();
        fail(new TraceError('PROTOCOL', 'Controller ended before completing its checkpoint protocol' +
          (detail ? ': ' + detail : '')));
      }
      resolve(closed);
    });
  });

  function next() {
    if (failure) return Promise.reject(failure);
    if (closed) return Promise.reject(new TraceError('PROTOCOL', 'Controller already closed'));
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => fail(new TraceError('TIMEOUT', 'Timed out waiting for next checkpoint')), timeoutMs);
      pending = {
        settle(error, result) {
          clearTimeout(timer);
          pending = undefined;
          if (error) reject(error);
          else resolve(result);
        },
      };
    });
  }

  async function finish() {
    child.stdin.end('continue\n');
    let timer;
    try {
      const result = await Promise.race([
        closedPromise,
        new Promise((_, reject) => {
          timer = setTimeout(() => reject(new TraceError('TIMEOUT', 'Controller did not close on release')), timeoutMs);
        }),
      ]);
      if (failure) throw failure;
      need(result.code === 0 && !result.signal, 'PROTOCOL', 'Controller exited unsuccessfully');
      return result;
    } finally {
      clearTimeout(timer);
    }
  }

  async function stop() {
    if (!closed) {
      child.stdin.destroy();
      child.kill('SIGKILL');
      await closedPromise;
    }
  }

  return { next, finish, stop, release: () => child.stdin.write('continue\n') };
}

/* Entry-channel evidence: frame, pointer, mapping ownership and entry bytes. */
function entryObserver(child, artifacts) {
  const pid = child.pid;
  const proc = '/proc/' + pid;
  const commissioned = artifacts.filter(({ role }) => ALIAS_ROLES.includes(role));
  return async (phase) => {
    const mapsText = await readBounded(proc + '/maps', MAP_BUDGET);
    const maps = parseMaps(mapsText);
    const images = locateImages(maps, commissioned);
    const controller = images.find(({ role }) => role === 'controller');
    const duo = images.find(({ role }) => role === 'duo');
    const frame = locateFrame(controller, maps, 40);
    const memory = await open(proc + '/mem', 'r');
    try {
      const raw = await readMemory(memory, frame.address, 40);
      const pointer = raw.readBigUInt64LE(32);
      need(pointer !== 0n, 'FRAME', 'Controller did not select a provider');
      const relative = pointer - duo.bias;
      const executable = duo.mappings.filter(({ start, end, permissions }) =>
        start <= pointer && pointer < end && permissions[2] === 'x');
      need(executable.length >= 1, 'MAPS', 'Provider pointer is outside the duo executable image');
      const duoArtifact = artifacts.find(({ role }) => role === 'duo');
      const expected = bytesAt(duoArtifact, relative);
      const mapping = coveringMapping(maps, pointer, expected.width, 'x');
      need(matchesFile(mapping, duoArtifact.stat), 'MAPS', 'Provider entry is backed by another image');
      const mappedOffset = mapping.offset + pointer - mapping.start;
      need(mappedOffset === expected.offset, 'CAPTURE', 'Provider entry disagrees with loaded file offset');
      const observed = await readMemory(memory, pointer, Number(expected.width));
      need(observed.equals(expected.bytes), 'CAPTURE', 'Provider entry bytes differ between ELF and memory');
      const repeat = await readMemory(memory, frame.address, 40);
      need(raw.equals(repeat), 'CAPTURE', 'Controller changed while the checkpoint was held');
      const decoded = decodeAliasFrame(raw.toString('hex'));
      return {
        frame: { address: hex(frame.address), relative: hex(frame.relative) },
        pointer: hex(pointer),
        relative: hex(relative),
        entry: observed.toString('hex'),
        width: hex(expected.width),
        readings: decoded.readings,
        images: images.map((image) => ({
          role: image.role,
          sha256: image.sha256,
          buildId: image.elf.buildId,
          bias: hex(image.bias),
          mappings: image.mappings.map(({ start, end, offset, permissions }) =>
            ({ start: hex(start), end: hex(end), offset: hex(offset), permissions })),
        })),
        raw: raw.toString('hex'),
        phase,
      };
    } finally {
      await memory.close();
    }
  };
}

function elapsed(start) {
  return Math.round((performance.now() - start) * 1000) / 1000;
}

/* The audit module is closed by the dynamic linker as the traced process
   exits; give the filesystem a short bounded window to publish the log. */
async function waitForAuditLog(path, timeoutMs) {
  const deadline = performance.now() + timeoutMs;
  for (;;) {
    try {
      await access(path);
      return;
    } catch (error) {
      if (error.code !== 'ENOENT' || performance.now() >= deadline) throw error;
      await new Promise((resolve) => setTimeout(resolve, 10));
    }
  }
}

/*
 * Runs one dual-interface trial.  evidenceMode selects which channels are
 * collected, so missing-evidence scenarios can be reproduced on demand:
 *   entry - no audit module is loaded, there is no call-name evidence
 *   call  - entry-channel memory observation is skipped
 *   both  - the fully instrumented run
 */
export async function captureAliasRun(bench, mode, {
  evidenceMode = EVIDENCE_MODES.BOTH,
  timeoutMs = 3000,
} = {}) {
  checkMode(mode);
  whole(timeoutMs, 100, 30_000, 'checkpoint timeout');
  need(Object.values(EVIDENCE_MODES).includes(evidenceMode), 'INPUT', 'Unknown evidence mode');
  const artifacts = parseAliasInventory(bench);
  const useEntry = evidenceMode !== EVIDENCE_MODES.CALL;
  const useCall = evidenceMode !== EVIDENCE_MODES.ENTRY;
  const auditPath = join(bench.directory, 'dual-audit-' + process.pid + '-' + Date.now() + '.log');
  const started = performance.now();
  const env = { PATH: '/usr/bin:/bin', LANG: 'C', LC_ALL: 'C' };
  if (useCall) {
    env.LD_AUDIT = bench.audit.path;
    env.DUAL_AUDIT_LOG = auditPath;
  }
  const child = spawn(bench.controller.path, [mode], { cwd: bench.directory, env, stdio: ['pipe', 'pipe', 'pipe'] });
  const channel = checkpointChannel(child, timeoutMs);
  const samples = [];
  let auditRecords = null;
  try {
    const observe = entryObserver(child, artifacts);
    for (const phase of EXPECTED_PHASES) {
      await channel.next();
      const entry = useEntry ? await observe(phase) : null;
      samples.push({ phase, entry });
      channel.release();
    }
    const termination = await channel.finish();
    if (useCall) {
      await waitForAuditLog(auditPath, timeoutMs);
      auditRecords = await readAuditLog(auditPath);
    }
    return {
      mode,
      evidenceMode,
      termination,
      elapsedMs: elapsed(started),
      samples,
      audit: useCall ? { path: auditPath, records: auditRecords } : null,
      auditModule: useCall ? {
        role: bench.audit.role,
        sha256: bench.audit.sha256,
        buildId: artifacts.find(({ role }) => role === 'audit').elf.buildId,
      } : null,
    };
  } finally {
    await channel.stop();
    if (useCall) await rm(auditPath, { force: true }).catch(() => {});
  }
}
