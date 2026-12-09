import { spawn } from 'node:child_process';
import { constants } from 'node:fs';
import { access, chmod, mkdtemp, readFile, realpath, rm, stat } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { contextualError, need, TraceError } from '../error.js';

const fixtureDirectory = fileURLToPath(new URL('../../fixtures/native/', import.meta.url));

/*
 * The compatibility bench has two roles.  duo.so publishes the old and the
 * new-generation strategy entry names over one machine-code address, and
 * dual is the PIE controller that can be driven through either name or
 * through an old-to-new switch inside one trial.  dual_audit.so is the
 * user-space ld.so audit module that supplies call-name evidence; it is
 * data-only for the bench and never part of the controller image set.
 */
const artifacts = [
  { name: 'libduo.so', source: 'duo.c', flags: ['-shared', '-fPIC'], role: 'duo' },
  { name: 'dual_audit.so', source: 'dual_audit.c', flags: ['-shared', '-fPIC'], role: 'audit' },
  { name: 'dual', source: 'dual.c', flags: ['-fPIE', '-pie'], role: 'controller', linked: true },
];

export const ALIAS_ROLES = ['controller', 'duo'];
export const AUDIT_ROLE = 'audit';
export const LEGACY_NAME = 'legacy_profile';
export const MODERN_NAME = 'modern_profile';

function compiler(args, cwd) {
  return new Promise((resolve, reject) => {
    const child = spawn('/usr/bin/gcc', args, {
      cwd,
      env: { PATH: '/usr/bin:/bin', LC_ALL: 'C', SOURCE_DATE_EPOCH: '0' },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    const output = [];
    let retained = 0;
    for (const stream of [child.stdout, child.stderr]) {
      stream.on('data', (chunk) => {
        if (retained < 16_384) output.push(chunk.subarray(0, 16_384 - retained));
        retained += chunk.length;
      });
    }
    const timeout = setTimeout(() => child.kill('SIGKILL'), 15_000);
    child.on('error', (error) => reject(contextualError('BUILD', 'GCC unavailable', error)));
    child.on('close', (status, signal) => {
      clearTimeout(timeout);
      const text = Buffer.concat(output).toString('utf8').trim();
      if (status === 0) resolve(text);
      else reject(new TraceError('BUILD', 'GCC failed (' + (signal ?? status) + '): ' + text));
    });
  });
}

async function fingerprint(path) {
  const before = await stat(path, { bigint: true });
  need(before.isFile() && before.size <= 4_194_304n, 'BUILD', 'Unexpected artifact file');
  const bytes = await readFile(path);
  const after = await stat(path, { bigint: true });
  need(before.dev === after.dev && before.ino === after.ino && before.size === after.size &&
      before.mtimeNs === after.mtimeNs && before.ctimeNs === after.ctimeNs &&
      BigInt(bytes.length) === after.size, 'BUILD', 'Artifact changed while reading');
  return { bytes, sha256: createHash('sha256').update(bytes).digest('hex'), stat: after };
}

export async function withAliasBench(callback) {
  need(process.platform === 'linux' && process.arch === 'x64', 'ENVIRONMENT', 'Linux x86-64 required');
  await access('/usr/bin/gcc', constants.X_OK);
  const directory = await mkdtemp(join(await realpath(tmpdir()), 'vent-alias-'));
  try {
    const version = await compiler(['-dumpfullversion'], fixtureDirectory);
    need(version === '12.2.0', 'ENVIRONMENT', 'GCC 12.2.0 required; found ' + version);
    const images = [];
    for (const artifact of artifacts) {
      const path = join(directory, artifact.name);
      const args = ['-std=c11', '-O2', '-g', '-Wall', '-Wextra', '-Werror',
        '-Wl,--build-id=sha1',
        '-fdebug-prefix-map=' + fixtureDirectory.replace(/\/$/, '') + '=bench',
        ...artifact.flags, artifact.source, '-o', path];
      if (artifact.linked) {
        args.push('-Wl,-rpath,$ORIGIN', '-L' + directory, '-lduo', '-ldl');
      }
      await compiler(args, fixtureDirectory);
      await chmod(path, artifact.role === 'controller' ? 0o500 : 0o400);
      images.push({ role: artifact.role, name: artifact.name, path, ...(await fingerprint(path)) });
    }
    const controller = images.find(({ role }) => role === 'controller');
    const audit = images.find(({ role }) => role === AUDIT_ROLE);
    return await callback({ directory, images, controller, audit });
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
}
