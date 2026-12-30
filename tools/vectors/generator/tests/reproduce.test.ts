import { afterEach, beforeEach, describe, expect, test } from 'bun:test';
import { spawnSync } from 'node:child_process';
import { appendFileSync, chmodSync, cpSync, mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { pinnedDocumentLoader } from '../src/contexts.ts';
import { directoryReference } from '../src/fileset.ts';
import { multibaseDecode, multibaseEncode } from '../src/keys.ts';
import { buildV010 } from '../src/sets/v0.1.0.ts';

const root = resolve(import.meta.dir, '../../../..');
const vectors = join(root, 'TestVectors');
const output = 'bip340-jcs-2025/canonDocJCS.txt';
// Run from a usable reference so an empty --reference-dir cannot silently select the working directory.
const run = (...args: string[]) => spawnSync(process.execPath,
  [resolve(import.meta.dir, '../src/reproduce.ts'), ...args], { cwd: vectors, encoding: 'utf8' });

test('directory-only files are reported but do not fail the default comparison', () => {
  const result = run();
  expect(result.status).toBe(0);
  expect(result.stdout).toContain('OTHER      README.md');
  expect(result.stdout).toContain('RESULT PASS:');
});

// HEAD works in shallow CI checkouts. A source archive might not have a Git repository.
const hasHead = spawnSync('git', ['-C', root, 'cat-file', '-e', 'HEAD:TestVectors/README.md']).status === 0;
test.skipIf(!hasHead)('Git comparisons count reference-only files as differences', () => {
  const result = run('--ref', 'HEAD');
  expect(result.status).toBe(1);
  expect(result.stdout).toContain('DIFFERENT  README.md');
  expect(result.stdout).not.toContain('OTHER      ');
  expect(result.stdout).toContain('RESULT FAIL:');
});

test.each([
  ['unknown option', ['--unknown']],
  ['removed export option', ['--write', 'unused']],
  ['unexpected argument', ['unexpected']],
  ['missing revision', ['--ref']],
  ['missing directory argument', ['--reference-dir']],
  ['empty revision', ['--ref=']],
  ['empty directory', ['--reference-dir', '']],
  ['empty inline directory', ['--reference-dir=']],
  ['repeated revision', ['--ref', 'bad-ref', '--ref=HEAD']],
  ['repeated directory', ['--reference-dir=missing', '--reference-dir', vectors]],
  ['conflicting references', ['--ref', 'HEAD', '--reference-dir', vectors]],
  ['unknown revision', ['--ref', 'no-such-revision']],
  ['missing directory', ['--reference-dir', 'no-such-directory']],
  ['file instead of directory', ['--reference-dir', join(vectors, 'unsigned.json')]],
  ['wrong directory', ['--reference-dir', root]],
])('exit 2: %s', (_label, args) => {
  const result = run(...args);
  expect(result.status).toBe(2);
  expect(result.stderr).toContain('usage:');
});

describe('a separate reference directory', () => {
  let ref: string;
  const compare = () => run('--reference-dir', ref);
  beforeEach(() => {
    ref = mkdtempSync(join(tmpdir(), 'reproduce-'));
    cpSync(vectors, ref, { recursive: true });
  });
  afterEach(() => rmSync(ref, { recursive: true, force: true }));

  test('exit 1: report the byte offset without changing the reference', () => {
    const path = join(ref, output);
    const length = statSync(path).size;
    appendFileSync(path, '\n');
    const result = compare();
    expect(result.status).toBe(1);
    expect(result.stdout).toContain(`built ${length} bytes, reference ${length + 1} bytes, first difference at byte ${length}`);
    expect(statSync(path).size).toBe(length + 1);
  });

  test('exit 1: a missing output is a difference', () => {
    rmSync(join(ref, output));
    const result = compare();
    expect(result.status).toBe(1);
    expect(result.stdout).toContain(`DIFFERENT  ${output}  the reference does not have this file`);
  });

  test('exit 2: a missing input prevents the build', () => {
    rmSync(join(ref, 'keyPair.json'));
    expect(compare().status).toBe(2);
  });

  test.skipIf(process.platform === 'win32')('exit 2: listing the reference fails', () => {
    symlinkSync('unsigned.json', join(ref, 'link'));
    const result = compare();
    expect(result.status).toBe(2);
    expect(result.stderr).toContain('expected a regular file or directory: link');
  });

  test.skipIf(process.platform === 'win32' || process.getuid?.() === 0)('exit 2: reading a computed file fails', () => {
    chmodSync(join(ref, output), 0);
    const result = compare();
    expect(result.status).toBe(2);
    expect(result.stderr).toContain(output);
  });

  test('exit 1: a failed key check matters even when all bytes match', async () => {
    const path = join(ref, 'keyPair.json');
    const pair = JSON.parse(readFileSync(path, 'utf8'));
    const key = multibaseDecode(pair.publicKeyMultibase);
    key[2] = 0x03; // Change the published parity byte, keeping the X coordinate.
    pair.publicKeyMultibase = multibaseEncode(key);
    writeFileSync(path, JSON.stringify(pair));
    const loader = pinnedDocumentLoader(resolve(import.meta.dir, '../../contexts'));
    const { files } = await buildV010(directoryReference(ref), loader);
    for(const file of files) writeFileSync(join(ref, file.path), file.bytes);
    const result = compare();
    expect(result.status).toBe(1);
    expect(result.stdout).toContain('FAIL  K-PUBLIC:keyPair');
    expect(result.stdout).toContain('; 0 differences;');
    expect(result.stdout).toContain('RESULT FAIL');
  });
});
