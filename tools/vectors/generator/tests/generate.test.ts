import { afterEach, beforeEach, expect, test } from 'bun:test';
import { spawnSync } from 'node:child_process';
import { cpSync, linkSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, symlinkSync, utimesSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { writeSet } from '../src/fileset.ts';

const script = resolve(import.meta.dir, '../src/generate.ts');
let dir: string;
const run = (...args: string[]) => spawnSync(process.execPath, [script, ...args], { cwd: dir, encoding: 'utf8' });
beforeEach(() => { dir = mkdtempSync(join(tmpdir(), 'generate-')); });
afterEach(() => rmSync(dir, { recursive: true, force: true }));

test('the default output is relative to the repository, not the working directory', () => {
  // Run a copy so the command cannot write to the actual TestVectors folder.
  const generator = join(dir, 'repo/tools/vectors/generator');
  cpSync(resolve(import.meta.dir, '../src'), join(generator, 'src'), { recursive: true });
  cpSync(resolve(import.meta.dir, '../../contexts'), join(generator, '../contexts'), { recursive: true });
  symlinkSync(resolve(import.meta.dir, '../node_modules'), join(generator, 'node_modules'), 'junction');
  const result = spawnSync(process.execPath, [join(generator, 'src/generate.ts')], { cwd: dir });
  expect(result.status).toBe(0);
  expect(readdirSync(join(dir, 'repo/TestVectors/v0.2.0'))).toContain('keys.json');
  expect(readdirSync(dir)).toEqual(['repo']);
}, 60_000);

test('write the set, then compare it without writing', () => {
  expect(run('--out', 'set').status).toBe(0);
  const keys = join(dir, 'set/keys.json');
  utimesSync(keys, 1, 1);
  const before = statSync(keys).mtimeMs;
  expect(run('--out', 'set', '--check').status).toBe(0);
  expect(statSync(keys).mtimeMs).toBe(before);

  const changed = readFileSync(keys);
  changed[0] ^= 1;
  writeFileSync(keys, changed);
  expect(run('--out', 'set', '--check').status).toBe(1);

  rmSync(join(dir, 'set/manifest.json'));
  writeFileSync(join(dir, 'set/stale.json'), '');
  const check = run('--out', 'set', '--check');
  expect(check.status).toBe(1);
  expect(check.stdout).toContain('DIFFERENT  keys.json');
  expect(check.stdout).toContain('DIFFERENT  manifest.json  the reference does not have this file');
  expect(check.stdout).toContain('OTHER      stale.json');
  expect(check.stdout).toContain('; 3 differences');
  expect(readFileSync(keys)).toEqual(changed);
  expect(readdirSync(join(dir, 'set'))).not.toContain('manifest.json');

  // A write repairs the files of the set. It reports the stale file, but does not delete it.
  const write = run('--out', 'set');
  expect(write.status).toBe(1);
  expect(write.stdout).toContain('; 1 differences');
  expect(readdirSync(join(dir, 'set'))).toContain('stale.json');
  expect(run('--check', '--out=set').status).toBe(1);
}, 60_000);

test('a failed check prevents writes but does not hide differences in check mode', () => {
  // Inject one failed check in the child process, without editing the real set.
  const set = join(dir, 'set');
  mkdirSync(set);
  const preload = join(dir, 'failed.ts');
  const module = resolve(import.meta.dir, '../src/sets/v0.2.0.ts');
  writeFileSync(preload, `
    import { mock } from 'bun:test';
    mock.module(${JSON.stringify(module)}, () => ({ SET_NAME: 'test', buildV020: () => ({
      files: [{ path: 'keys.json', bytes: new Uint8Array([1]) }], cases: [],
      checks: [{ id: 'K-TEST', ok: false, detail: 'wrong parity' }],
    }) }));
  `);
  const fail = (...args: string[]) => spawnSync(process.execPath,
    ['--preload', preload, script, '--out', set, ...args], { cwd: dir, encoding: 'utf8' });
  const keys = join(set, 'keys.json');
  writeFileSync(keys, 'original');
  const write = fail();
  expect(write.status).toBe(1);
  expect(write.stdout).toContain('FAIL       K-TEST');
  expect(write.stdout).toContain('comparison skipped');
  const check = fail('--check');
  expect(check.status).toBe(1);
  expect(check.stdout).toContain('DIFFERENT  keys.json');
  expect(readFileSync(keys, 'utf8')).toBe('original');

  writeFileSync(keys, new Uint8Array([1]));
  expect(fail('--check').status).toBe(1);
});

test('reject unusable destinations before overwriting earlier files', () => {
  const keys = join(dir, 'keys.json');
  writeFileSync(keys, 'original');
  writeFileSync(join(dir, 'documents'), 'not a directory');
  expect(run('--out', dir).status).toBe(2);
  expect(readFileSync(keys, 'utf8')).toBe('original');
}, 60_000);

test.skipIf(process.platform === 'win32').each(['file symlink', 'directory symlink', 'hard link'])('refuse a %s', kind => {
  const set = join(dir, 'set');
  mkdirSync(set);
  const target = join(dir, 'target');
  if(kind === 'directory symlink') {
    mkdirSync(target);
    symlinkSync(target, join(set, 'documents'));
  } else {
    writeFileSync(target, 'original');
    if(kind === 'file symlink') symlinkSync(target, join(set, 'keys.json'));
    else linkSync(target, join(set, 'keys.json'));
  }
  expect(run('--out', set).status).toBe(2);
  if(kind === 'directory symlink') expect(readdirSync(target)).toEqual([]);
  else expect(readFileSync(target, 'utf8')).toBe('original');
}, 60_000);

test('reject invalid or conflicting output paths before writing', () => {
  for(const path of ['../escape', 'a', 'a/b']) {
    const files = ['a', path].map(path => ({ path, cls: 'generated' as const, bytes: new Uint8Array() }));
    expect(() => writeSet(files, join(dir, 'set'))).toThrow();
    expect(readdirSync(dir)).toEqual([]);
  }
});

test.each([
  ['unknown option', ['--unknown']],
  ['unexpected argument', ['set']],
  ['missing folder argument', ['--out']],
  ['another option in place of the folder', ['--out', '--check']],
  ['empty folder argument', ['--out=']],
  ['repeated folder', ['--out', 'a', '--out', 'b']],
  ['repeated check', ['--out', '.', '--check', '--check']],
  ['missing folder in a check', ['--out', 'missing', '--check']],
  ['file in place of the folder', ['--out', script]],
])('exit 2 and write nothing: %s', (_label, args) => {
  const result = run(...args);
  expect(result.status).toBe(2);
  expect(result.stderr).toContain('usage:');
  expect(readdirSync(dir)).toEqual([]);
}, 60_000);
