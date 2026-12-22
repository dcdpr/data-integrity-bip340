import { expect, test } from 'bun:test';
import { spawnSync } from 'node:child_process';
import { appendFileSync, cpSync, existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

test('export preserves the reference and the result of a failed comparison', () => {
  const tmp = mkdtempSync(join(tmpdir(), 'reproduce-'));
  try {
    const ref = join(tmp, 'ref');
    const out = join(tmp, 'out');
    cpSync(resolve(import.meta.dir, '../../../../TestVectors'), ref, { recursive: true });
    const file = 'bip340-jcs-2025/canonDocJCS.txt';
    const path = join(ref, file);
    const original = readFileSync(path);
    appendFileSync(path, '\n');
    const changed = readFileSync(path);
    const run = (...args: string[]) => spawnSync(process.execPath,
      [resolve(import.meta.dir, '../src/reproduce.ts'), '--reference-dir', ref, ...args],
      { cwd: tmp, encoding: 'utf8' });

    const nested = join(ref, 'new', 'out');
    for(const target of [ref, nested]) {
      expect(run('--write', target).status).toBe(2);
      expect(readFileSync(path)).toEqual(changed);
    }
    expect(existsSync(join(ref, 'new'))).toBe(false);

    const result = run('--write', out);
    expect(result.status).toBe(1);
    expect(result.stdout).toContain(`first difference at byte ${original.length}`);
    expect(result.stdout).toContain('RESULT FAIL');
    expect(readFileSync(join(out, file))).toEqual(original);
    expect(readFileSync(path)).toEqual(changed);
    expect(run('--write', out).status).toBe(2);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
