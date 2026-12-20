/** A vector set as a list of files, and the reference that a set is compared with. */
import { execFileSync } from 'node:child_process';
import { mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { dirname, join, relative } from 'node:path';
import { type Bytes, type Json, utf8 } from './util.ts';

export type FileClass =
  /** Data that the generator takes as given: the document, the secret keys, the `aux_rand` values. */
  | 'input'
  /** Each byte is computed from the inputs and the definitions of the set. */
  | 'generated'
  /** Computed, but with a signature that the generator takes from the reference and verifies. */
  | 'reference-signature';

export type SetFile = { path: string; bytes: Bytes; cls: FileClass; note?: string };

/** The JSON text form of the generated files of `v0.1.0`: 2 spaces, no line feed at the end. */
export const jsonText = (value: Json): Bytes => utf8(JSON.stringify(value, null, 2));

/** The JSON file form of the sets that this generator defines: 2 spaces, and a line feed at the end. */
export const jsonFile = (value: Json): Bytes => utf8(JSON.stringify(value, null, 2) + '\n');

/** A place that holds the reference files of a vector set. Paths are relative to `TestVectors/`. */
export interface Reference {
  name: string;
  list(): string[];
  read(path: string): Bytes;
}

/** The reference files of a directory. */
export function directoryReference(dir: string): Reference {
  const walk = (d: string): string[] => readdirSync(d).sort().flatMap(n => {
    const p = join(d, n);
    return statSync(p).isDirectory() ? walk(p) : [relative(dir, p)];
  });
  return {
    name: dir,
    list: () => walk(dir),
    read: path => new Uint8Array(readFileSync(join(dir, path))),
  };
}

/** The reference files of `TestVectors/` at a git commit or tag. */
export function gitReference(repository: string, ref: string): Reference {
  const git = (...args: string[]) => execFileSync('git', ['-C', repository, ...args], { maxBuffer: 1 << 26 });
  const prefix = 'TestVectors/';
  return {
    name: `${prefix} at ${ref}`,
    list: () => git('ls-tree', '-r', '--name-only', ref, '--', prefix).toString('utf8').split('\n').filter(Boolean).map(p => p.slice(prefix.length)).sort(),
    read: path => new Uint8Array(git('show', `${ref}:${prefix}${path}`)),
  };
}

/** Write the files of a set below a directory. */
export function writeSet(files: SetFile[], outDir: string): void {
  for(const f of files) {
    const target = join(outDir, f.path);
    mkdirSync(dirname(target), { recursive: true });
    writeFileSync(target, f.bytes);
  }
}
