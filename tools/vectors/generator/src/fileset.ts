/** Files in a vector set and readers for the reference used for comparison. */
import { execFileSync } from 'node:child_process';
import { mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { type Bytes, type Json, utf8 } from './util.ts';

export type FileClass =
  /** Data copied from the reference, such as the document, key pairs, and `aux_rand` files. */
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

/** Reference files, identified by slash-separated paths relative to the reference root. */
export interface Reference {
  name: string;
  list(): string[];
  read(path: string): Bytes;
}

/** The reference files of a directory. */
export function directoryReference(dir: string): Reference {
  return {
    name: dir,
    list() {
      const paths: string[] = [];
      const walk = (prefix: string): void => {
        for(const entry of readdirSync(join(dir, prefix), { withFileTypes: true })) {
          const path = prefix + entry.name;
          if(entry.isDirectory()) walk(`${path}/`);
          else if(entry.isFile()) paths.push(path);
          else throw new Error(`expected a regular file or directory: ${path}`);
        }
      };
      walk('');
      return paths.sort();
    },
    read: path => new Uint8Array(readFileSync(join(dir, path))),
  };
}

/** The reference files of `TestVectors/` at a git commit or tag. */
export function gitReference(repository: string, ref: string): Reference {
  const git = (...args: string[]) => execFileSync('git', ['-C', repository, ...args], { maxBuffer: 1 << 26 });
  const commit = git('rev-parse', '--verify', '--end-of-options', `${ref}^{commit}`).toString().trim();
  const prefix = 'TestVectors/';
  return {
    name: `${prefix} at ${ref}`,
    list: () => git('ls-tree', '--full-tree', '-rz', '--name-only', commit, '--', prefix)
      .toString('utf8').split('\0').filter(Boolean).map(p => p.slice(prefix.length)).sort(),
    read: path => new Uint8Array(git('cat-file', 'blob', `${commit}:${prefix}${path}`)),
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
