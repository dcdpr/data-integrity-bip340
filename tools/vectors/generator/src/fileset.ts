/** Files in a vector set and readers for the reference used for comparison. */
import { execFileSync } from 'node:child_process';
import { accessSync, constants, lstatSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, isAbsolute, join, posix } from 'node:path';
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

type Difference = { path: string; detail: string };

/** Compare paths and bytes. The caller decides whether reference-only files are differences. */
export function compareSet(files: SetFile[], reference: Reference): { differences: Difference[]; extra: string[] } {
  const remaining = new Set<string>();
  for(const path of reference.list()) {
    if(remaining.has(path)) throw new Error(`duplicate path in the reference: ${path}`);
    remaining.add(path);
  }

  const differences: Difference[] = [];
  const built = new Set<string>();
  for(const { path, bytes } of files) {
    if(built.has(path)) {
      differences.push({ path, detail: 'duplicate path in the built set' });
      continue;
    }
    built.add(path);
    if(!remaining.delete(path)) {
      differences.push({ path, detail: 'the reference does not have this file' });
      continue;
    }
    const want = reference.read(path);
    const common = Math.min(bytes.length, want.length);
    let at = 0;
    while(at < common && bytes[at] === want[at]) at++;
    if(at !== bytes.length || at !== want.length) {
      differences.push({ path, detail: `built ${bytes.length} bytes, reference ${want.length} bytes, first difference at byte ${at}` });
    }
  }
  return { differences, extra: [...remaining] };
}

/** Reject unsafe paths and unusable destinations before overwriting the first file. */
function checkTargets(files: SetFile[], dir: string): void {
  const root = lstatSync(dir, { throwIfNoEntry: false });
  if(root && !root.isDirectory()) throw new Error(`expected a directory: ${dir}`);
  // The same walk as comparison rejects links and special files, including in subdirectories.
  const existing = new Set(root ? directoryReference(dir).list() : []);
  const paths = new Set(files.map(f => f.path));
  if(paths.size !== files.length) throw new Error('duplicate path in the built set');
  for(const path of paths) {
    if(isAbsolute(path) || path.includes('\\') || path.split('/').some(p => !p || p === '.' || p === '..')) {
      throw new Error(`invalid set path: ${path}`);
    }
    for(let parent = posix.dirname(path); parent !== '.'; parent = posix.dirname(parent)) {
      if(paths.has(parent) || existing.has(parent)) throw new Error(`expected a directory: ${parent}`);
    }
    if(!root) continue;
    const target = join(dir, path);
    const entry = lstatSync(target, { throwIfNoEntry: false });
    if(entry) {
      if(!entry.isFile() || entry.nlink !== 1) throw new Error(`expected an unshared regular file: ${target}`);
      accessSync(target, constants.R_OK | constants.W_OK);
    } else {
      let parent = dirname(target);
      while(parent !== dir && !lstatSync(parent, { throwIfNoEntry: false })) parent = dirname(parent);
      accessSync(parent, constants.W_OK | constants.X_OK);
    }
  }
}

/** Write the files of a set below a directory. */
export function writeSet(files: SetFile[], dir: string): void {
  checkTargets(files, dir);
  for(const { path, bytes } of files) {
    const target = join(dir, path);
    mkdirSync(dirname(target), { recursive: true });
    writeFileSync(target, bytes);
  }
}
