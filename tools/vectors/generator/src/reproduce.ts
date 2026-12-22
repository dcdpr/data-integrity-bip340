/**
 * Rebuild the v0.1.0 vectors and compare their paths and bytes with a reference.
 *
 *   bun src/reproduce.ts [--ref <commit or tag> | --reference-dir <dir>] [--write <dir>]
 *
 * --ref            Require an exact match with the files under `TestVectors/` at the Git revision.
 * --reference-dir  Compare with this directory (default: the repository's `TestVectors/`). Files
 *                  found only in the directory are reported as OTHER and do not count as differences.
 * --write          After comparison, export the built files to a separate new or empty directory.
 *
 * Exit code 0: no difference and no failed check. Exit code 1: a difference or a failed check. Exit code 2: usage.
 */
import { existsSync, readdirSync, realpathSync, statSync } from 'node:fs';
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { pinnedDocumentLoader } from './contexts.ts';
import { directoryReference, gitReference, writeSet } from './fileset.ts';
import { buildV010 } from './sets/v0.1.0.ts';

const ROOT = resolve(import.meta.dir, '../../../..');
const vectors = join(ROOT, 'TestVectors');
const args = process.argv.slice(2);
function usage(message: string): never {
  console.error(message);
  console.error('usage: bun src/reproduce.ts [--ref <commit or tag> | --reference-dir <dir>] [--write <dir>]');
  process.exit(2);
}
const opt: Partial<Record<string, string>> = {};
for(let i = 0; i < args.length; i += 2) {
  const key = args[i];
  const value = args[i + 1];
  if(!['--ref', '--reference-dir', '--write'].includes(key)) usage(`unknown option: ${key}`);
  if(!value || value.startsWith('--')) usage(`missing value for ${key}`);
  if(opt[key] !== undefined) usage(`duplicate option: ${key}`);
  opt[key] = value;
}
const ref = opt['--ref'];
const strict = ref !== undefined;
if(strict && opt['--reference-dir'] !== undefined) usage('choose either --ref or --reference-dir');
const referenceDir = resolve(opt['--reference-dir'] ?? vectors);

// Resolve existing ancestors too: an output directory need not exist yet.
function physicalPath(path: string): string {
  const parent = dirname(path);
  return parent === path || existsSync(path) ? realpathSync(path) : join(physicalPath(parent), basename(path));
}
const outDir = opt['--write'] && physicalPath(resolve(opt['--write']));
if(outDir) {
  for(const dir of new Set([vectors, referenceDir])) {
    const rel = relative(physicalPath(dir), outDir);
    if(!isAbsolute(rel) && rel !== '..' && !rel.startsWith(`..${sep}`)) usage('--write must be outside the reference and TestVectors/');
  }
  if(existsSync(outDir) && (!statSync(outDir).isDirectory() || readdirSync(outDir).length !== 0)) {
    usage('--write requires a new or empty directory');
  }
}

const reference = strict ? gitReference(ROOT, ref) : directoryReference(referenceDir);
const documentLoader = pinnedDocumentLoader(join(ROOT, 'tools/vectors/contexts'));
const { files, checks, referenceSignatures, knownDefects } = await buildV010(reference, documentLoader);

const count = { input: 0, generated: 0, 'reference-signature': 0 };
let differences = 0;
const line = (status: string, path: string, detail: string) => console.log(`${status.padEnd(10)} ${path}${detail ? `  ${detail}` : ''}`);
const remaining = new Set(reference.list());
const built = new Set<string>();
console.log(`Reference: ${reference.name}`);

for(const f of files) {
  if(built.has(f.path)) {
    differences++;
    line('DIFFERENT', f.path, 'duplicate path in the built set');
    continue;
  }
  built.add(f.path);
  if(!remaining.delete(f.path)) {
    differences++;
    line('DIFFERENT', f.path, 'the reference does not have this file');
    continue;
  }
  const want = reference.read(f.path);
  const common = Math.min(f.bytes.length, want.length);
  let at = 0;
  while(at < common && f.bytes[at] === want[at]) at++;
  if(at !== f.bytes.length || at !== want.length) {
    differences++;
    line('DIFFERENT', f.path, `built ${f.bytes.length} bytes, reference ${want.length} bytes, first difference at byte ${at}`);
    continue;
  }
  count[f.cls]++;
  const status = f.cls === 'input' ? 'INPUT' : f.cls === 'generated' ? 'EQUAL' : 'EQUAL-REF';
  line(status, f.path, `(${f.bytes.length} bytes)${f.note ? ` ${f.note}` : ''}`);
}
let other = 0;
for(const path of remaining) {
  if(strict) {
    differences++;
    line('DIFFERENT', path, 'the set does not build this file of the reference');
  } else {
    other++;
    line('OTHER', path, 'not a file of the set');
  }
}

console.log('');
let failed = 0;
for(const c of checks) {
  if(!c.ok) failed++;
  console.log(`${c.ok ? 'PASS' : 'FAIL'}  ${c.id}  ${c.detail}`);
}

console.log('');
console.log(`Signatures that the generator cannot reproduce: ${referenceSignatures.length}`);
for(const s of referenceSignatures) console.log(`  ${s.label} (${s.verificationMethod.slice(-8)}): ${s.files.join(', ')}`);
if(referenceSignatures.length > 0) console.log(`  Cause: ${referenceSignatures[0].cause}`);

console.log('');
console.log(`Known defects of the reference that the set keeps: ${knownDefects.length}`);
for(const d of knownDefects) console.log(`  ${d.id}: ${d.detail}`);

console.log('');
if(outDir) writeSet(files, outDir);
const ok = differences === 0 && failed === 0;
console.log(`RESULT ${ok ? 'PASS' : 'FAIL'}: ${files.length} files of the set: ${count.input} input, ${count.generated} computed and equal, `
  + `${count['reference-signature']} equal with a signature of the reference; ${differences} differences${strict ? '' : `; ${other} other files in the reference`}; `
  + `${checks.length - failed} checks PASS, ${failed} FAIL`);
process.exitCode = ok ? 0 : 1;
