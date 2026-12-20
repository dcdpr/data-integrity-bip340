/**
 * Reproduce check: build the vector set of `v0.1.0` with this generator, and compare each file with the
 * reference, byte for byte.
 *
 *   bun src/reproduce.ts [--ref <commit or tag>] [--reference-dir <dir>] [--write <dir>]
 *
 * --ref            The reference is `TestVectors/` at that git commit. Each file of that commit must be a file
 *                  of the set.
 * --reference-dir  The reference is that directory. Default: `TestVectors/` of this repository. A file of the
 *                  directory that is not a file of the set is shown as OTHER; it is not a difference.
 * --write          Also write the built set below that directory.
 *
 * Exit code 0: no difference and no failed check. Exit code 1: a difference or a failed check. Exit code 2: usage.
 */
import { join, resolve } from 'node:path';
import { pinnedDocumentLoader } from './contexts.ts';
import { directoryReference, gitReference, writeSet } from './fileset.ts';
import { buildV010 } from './sets/v0.1.0.ts';
import { equalBytes } from './util.ts';

const ROOT = resolve(import.meta.dir, '../../../..');
const args = process.argv.slice(2);
const opt: Record<string, string> = {};
for(let i = 0; i < args.length; i += 2) {
  if(!['--ref', '--reference-dir', '--write'].includes(args[i]) || args[i + 1] === undefined) {
    console.error('usage: bun src/reproduce.ts [--ref <commit or tag>] [--reference-dir <dir>] [--write <dir>]');
    process.exit(2);
  }
  opt[args[i]] = args[i + 1];
}
if(opt['--ref'] && opt['--reference-dir']) {
  console.error('give --ref or --reference-dir, not the two');
  process.exit(2);
}

const strict = opt['--ref'] !== undefined;
const reference = strict ? gitReference(ROOT, opt['--ref']) : directoryReference(resolve(opt['--reference-dir'] ?? join(ROOT, 'TestVectors')));
const documentLoader = pinnedDocumentLoader(join(ROOT, 'tools/vectors/contexts'));
const { files, checks, referenceSignatures, knownDefects } = await buildV010(reference, documentLoader);
if(opt['--write']) writeSet(files, resolve(opt['--write']));

const count = { input: 0, generated: 0, 'reference-signature': 0 };
let differences = 0;
const line = (status: string, path: string, detail: string) => console.log(`${status.padEnd(10)} ${path}${detail ? `  ${detail}` : ''}`);
const referenceFiles = new Set(reference.list());
console.log(`Reference: ${reference.name}`);

for(const f of files) {
  if(!referenceFiles.has(f.path)) {
    differences++;
    line('DIFFERENT', f.path, 'the reference does not have this file');
    continue;
  }
  const want = reference.read(f.path);
  if(!equalBytes(f.bytes, want)) {
    differences++;
    const at = f.bytes.findIndex((v, i) => v !== want[i]);
    line('DIFFERENT', f.path, `built ${f.bytes.length} bytes, reference ${want.length} bytes, first difference at byte ${at < 0 ? Math.min(f.bytes.length, want.length) : at}`);
    continue;
  }
  count[f.cls]++;
  const status = f.cls === 'input' ? 'INPUT' : f.cls === 'generated' ? 'EQUAL' : 'EQUAL-REF';
  line(status, f.path, `(${f.bytes.length} bytes)${f.note ? ` ${f.note}` : ''}`);
}
const built = new Set(files.map(f => f.path));
if(built.size !== files.length) {
  differences++;
  console.log('DIFFERENT  the set gives one path 2 times');
}
let other = 0;
for(const path of referenceFiles) {
  if(built.has(path)) continue;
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
const ok = differences === 0 && failed === 0;
console.log(`RESULT ${ok ? 'PASS' : 'FAIL'}: ${files.length} files of the set: ${count.input} input, ${count.generated} computed and equal, `
  + `${count['reference-signature']} equal with a signature of the reference; ${differences} differences${strict ? '' : `; ${other} other files in the reference`}; `
  + `${checks.length - failed} checks PASS, ${failed} FAIL`);
process.exit(ok ? 0 : 1);
