/**
 * Rebuild the v0.1.0 vectors and compare their paths and bytes with a reference.
 *
 *   bun src/reproduce.ts [--ref <commit or tag> | --reference-dir <dir>]
 *
 * --ref            Require an exact match with the files under `TestVectors/` at the Git revision.
 * --reference-dir  Compare with this directory (default: the repository's `TestVectors/`). Files
 *                  found only in the directory are reported as OTHER and do not count as differences.
 *
 * Exit 0 if the files match and all checks pass, 1 for differences or failed checks,
 * and 2 if the options or reference cannot be used.
 */
import { join, resolve } from 'node:path';
import { parseArgs } from 'node:util';
import { pinnedDocumentLoader } from './contexts.ts';
import { compareSet, directoryReference, gitReference } from './fileset.ts';
import { buildV010 } from './sets/v0.1.0.ts';

const ROOT = resolve(import.meta.dir, '../../../..');

/** Include comparison in the error boundary: listing or reading the reference can still fail. */
async function reproduce() {
  const { values } = parseArgs({ options: {
    ref: { type: 'string', multiple: true },
    'reference-dir': { type: 'string', multiple: true },
  } });
  for(const [name, args] of Object.entries(values)) {
    if(args.length > 1) throw new Error(`duplicate option: --${name}`);
    if(args[0] === '') throw new Error(`empty value for --${name}`);
  }
  const ref = values.ref?.[0];
  const dir = values['reference-dir']?.[0];
  if(ref !== undefined && dir !== undefined) throw new Error('choose either --ref or --reference-dir');
  const reference = ref !== undefined ? gitReference(ROOT, ref) : directoryReference(resolve(dir ?? join(ROOT, 'TestVectors')));
  const set = await buildV010(reference, pinnedDocumentLoader(join(ROOT, 'tools/vectors/contexts')));
  const { differences, extra } = compareSet(set.files, reference);
  const strict = ref !== undefined;
  if(strict) {
    for(const path of extra) differences.push({ path, detail: 'the set does not build this file of the reference' });
  }
  return { ...set, reference, strict, differences, extra };
}

const result = await reproduce().catch((e: unknown) => {
  console.error(e instanceof Error ? e.message : String(e));
  console.error('usage: bun src/reproduce.ts [--ref <commit or tag> | --reference-dir <dir>]');
  return process.exit(2);
});
const { reference, strict, files, checks, referenceSignatures, knownDefects, differences, extra } = result;
const different = new Set(differences.map(d => d.path));
const failed = checks.filter(c => !c.ok).length;

console.log(`Reference: ${reference.name}`);
const STATUS = { input: 'INPUT', generated: 'EQUAL', 'reference-signature': 'EQUAL-REF' };
const count = { input: 0, generated: 0, 'reference-signature': 0 };
for(const f of files) {
  if(different.has(f.path)) continue;
  count[f.cls]++;
  console.log(`${STATUS[f.cls].padEnd(10)} ${f.path}  (${f.bytes.length} bytes)${f.note ? ` ${f.note}` : ''}`);
}
for(const d of differences) console.log(`DIFFERENT  ${d.path}  ${d.detail}`);
if(!strict) for(const path of extra) console.log(`OTHER      ${path}  not a file of the set`);

console.log('');
for(const c of checks) console.log(`${c.ok ? 'PASS' : 'FAIL'}  ${c.id}  ${c.detail}`);

console.log(`\nSignatures taken from the reference, because v0.1.0 does not record their aux_rand: ${referenceSignatures.length}`);
for(const s of referenceSignatures) console.log(`  ${s.label} (${s.verificationMethod.slice(-8)}): ${s.files.join(', ')}`);

console.log(`\nKnown defects of the reference that the set keeps: ${knownDefects.length}`);
for(const d of knownDefects) console.log(`  ${d.id}: ${d.detail}`);

const ok = differences.length === 0 && failed === 0;
console.log(`\nRESULT ${ok ? 'PASS' : 'FAIL'}: ${files.length} files of the set: ${count.input} input, ${count.generated} computed and equal, `
  + `${count['reference-signature']} equal with a signature of the reference; ${differences.length} differences${strict ? '' : `; ${extra.length} other files in the reference`}; `
  + `${checks.length - failed} checks PASS, ${failed} FAIL`);
process.exitCode = ok ? 0 : 1;
