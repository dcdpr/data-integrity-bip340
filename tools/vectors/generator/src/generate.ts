/**
 * Write the vector set `v0.2.0` to a folder, or compare it with one.
 *
 *   bun src/generate.ts [--out <dir>] [--check]
 *
 * --out    The folder of the set (default: the repository's `TestVectors/v0.2.0`).
 * --check  Compare only, and write no file.
 *
 * If a check of the set fails, the command writes nothing. It never deletes a file: a file in the folder that
 * the set does not have is reported as OTHER and counts as a difference.
 *
 * Exit 0 if all checks pass and the folder matches the set, 1 for failed checks or differences,
 * and 2 if the options or the folder cannot be used.
 */
import { join, resolve } from 'node:path';
import { parseArgs } from 'node:util';
import { pinnedDocumentLoader } from './contexts.ts';
import { compareSet, directoryReference, writeSet } from './fileset.ts';
import { SET_NAME, buildV020 } from './sets/v0.2.0.ts';

const ROOT = resolve(import.meta.dir, '../../../..');

async function generate() {
  const { values } = parseArgs({ options: {
    out: { type: 'string', multiple: true },
    check: { type: 'boolean', multiple: true },
  } });
  for(const [name, args] of Object.entries(values)) {
    if(args.length > 1) throw new Error(`duplicate option: --${name}`);
  }
  const out = values.out?.[0] ?? join(ROOT, 'TestVectors', SET_NAME);
  if(out === '') throw new Error('empty value for --out');
  const folder = resolve(out);

  const set = await buildV020(pinnedDocumentLoader(join(ROOT, 'tools/vectors/contexts')));
  const failed = set.checks.filter(c => !c.ok);
  if(!values.check) {
    if(failed.length) return { ...set, folder, failed, comparison: undefined };
    writeSet(set.files, folder);
  }
  return { ...set, folder, failed, comparison: compareSet(set.files, directoryReference(folder)) };
}

const { folder, files, checks, cases, failed, comparison } = await generate().catch((e: unknown) => {
  console.error(e instanceof Error ? e.message : String(e));
  console.error('usage: bun src/generate.ts [--out <dir>] [--check]');
  return process.exit(2);
});

const { differences = [], extra = [] } = comparison ?? {};
for(const c of failed) console.log(`FAIL       ${c.id}  ${c.detail}`);
for(const d of differences) console.log(`DIFFERENT  ${d.path}  ${d.detail}`);
for(const path of extra) console.log(`OTHER      ${path}  not a file of the set`);

const different = differences.length + extra.length;
const ok = failed.length === 0 && different === 0;
console.log(`Set ${SET_NAME}: ${files.length} files, ${cases.length} cases. Folder: ${folder}`);
const summary = comparison ? `${different} differences` : 'comparison skipped';
console.log(`RESULT ${ok ? 'PASS' : 'FAIL'}: ${checks.length - failed.length} checks PASS, ${failed.length} FAIL; ${summary}`);
process.exitCode = ok ? 0 : 1;
