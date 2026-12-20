/**
 * Generate the vector set `v0.2.0`.
 *
 *   bun src/generate.ts [--out <dir>] [--check]
 *
 * --out    The folder of the set. Default: `TestVectors/v0.2.0` of this repository.
 * --check  Write no file. Build the set, and compare each file with the folder, byte for byte.
 *
 * The folder holds only the files of the set. A file of the folder that is not a file of the set is shown as
 * OTHER, and it is a difference. The command deletes no file.
 *
 * Exit code 0: each check of the set passes, and the folder is equal to the set. Exit code 1: a failed check
 * (then the command writes no file) or a difference. Exit code 2: usage.
 */
import { existsSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { pinnedDocumentLoader } from './contexts.ts';
import { directoryReference, writeSet } from './fileset.ts';
import { SET_NAME, buildV020 } from './sets/v0.2.0.ts';
import { equalBytes } from './util.ts';

const ROOT = resolve(import.meta.dir, '../../../..');
const args = process.argv.slice(2);
let outDir = join(ROOT, 'TestVectors', SET_NAME);
let checkOnly = false;
for(let i = 0; i < args.length; i++) {
  if(args[i] === '--check') checkOnly = true;
  else if(args[i] === '--out' && args[i + 1] !== undefined) outDir = resolve(args[++i]);
  else {
    console.error('usage: bun src/generate.ts [--out <dir>] [--check]');
    process.exit(2);
  }
}

const documentLoader = pinnedDocumentLoader(join(ROOT, 'tools/vectors/contexts'));
const { files, checks, cases, signatures } = await buildV020(documentLoader);

let failed = 0;
for(const c of checks) {
  if(c.ok) continue;
  failed++;
  console.log(`FAIL  ${c.id}  ${c.detail}`);
}
const paths = new Set(files.map(f => f.path));
if(paths.size !== files.length) {
  failed++;
  console.log('FAIL  the set gives one path 2 times');
}

if(failed === 0 && !checkOnly) writeSet(files, outDir);

let differences = 0;
const line = (status: string, path: string, detail: string) => console.log(`${status.padEnd(10)} ${path}  ${detail}`);
if(failed === 0) {
  const folder = existsSync(outDir) ? directoryReference(outDir) : null;
  const inFolder = new Set(folder ? folder.list() : []);
  for(const f of files) {
    if(!folder || !inFolder.has(f.path)) {
      differences++;
      line('MISSING', f.path, 'the folder does not have this file');
    } else if(!equalBytes(f.bytes, folder.read(f.path))) {
      differences++;
      line('DIFFERENT', f.path, 'the file of the folder is not the file of the set');
    }
  }
  for(const path of inFolder) {
    if(paths.has(path)) continue;
    differences++;
    line('OTHER', path, 'not a file of the set; remove it');
  }
}

const positive = cases.filter(c => c.verified).length;
const ok = failed === 0 && differences === 0;
console.log(`Set ${SET_NAME}: ${files.length} files, ${cases.length} cases (${positive} with verified true, ${cases.length - positive} with verified false), ${signatures} signatures`);
console.log(`Folder: ${outDir} (${checkOnly ? 'compared, no file written' : failed === 0 ? 'written' : 'no file written'})`);
console.log(`RESULT ${ok ? 'PASS' : 'FAIL'}: ${checks.length - failed} checks PASS, ${failed} FAIL; ${differences} differences between the set and the folder`);
process.exit(ok ? 0 : 1);
