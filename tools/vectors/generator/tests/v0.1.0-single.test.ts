import { expect, test } from 'bun:test';
import { resolve } from 'node:path';
import { pinnedDocumentLoader } from '../src/contexts.ts';
import { directoryReference } from '../src/fileset.ts';
import { buildV010Singles } from '../src/sets/v0.1.0.ts';

test('rebuild both single proofs from just four inputs', async () => {
  const published = directoryReference(resolve(import.meta.dir, '../../../../TestVectors'));
  const loader = pinnedDocumentLoader(resolve(import.meta.dir, '../../contexts'));
  const inputs = [
    'unsigned.json', 'keyPair.json',
    'bip340-rdfc-2025/randomAuxHexDataInt.txt',
    'bip340-jcs-2025/randomAuxHexJCS.txt',
  ];
  const allowed = new Map(inputs.map(path => [path, published.read(path)]));
  const reads: string[] = [];
  const result = await buildV010Singles({
    name: 'four inputs only',
    list() { throw new Error('the builder must not list the reference'); },
    read(path) {
      reads.push(path);
      const bytes = allowed.get(path);
      if(!bytes) throw new Error(`unexpected reference read: ${path}`);
      return bytes.slice();
    },
  }, loader);

  expect(reads.sort()).toEqual(inputs.toSorted());
  expect(result.files).toHaveLength(25);
  const expected = published.list().filter(path => inputs.includes(path) ||
    path.startsWith('bip340-rdfc-2025/') || path.startsWith('bip340-jcs-2025/'));
  expect(result.files.map(f => f.path).sort()).toEqual(expected);
  expect(result.files.filter(f => f.cls === 'input').map(f => f.path).sort()).toEqual(inputs.toSorted());
  expect(result.files.filter(f => f.cls === 'generated')).toHaveLength(21);
  for(const file of result.files) expect(file.bytes).toEqual(published.read(file.path));
  expect(result.checks.map(c => [c.id, c.ok])).toEqual([
    ['K-PUBLIC:keyPair', true],
    ['V-SINGLE:bip340-rdfc-2025', true],
    ['V-SINGLE:bip340-jcs-2025', true],
  ]);
  expect(result.knownDefects).toEqual([]);
  expect(result.referenceSignatures).toEqual([]);
});
