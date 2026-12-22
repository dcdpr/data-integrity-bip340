import { expect, test } from 'bun:test';
import { resolve } from 'node:path';
import { pinnedDocumentLoader } from '../src/contexts.ts';
import { directoryReference } from '../src/fileset.ts';
import { multibaseDecode, multibaseEncode } from '../src/keys.ts';
import { buildV010 } from '../src/sets/v0.1.0.ts';
import { utf8 } from '../src/util.ts';

test('a parity mismatch in the single-proof key pair is not a known defect', async () => {
  const reference = directoryReference(resolve(import.meta.dir, '../../../../TestVectors'));
  const loader = pinnedDocumentLoader(resolve(import.meta.dir, '../../contexts'));
  const result = await buildV010({
    ...reference,
    read(path) {
      const bytes = reference.read(path);
      if(path !== 'keyPair.json') return bytes;
      const pair = JSON.parse(new TextDecoder().decode(bytes));
      const publicKey = multibaseDecode(pair.publicKeyMultibase);
      // The compressed key starts after the two-byte Multicodec header.
      expect(publicKey[2]).toBe(0x02);
      publicKey[2] = 0x03;
      pair.publicKeyMultibase = multibaseEncode(publicKey);
      return utf8(JSON.stringify(pair));
    },
  }, loader);
  expect(result.checks.find(c => c.id === 'K-PUBLIC:keyPair')?.ok).toBe(false);
  expect(result.knownDefects.some(d => d.id === 'K-PARITY:keyPair')).toBe(false);
});
