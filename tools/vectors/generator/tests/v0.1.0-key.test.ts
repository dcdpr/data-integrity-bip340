import { expect, test } from 'bun:test';
import { resolve } from 'node:path';
import pairs from '../../../../TestVectors/proof-set-chain/multiKeyPairs.json';
import { pinnedDocumentLoader } from '../src/contexts.ts';
import { directoryReference } from '../src/fileset.ts';
import { didKeyVerificationMethod, keyPairFromSecret, multibaseDecode, multibaseEncode } from '../src/keys.ts';
import { buildV010, checkV010Key } from '../src/sets/v0.1.0.ts';
import { utf8 } from '../src/util.ts';

const reference = directoryReference(resolve(import.meta.dir, '../../../../TestVectors'));
const loader = pinnedDocumentLoader(resolve(import.meta.dir, '../../contexts'));

test('only the three documented key pairs have a known parity defect', () => {
  for(const name of ['keyPair1', 'keyPair3', 'keyPair4'] as const) {
    const pair = pairs[name];
    const result = checkV010Key(name, pair);
    expect(result.verificationMethod).toBe(didKeyVerificationMethod(pair.publicKeyMultibase));
    expect(result.check.ok).toBe(true);
    expect(result.defect?.id).toBe(`K-PARITY:${name}`);
  }
  expect(checkV010Key('keyPair2', pairs.keyPair2)).toMatchObject({ check: { ok: true }, defect: undefined });
});

test('swapped pairs, a different X coordinate and a corrected prefix are not known defects', () => {
  const { keyPair1, keyPair3 } = pairs;
  const corrected = keyPairFromSecret(keyPair1.privateKeyMultibase).publicKeyMultibase;
  for(const result of [
    checkV010Key('keyPair', keyPair1),
    checkV010Key('keyPair1', keyPair3),
    checkV010Key('keyPair3', keyPair1),
    checkV010Key('keyPair1', { ...keyPair1, publicKeyMultibase: keyPair3.publicKeyMultibase }),
    checkV010Key('keyPair1', { ...keyPair1, publicKeyMultibase: corrected }),
  ]) {
    expect(result.check.ok).toBe(false);
    expect(result.defect).toBeUndefined();
  }
});

test('the public Multikey must be a string before forming the verification method', () => {
  const pair = { ...pairs.keyPair1, publicKeyMultibase: [pairs.keyPair1.publicKeyMultibase] };
  expect(() => checkV010Key('keyPair1', pair)).toThrow('keyPair1.publicKeyMultibase must be a string');
});

test('a parity mismatch in the single-proof key pair is not a known defect', async () => {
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
