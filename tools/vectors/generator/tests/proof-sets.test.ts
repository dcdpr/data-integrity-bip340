import { expect, test } from 'bun:test';
import signed from '../../../../TestVectors/bip340-jcs-2025/signedJCS.json';
import { inputDocumentOf, verifyProofs } from '../src/proof-sets.ts';

test('select matching proofs once, in document order', () => {
  const all = [{ id: 'urn:a' }, { id: 'urn:b' }, { id: 'urn:c' }];
  const doc = { proof: all };
  const input = inputDocumentOf(doc, all, { previousProof: ['urn:c', 'urn:a', 'urn:c'] });
  expect(input.proof).toEqual([all[0], all[2]]);
  input.proof[0].id = 'urn:changed';
  expect(all[0].id).toBe('urn:a');
  expect(inputDocumentOf(doc, all, {})).toEqual({});
  expect(inputDocumentOf(doc, all, { previousProof: [] })).toEqual({ proof: [] });
});

test('a missing predecessor reports the error for the current operation', async () => {
  const previousProof = 'urn:missing';
  expect(() => inputDocumentOf(signed, [signed.proof], { previousProof }))
    .toThrow(/PROOF_GENERATION_ERROR: previousProof names no proof: urn:missing/);
  const doc = { ...signed, proof: [{ ...signed.proof, previousProof }, signed.proof] };
  const result = await verifyProofs(doc, () => { throw new Error('JCS needs no document loader'); });
  expect(result.verified).toBe(false);
  expect(result.results.map(r => r.verified)).toEqual([false, true]);
  expect(result.results[0].error).toBe('PROOF_VERIFICATION_ERROR: previousProof names no proof: urn:missing');
});

test('previousProof references must be strings', () => {
  const all = [{ id: 1 }];
  for(const previousProof of [1, [1]]) {
    expect(() => inputDocumentOf({}, all, { previousProof })).toThrow(/PROOF_GENERATION_ERROR/);
  }
});
