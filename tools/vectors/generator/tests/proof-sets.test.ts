import { expect, test } from 'bun:test';
import { resolve } from 'node:path';
import signed from '../../../../TestVectors/bip340-rdfc-2025/signedDataInt.json';
import keyPair from '../../../../TestVectors/keyPair.json';
import unsigned from '../../../../TestVectors/unsigned.json';
import set1 from '../../../../TestVectors/proof-set-chain/signedProofSet1.json';
import set2 from '../../../../TestVectors/proof-set-chain/signedProofSet2.json';
import chain1 from '../../../../TestVectors/proof-set-chain/signedProofChain1.json';
import chain2 from '../../../../TestVectors/proof-set-chain/signedProofChain2.json';
import temp1 from '../../../../TestVectors/proof-set-chain/proofChainTempDoc1.json';
import temp2 from '../../../../TestVectors/proof-set-chain/proofChainTempDoc2.json';
import { pinnedDocumentLoader } from '../src/contexts.ts';
import { keyPairFromSecret } from '../src/keys.ts';
import { addProof, inputDocumentOf, verifyProofs } from '../src/proof-sets.ts';
import { bip340Signer } from '../src/suite.ts';
import type { Json } from '../src/util.ts';

const loader = pinnedDocumentLoader(resolve(import.meta.dir, '../../contexts'));
const { verificationMethod, secretKey } = keyPairFromSecret(keyPair.privateKeyMultibase);
const signer = bip340Signer(new Map([[verificationMethod, secretKey]]), new Uint8Array(32));
const options = { type: 'DataIntegrityProof', cryptosuite: 'bip340-jcs-2025', verificationMethod, proofPurpose: 'assertionMethod' };

test('select matching proofs once, in document order', () => {
  const all = [{ id: 'urn:a' }, { id: 'urn:b' }, { id: 'urn:c' }];
  const doc = { proof: all };
  const input = inputDocumentOf(doc, all, { previousProof: ['urn:c', 'urn:a', 'urn:c'] });
  expect(input.proof).toEqual([all[0], all[2]]);
  input.proof[0].id = 'urn:changed';
  expect(all[0].id).toBe('urn:a');
  expect(inputDocumentOf(doc, all, {})).toEqual({ proof: [] });
  expect(inputDocumentOf(doc, all, { previousProof: [] })).toEqual({ proof: [] });
});

test('a missing predecessor reports the error for the current operation', async () => {
  const previousProof = 'urn:missing';
  expect(() => inputDocumentOf(signed, [signed.proof], { previousProof }))
    .toThrow(/PROOF_GENERATION_ERROR: previousProof names no proof: urn:missing/);
  const doc = { ...signed, proof: [{ ...signed.proof, previousProof }, signed.proof] };
  const result = await verifyProofs(doc, loader);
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

test('the four published documents verify with the published chain inputs', async () => {
  for(const [i, doc] of [set1, set2, chain1, chain2].entries()) {
    const result = await verifyProofs(doc, loader);
    expect(result.verified).toBe(true);
    expect(result.results.map(r => r.verified)).toEqual(Array(i + 1).fill(true));
  }
  expect(inputDocumentOf(chain1, chain1.proof, chain1.proof[2])).toEqual(temp1);
  expect(inputDocumentOf(chain2, chain2.proof, chain2.proof[3])).toEqual(temp2);
});

test('the last signature still checks out when an earlier change breaks the chain', async () => {
  const doc = structuredClone(chain2);
  doc.proof[1].created = '2025-01-01T00:00:01Z';
  const result = await verifyProofs(doc, loader);
  expect(result.verified).toBe(false);
  expect(result.checks.map(r => r.verified)).toEqual([true, false, false, true]);
  expect(result.results.map(r => r.verified)).toEqual([true, false, false, false]);
  expect(result.results[3].verifiedDocument).toBeNull();
});

for(const cryptosuite of ['bip340-jcs-2025', 'bip340-rdfc-2025']) {
  const add = (doc: Json, extra: Json) => addProof(doc, { ...options, cryptosuite, ...extra }, signer, loader);
  const newSet = { ...unsigned, proof: [] };

  test(`${cryptosuite}: a proof ID is optional but must be a URL when supplied`, async () => {
    const { proof } = await add(newSet, {});
    for(const id of [17, null, ['urn:a'], '', '#relative']) {
      await expect(add(unsigned, { id })).rejects.toThrow('PROOF_GENERATION_ERROR: id must be an absolute URL string');
      const document = { ...unsigned, proof: [{ ...proof, id }, proof] };
      const result = await verifyProofs(document, loader);
      expect(result.verified).toBe(false);
      expect(result.results[0]).toMatchObject({
        verified: false, verifiedDocument: null, error: 'PROOF_VERIFICATION_ERROR: id must be an absolute URL string',
      });
      expect(result.results[1].verified).toBe(true);
    }
  });

  test(`${cryptosuite}: add independent proofs, then bind both in document order`, async () => {
    const a = await add(newSet, { id: 'urn:a' });
    const b = await add(a.securedDocument, { id: 'urn:b' });
    const c = await add(b.securedDocument, { id: 'urn:c', previousProof: ['urn:b', 'urn:a', 'urn:b'] });
    expect(a.securedDocument.proof).toEqual([a.proof]);
    expect(a.inputDocument).toEqual(newSet);
    expect(b.inputDocument).toEqual(newSet);
    expect(b.securedDocument.proof).toEqual([a.proof, b.proof]);
    expect(c.inputDocument).toEqual(b.securedDocument);
    expect(c.securedDocument.proof).toEqual([a.proof, b.proof, c.proof]);
    expect((await verifyProofs(c.securedDocument, loader)).verified).toBe(true);
    const explicit = await add(a.securedDocument, { previousProof: [] });
    expect(explicit.inputDocument).toEqual(newSet);
    expect((await verifyProofs(explicit.securedDocument, loader)).verified).toBe(true);
  });

  // Add Proof signs the document without `proof`. In a list, Verify Proof Sets and Chains uses `proof: []`.
  test(`${cryptosuite}: a second proof changes the input of a proof from Add Proof`, async () => {
    const a = await add(unsigned, { id: 'urn:a' });
    expect(a.inputDocument).toEqual(unsigned);
    expect(a.securedDocument.proof).toEqual(a.proof);
    expect((await verifyProofs(a.securedDocument, loader)).verified).toBe(true);
    const b = await add(a.securedDocument, {});
    const result = await verifyProofs(b.securedDocument, loader);
    expect(result.checks.map(r => r.verified)).toEqual([cryptosuite === 'bip340-rdfc-2025', true]);
  });

  test(`${cryptosuite}: previousProof does not turn a single proof into a list`, async () => {
    const a = await add(unsigned, { previousProof: [] });
    expect(a.inputDocument).toEqual(unsigned);
    expect(a.securedDocument.proof).toEqual(a.proof);
    const single = await verifyProofs(a.securedDocument, loader);
    expect(single.verified).toBe(true);
    expect(single.checks[0].verifiedDocument).toEqual(unsigned);
    const previousProof = 'urn:missing';
    await expect(add(unsigned, { previousProof })).rejects.toThrow('PROOF_GENERATION_ERROR: previousProof names no proof');
    const doc = { ...unsigned, proof: { ...a.proof, previousProof } };
    const result = await verifyProofs(doc, loader);
    expect(result.checks[0].error).toBe('PROOF_VERIFICATION_ERROR: previousProof names no proof: urn:missing');
  });

  test(`${cryptosuite}: a missing ancestor fails its descendants, even in reverse order`, async () => {
    const a = await add(newSet, { id: 'urn:a' });
    const b = await add(a.securedDocument, { id: 'urn:b', previousProof: 'urn:a' });
    const c = await add(b.securedDocument, { id: 'urn:c', previousProof: 'urn:b' });
    const d = await add(c.securedDocument, { previousProof: 'urn:c' });
    const proof = [d.proof, c.proof, b.proof];
    expect((await verifyProofs({ ...unsigned, proof: [...proof, a.proof] }, loader)).verified).toBe(true);
    const result = await verifyProofs({ ...unsigned, proof }, loader);
    expect(result.verified).toBe(false);
    expect(result.checks.map(r => r.verified)).toEqual([true, true, false]);
    expect(result.results.map(r => r.verified)).toEqual([false, false, false]);
    expect(result.results[0].verifiedDocument).toBeNull();
    expect(result.results[0].error).toMatch(/^PROOF_VERIFICATION_ERROR:/);
    expect(result.results[0].trace).toEqual(result.checks[0].trace);
  });
}

test('verification isolates a cycle, a self-reference and a proof that depends on the cycle', async () => {
  const link = (id: string, previousProof: string) => ({ ...signed.proof, id, previousProof });
  const proof = [link('urn:a', 'urn:b'), link('urn:b', 'urn:a'), link('urn:c', 'urn:b'), link('urn:d', 'urn:d'), signed.proof];
  const result = await verifyProofs({ ...unsigned, proof }, loader);
  expect(result.verified).toBe(false);
  expect(result.results.map(r => r.verified)).toEqual([false, false, false, false, true]);
  for(const r of result.results.slice(0, 4)) expect(r.error).toMatch(/^PROOF_VERIFICATION_ERROR: cyclic/);
});

for(const field of ['type', 'verificationMethod', 'proofPurpose']) {
  test(`require ${field} when adding and verifying a proof`, async () => {
    const partial: Json = { ...options };
    delete partial[field];
    await expect(addProof(signed, partial, signer, loader)).rejects.toThrow(`PROOF_GENERATION_ERROR: ${field}`);
    const incomplete: Json = { ...signed.proof };
    delete incomplete[field];
    const result = await verifyProofs({ ...signed, proof: [incomplete, signed.proof] }, loader);
    expect(result.verified).toBe(false);
    expect(result.results[0].error).toContain(`PROOF_VERIFICATION_ERROR: ${field}`);
    expect(result.results[1].verified).toBe(true);
  });
}

test('reject missing and non-string references without skipping independent proofs', async () => {
  const a = await addProof({ ...unsigned, proof: [] }, { ...options, id: 'urn:a' }, signer, loader);
  for(const previousProof of [['urn:a', 'urn:missing'], ['urn:a', 1], 1, null, {}]) {
    await expect(addProof(a.securedDocument, { ...options, previousProof }, signer, loader)).rejects.toThrow(/PROOF_GENERATION_ERROR:/);
    const result = await verifyProofs({ ...unsigned, proof: [{ ...signed.proof, previousProof }, a.proof] }, loader);
    expect(result.results.map(r => r.verified)).toEqual([false, true]);
    expect(result.results[0].error).toMatch(/^PROOF_VERIFICATION_ERROR:/);
  }
});

test('reject a reused proof ID and ambiguous references, not repeated references', async () => {
  const a = await addProof(unsigned, { ...options, id: 'urn:a' }, signer, loader);
  const b = await addProof(unsigned, { ...options, id: 'urn:a', created: '2026-01-01T00:00:00Z' }, signer, loader);
  await expect(addProof(a.securedDocument, { ...options, id: 'urn:a' }, signer, loader)).rejects.toThrow(/PROOF_GENERATION_ERROR: duplicate/);
  const doc = { ...unsigned, proof: [a.proof, b.proof] };
  for(const previousProof of ['urn:a', ['urn:a']]) {
    await expect(addProof(doc, { ...options, previousProof }, signer, loader)).rejects.toThrow(/PROOF_GENERATION_ERROR: previousProof names multiple/);
    const result = await verifyProofs({ ...doc, proof: [...doc.proof, { ...signed.proof, previousProof }, signed.proof] }, loader);
    expect(result.verified).toBe(false);
    expect(result.results.map(r => r.verified)).toEqual([false, false, false, true]);
    expect(result.results[2].error).toMatch(/^PROOF_VERIFICATION_ERROR: previousProof names multiple/);
  }
});

test('addition and verification use snapshots taken before the first await', async () => {
  const document = structuredClone(signed);
  const adding = addProof(document, options, signer, loader);
  document.name = 'Changed';
  const { securedDocument } = await adding;
  expect(securedDocument.name).toBe(signed.name);
  const verifying = verifyProofs(securedDocument, loader);
  securedDocument.name = 'Changed';
  expect((await verifying).verified).toBe(true);
});

test('an absent or empty proof list cannot verify', async () => {
  for(const doc of [unsigned, { ...unsigned, proof: [] }]) {
    expect((await verifyProofs(doc, loader)).verified).toBe(false);
  }
});
