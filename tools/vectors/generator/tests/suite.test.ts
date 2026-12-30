import { expect, test } from 'bun:test';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import jcs from '../../../../TestVectors/bip340-jcs-2025/signedJCS.json';
import rdfc from '../../../../TestVectors/bip340-rdfc-2025/signedDataInt.json';
import keyPair from '../../../../TestVectors/keyPair.json';
import unsigned from '../../../../TestVectors/unsigned.json';
import { pinnedDocumentLoader } from '../src/contexts.ts';
import { didKeyVerificationMethod, keyPairFromSecret, multibaseDecode, multibaseEncode, retrievePublicKeyBytes } from '../src/keys.ts';
import { bip340Signer, CONTEXT_CHECK, createProof, verifyProof } from '../src/suite.ts';
import { type Json, unhex } from '../src/util.ts';

const loader = pinnedDocumentLoader(resolve(import.meta.dir, '../../contexts'));
const vectors = resolve(import.meta.dir, '../../../../TestVectors');
const failed = { verified: false, verifiedDocument: null };

for(const [suite, suffix, signed] of [['jcs', 'JCS', jcs], ['rdfc', 'DataInt', rdfc]] as const) {
  const fixture = (name: string, ext = 'txt') =>
    readFileSync(resolve(vectors, signed.proof.cryptosuite, `${name}${suffix}.${ext}`), 'utf8');
  const proofBytes = unhex(fixture('sigHex').trim());
  const verifyWith = (changes: Json) => verifyProof({ ...signed, proof: { ...signed.proof, ...changes } }, loader);

  test(`${suite}: the published document and intermediate values`, async () => {
    expect(await verifyProof(signed, loader)).toEqual({
      verified: true, verifiedDocument: unsigned,
      trace: {
        proofBytes, transformedDocument: fixture('canonDoc'), canonicalProofConfig: fixture('proofCanon'),
        proofConfig: JSON.parse(fixture('proofConfig', 'json')), proofConfigHash: unhex(fixture('proofHash').trim()),
        transformedDocumentHash: unhex(fixture('docHash').trim()), hashData: unhex(fixture('combinedHash').trim()),
        m: unhex(fixture('finalHash').trim()),
      },
    });
  });

  test(`${suite}: errors identify the failed step`, async () => {
    const unsupported = await verifyWith({ cryptosuite: 'unknown' });
    expect(unsupported).toMatchObject({ ...failed, error: expect.stringMatching(/^PROOF_VERIFICATION_ERROR:/) });
    expect(unsupported.trace).toEqual({});

    const type = await verifyWith({ type: 'Other' });
    expect(type).toMatchObject({ ...failed, error: expect.stringMatching(/^PROOF_TRANSFORMATION_ERROR:/) });
    expect(type.trace).toEqual({ proofBytes });

    const date = await verifyWith({ created: '2025-02-30T00:00:00Z' });
    expect(date).toMatchObject({ ...failed, error: expect.stringMatching(/^INVALID_PROOF_DATETIME:/) });
    expect(date.trace).toEqual({ proofBytes, transformedDocument: fixture('canonDoc') });
  });

  test(`${suite}: a bad proof encoding is a decoding error`, async () => {
    const document = JSON.parse(readFileSync(resolve(vectors, `negative/proofValueBase64url.${suite}.json`), 'utf8'));
    const result = await verifyProof(document, loader);
    expect(result).toMatchObject({ ...failed, error: expect.stringMatching(/^PROOF_VERIFICATION_ERROR:/) });
    expect(result.trace).toEqual({});
  });

  test(`${suite}: a changed document or signature fails without error text`, async () => {
    const changed = proofBytes.slice();
    changed[63] ^= 1;
    const results = [await verifyProof({ ...signed, name: 'Changed' }, loader)];
    for(const bytes of [changed, proofBytes.slice(0, 63), Uint8Array.of(...proofBytes, 0)]) {
      results.push(await verifyWith({ proofValue: multibaseEncode(bytes) }));
    }
    for(const result of results) {
      expect(result).toMatchObject(failed);
      expect(result.error).toBeUndefined();
    }
  });

  test(`${suite}: malformed public keys give a method error`, async () => {
    const raw = multibaseDecode(keyPair.publicKeyMultibase);
    const badPrefix = raw.slice();
    badPrefix[2] = 4;
    const invalidPoint = raw.slice();
    invalidPoint.fill(0xff, 3); // Keep the headers; the remaining bytes are not a field element.
    for(const key of ['uAAA', 'z0O', multibaseEncode(badPrefix), multibaseEncode(invalidPoint)]) {
      const result = await verifyWith({ verificationMethod: didKeyVerificationMethod(key) });
      expect(result).toMatchObject({ ...failed, error: expect.stringMatching(/^INVALID_VERIFICATION_METHOD:/) });
    }
  });
}

test('did:key accepts both compressed key parities', () => {
  const raw = multibaseDecode(keyPair.publicKeyMultibase);
  for(const prefix of [2, 3]) {
    raw[2] = prefix;
    expect(retrievePublicKeyBytes(didKeyVerificationMethod(multibaseEncode(raw)))).toEqual(raw.subarray(2));
  }
});

test('did:key requires a string and a matching fragment', () => {
  const method = jcs.proof.verificationMethod;
  for(const invalid of [[method], { toString: null }, `${method}A`]) {
    expect(() => retrievePublicKeyBytes(invalid)).toThrow(/^INVALID_VERIFICATION_METHOD:/);
  }
});

test('jcs: only an ordered context prefix is verified and returned', async () => {
  const context = unsigned['@context'];
  const extended = { ...jcs, '@context': [...context, 'https://example.com/'] };
  const result = await verifyProof(extended, loader);
  expect(result.verified).toBe(true);
  expect(result.verifiedDocument).toEqual(unsigned);
  for(const changed of [context.toReversed(), context.slice(1), undefined]) {
    expect(await verifyProof({ ...jcs, '@context': changed }, loader)).toMatchObject({ ...failed, error: CONTEXT_CHECK });
  }
});

test('jcs: a scalar context or an equivalent inline context starts the document context', async () => {
  const { secretKey, verificationMethod } = keyPairFromSecret(keyPair.privateKeyMultibase);
  const signer = bip340Signer(new Map([[verificationMethod, secretKey]]), new Uint8Array(32));
  const options = { type: 'DataIntegrityProof', cryptosuite: 'bip340-jcs-2025', proofPurpose: 'assertionMethod', verificationMethod };
  const url = unsigned['@context'][0];
  const a = 'https://example.org/a', b = 'https://example.org/b';
  for(const [original, equivalent] of [[url, url], [{ a, b }, { b, a }]] as const) {
    const document = { '@context': original, name: 'Example' };
    const { proof } = await createProof(document, options, signer, loader);
    const result = await verifyProof({ ...document, '@context': [equivalent, 'https://example.org/extra'], proof }, loader);
    expect(result.verified).toBe(true);
    expect(result.verifiedDocument).toEqual(document);
  }
});
