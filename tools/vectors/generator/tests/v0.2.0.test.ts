import { expect, test } from 'bun:test';
import { schnorr } from '@noble/curves/secp256k1.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { base64urlnopad } from '@scure/base';
import { resolve } from 'node:path';
import pair from '../../../../TestVectors/keyPair.json';
import unsigned from '../../../../TestVectors/unsigned.json';
import { pinnedDocumentLoader } from '../src/contexts.ts';
import { didKeyVerificationMethod, keyPairFromSecret, multibaseDecode, multibaseEncode } from '../src/keys.ts';
import { JCS, PURPOSE, RDFC, TYPE } from '../src/sets/common.ts';
import { buildV020, signUnchecked, verifyEarlierJcs } from '../src/sets/v0.2.0.ts';
import { PARAMETERS, bip340Signer, canonical, createProof, verifyProof } from '../src/suite.ts';
import { type Json, concat, unhex, utf8 } from '../src/util.ts';

const loader = pinnedDocumentLoader(resolve(import.meta.dir, '../../contexts'));

// Some rejected cases are useful only if their signature is correct. For valid options, the signer of these
// cases must give the same proof as Create Proof.
test.each([RDFC, JCS])('%s: signUnchecked and Create Proof give the same proof', async cryptosuite => {
  const { secretKey, verificationMethod } = keyPairFromSecret(pair.privateKeyMultibase);
  const auxRand = new Uint8Array(32);
  const options = { type: TYPE, cryptosuite, created: '2025-01-01T00:00:00Z', verificationMethod, proofPurpose: PURPOSE };
  const signer = bip340Signer(new Map([[verificationMethod, secretKey]]), auxRand);
  const { proof } = await createProof(unsigned, options, signer, loader);
  expect(await signUnchecked(unsigned, options, secretKey, auxRand, loader)).toEqual(proof);
  if(cryptosuite === JCS) {
    const { '@context': context, ...doc } = unsigned;
    const withContext = { ...options, '@context': context };
    const expected = await createProof(doc, withContext, signer, loader);
    expect(await signUnchecked(doc, withContext, secretKey, auxRand, loader)).toEqual(expected.proof);
  }
});

test.each([RDFC, JCS])('%s: reject the wrong Multikey header even with valid key data', async cryptosuite => {
  const { secretKey, publicKeyMultibase } = keyPairFromSecret(pair.privateKeyMultibase);
  const raw = multibaseDecode(publicKeyMultibase);
  raw[0] ^= 1; // Change the multicodec, not the 33-byte compressed key.
  const verificationMethod = didKeyVerificationMethod(multibaseEncode(raw));
  const options = { type: TYPE, cryptosuite, verificationMethod, proofPurpose: PURPOSE };
  const proof = await signUnchecked(unsigned, options, secretKey, new Uint8Array(32), loader);
  const result = await verifyProof({ ...unsigned, proof }, loader);
  expect(result.verified).toBe(false);
  expect(result.error).toMatch(/^INVALID_VERIFICATION_METHOD:/);
});

// Hash the exact configuration supplied by the test, without adding a document context.
async function jcsMessage(options: Json, document: Json) {
  const hash = async (value: Json) => sha256(utf8(await canonical(value, 'jcs', loader)));
  return sha256(concat(await hash(options), await hash(document)));
}

test('v0.1.0 JCS checks the identifiers and hashes the options as received', async () => {
  const { secretKey, verificationMethod } = keyPairFromSecret(pair.privateKeyMultibase);
  const options = { type: TYPE, cryptosuite: JCS, verificationMethod, proofPurpose: PURPOSE };
  // Sign without a proof context, the converse of jcs-proof-context-removed. Sign each variant separately.
  const signed = async (fields: Json) => {
    const m = await jcsMessage(fields, unsigned);
    const proofValue = multibaseEncode(schnorr.sign(m, secretKey, new Uint8Array(32)));
    return { ...unsigned, proof: { ...fields, proofValue } };
  };
  const document = await signed(options);
  expect(verifyEarlierJcs(document)).toBe(true);
  expect((await verifyProof(document, loader)).verified).toBe(false);
  expect(verifyEarlierJcs(await signed({ ...options, type: 'Other' }))).toBe(false);
  expect(verifyEarlierJcs(await signed({ ...options, cryptosuite: RDFC }))).toBe(false);
});

let built: ReturnType<typeof buildV020>;
async function readSet() {
  built ??= buildV020(loader);
  const { files, checks } = await built;
  const decoder = new TextDecoder('utf-8', { fatal: true });
  const json = (path: string) => {
    const file = files.find(f => f.path === path);
    if(!file) throw new Error(`missing file: ${path}`);
    return JSON.parse(decoder.decode(file.bytes));
  };
  return { json, checks, manifest: json('manifest.json') };
}

test('only jcs-proof-context-removed has a different result under the earlier text', async () => {
  const { json, checks, manifest } = await readSet();
  const singles = manifest.cases.filter((c: Json) => c.cryptosuite === JCS && !Array.isArray(json(c.secured).proof));
  expect(checks.filter(c => c.id.startsWith('V-EARLIER:') && c.ok).map(c => c.id))
    .toEqual(singles.map((c: Json) => `V-EARLIER:${c.id}`));
  const marked = manifest.cases.filter((c: Json) => 'verifiedEarlierText' in c);
  expect(marked).toHaveLength(1);
  expect(marked[0]).toMatchObject({ id: 'jcs-proof-context-removed', verified: true, verifiedEarlierText: false });
}, 60_000);

test('context cases change only the stated values and return the verified context', async () => {
  const { json, checks, manifest } = await readSet();
  const { '@context': context, ...bare } = unsigned;
  for(const [tag, suite] of Object.entries({ rdfc: RDFC, jcs: JCS })) {
    const entry = (name: string) => manifest.cases.find((c: Json) => c.id === `${tag}-${name}`);
    const secured = (name: string, verified = true) => {
      const c = entry(name);
      expect(c, name).toMatchObject({ cryptosuite: suite, verified });
      if(!verified) {
        expect(c.error.step).toStartWith('Verify Proof, step 5:');
        expect(checks.find(check => check.id === `V-STEP:${c.id}`)?.ok).toBe(true);
      }
      return json(c.secured);
    };
    const created = (name: string, doc: Json, expectedContext: Json, verified = true) => {
      const { create } = entry(name);
      const options = json(create.options);
      const trace = json(create.trace);
      expect(json(create.document)).toEqual(doc);
      expect(options['@context']).toEqual(expectedContext);
      expect(trace.proofConfig).toEqual(options);
      if(suite === JCS) expect(json(create.canonicalProofConfig)).toEqual(options);
      const result = secured(name, verified);
      expect(result).toEqual({ ...doc, proof: { ...options, proofValue: trace.proofValue } });
      return result;
    };
    const base = secured('even-key');
    const minimal = secured('minimal');
    const explicit = created('options-with-context', unsigned, context);
    if(suite === JCS) {
      created('no-context', bare, undefined);
      // The prefix check rejects this proof before signature verification. The signer must still
      // cover the context from the options and leave the document without one.
      const rejected = created('no-context-options-with-context', bare, context, false);
      const { proofValue, ...options } = rejected.proof;
      const key = json(manifest.keys).keys.key1;
      expect(options.verificationMethod).toBe(key.verificationMethod);
      const m = await jcsMessage(options, bare);
      expect(schnorr.verify(multibaseDecode(proofValue), m, unhex(key.publicKey).subarray(1))).toBe(true);

      const { '@context': _, ...proof } = base.proof;
      expect(secured('proof-context-removed')).toEqual({ ...unsigned, proof });
      expect(secured('proof-context-extended', false)).toEqual({ ...minimal, proof: { ...minimal.proof, '@context': context } });
    }
    expect(secured('proof-context-order', suite === RDFC)).toEqual({
      ...explicit, proof: { ...explicit.proof, '@context': context.toReversed() },
    });
    expect(secured('document-context-order', suite === RDFC)).toEqual({ ...base, '@context': context.toReversed() });
    const extended = secured('document-context-extended');
    expect(extended).toEqual({ ...minimal, '@context': context });
    const { verifiedDocument } = await verifyProof(extended, loader);
    expect(verifiedDocument['@context']).toEqual(suite === JCS ? minimal['@context'] : context);
    const reordered = secured('member-order');
    expect(reordered).toEqual(base);
    expect(Object.keys(reordered)).toEqual(Object.keys(base).toReversed());
    expect(Object.keys(reordered.proof)).toEqual(Object.keys(base.proof).toReversed());
  }
}, 60_000);

test('the rejected single proofs fail at the stated steps', async () => {
  const { json, checks, manifest } = await readSet();
  const { keys } = json(manifest.keys);
  const key = unhex(keys.key1.publicKey).subarray(1);
  for(const [tag, suite] of Object.entries({ rdfc: RDFC, jcs: JCS })) {
    const signature = 'Verification Function, step 3';
    const steps = {
      'document-changed': signature,
      'undefined-member': suite === RDFC ? 'Verify Proof, step 6 (Transformation)' : signature,
      'proof-option-changed': signature,
      'created-invalid': 'Verify Proof, step 7 (Proof Configuration, step 3)',
      'verification-method-changed': signature,
      'public-key-first-byte': 'Verify Proof, step 9',
      'wrong-secret-key': signature,
      'cryptosuite-changed': signature,
      'signature-changed': signature,
      'signature-63-bytes': signature,
      'signature-65-bytes': signature,
      'proof-value-base64url': 'Verify Proof, step 4',
    };
    const entry = (name: string) => manifest.cases.find((c: Json) => c.id === `${tag}-${name}`);
    const base = json(entry('even-key').secured);
    const signatureBytes = multibaseDecode(base.proof.proofValue);
    for(const [name, step] of Object.entries(steps)) {
      const c = entry(name);
      expect(c, name).toMatchObject({ cryptosuite: suite, verified: false });
      expect(c.error.step.split(':')[0]).toBe(step);
      expect(checks.find(check => check.id === `V-STEP:${c.id}`)?.ok).toBe(true);
      const secured = json(c.secured);
      expect((await verifyProof(secured, loader)).verified, c.id).toBe(false);
      const { proof, ...doc } = secured;
      const { proofValue, ...options } = proof;
      if(name === 'proof-value-base64url') expect(proofValue).toBe('u' + base64urlnopad.encode(signatureBytes));
      if(name === 'signature-63-bytes') expect(multibaseDecode(proofValue)).toEqual(signatureBytes.slice(0, 63));
      if(name === 'signature-65-bytes') expect(multibaseDecode(proofValue)).toEqual(concat(signatureBytes, Uint8Array.of(0)));
      if(name === 'undefined-member') {
        const minimal = json(entry('minimal').secured);
        expect(secured).toEqual({ ...minimal, nickname: 'Not signed' });
        if(suite === RDFC) {
          // Dropping an undefined proof option must also fail, but only after Transformation.
          const altered = { ...minimal, proof: { ...minimal.proof, nickname: 'Not signed' } };
          const result = await verifyProof(altered, loader);
          expect(result.error).toMatch(/^Safe mode validation error/);
          expect(result.trace.transformedDocument).toBeDefined();
        }
      }
      if(name !== 'created-invalid' && name !== 'public-key-first-byte') continue;

      // The verifier stops before BIP340. Check the signature over the actual invalid options separately.
      if(name === 'created-invalid') {
        expect(options.created).toBe('2025-02-30T00:00:00Z');
        expect(options.verificationMethod).toBe(keys.key1.verificationMethod);
      } else {
        const raw = multibaseDecode(keys.key1.publicKeyMultibase);
        raw[2] = 0x04;
        expect(options.verificationMethod).toBe(didKeyVerificationMethod(multibaseEncode(raw)));
      }
      const hash = async (value: Json) => sha256(utf8(await canonical(value, PARAMETERS[suite].canonScheme, loader)));
      const config = { ...options, '@context': doc['@context'] };
      const m = sha256(concat(await hash(config), await hash(doc)));
      expect(schnorr.verify(multibaseDecode(proofValue), m, key), c.id).toBe(true);
    }
  }
}, 60_000);
