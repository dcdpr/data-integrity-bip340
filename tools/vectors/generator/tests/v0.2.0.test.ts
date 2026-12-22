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
import { buildV020, signUnchecked } from '../src/sets/v0.2.0.ts';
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

test('the rejected single proofs fail at the stated steps', async () => {
  const { files, checks } = await buildV020(loader);
  const decoder = new TextDecoder('utf-8', { fatal: true });
  const json = (path: string) => {
    const file = files.find(f => f.path === path);
    if(!file) throw new Error(`missing file: ${path}`);
    return JSON.parse(decoder.decode(file.bytes));
  };
  const manifest = json('manifest.json');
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
