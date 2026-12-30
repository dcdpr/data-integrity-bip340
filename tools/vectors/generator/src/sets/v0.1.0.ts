/**
 * Rebuild the 40 files of `v0.1.0` in memory. The two single proofs have a recorded
 * `aux_rand`. For the proof set and chain, reuse the four published signatures and
 * verify each one against its reconstructed input.
 */
import type { DocumentLoader } from '../contexts.ts';
import { type FileClass, type Reference, type SetFile, jsonText } from '../fileset.ts';
import { didKeyVerificationMethod, keyPairFromSecret, multibaseDecode, retrievePublicKeyBytes } from '../keys.ts';
import { addProof, verifyProofs } from '../proof-sets.ts';
import { type Signer, bip340Signer, createProof, verifyProof, verifyProofOf } from '../suite.ts';
import { type Bytes, type Json, equalBytes, hex, unhex, utf8 } from '../util.ts';
import { type Check, JCS, PURPOSE, RDFC, TYPE } from './common.ts';

export type ReferenceSignature = { label: string; verificationMethod: string; files: string[] };
export type KnownDefect = { id: string; detail: string };
export type BuiltSet = { files: SetFile[]; checks: Check[]; referenceSignatures: ReferenceSignature[]; knownDefects: KnownDefect[] };

// Exact derived keys recorded by K-PARITY in tools/vectors/known-failures.json.
// The exceptions apply only to these named proof-set and chain keys, never to the shared key.
const PARITY_DEFECT = new Map([
  ['keyPair1', '0358123958847417188a5c2123cd73ceea43ac6035a08ff904f552508ddbfa02ad'],
  ['keyPair3', '03c9bef4786f08f801dff75446c22253c0b798960fcaed02d3d628c70bb49b3c59'],
  ['keyPair4', '034ef0f0d63d1819fbf94f1521cb70c7d97f93619d7cc17f5c1362f02b14980d13'],
]);

/** Use the published Multikey for the method. Derive the public key only for comparison. */
export function checkV010Key(name: string, pair: Json) {
  if(typeof pair?.publicKeyMultibase !== 'string') throw new Error(`${name}.publicKeyMultibase must be a string`);
  const verificationMethod = didKeyVerificationMethod(pair.publicKeyMultibase);
  const published = retrievePublicKeyBytes(verificationMethod);
  const { secretKey, publicKey: derived } = keyPairFromSecret(pair.privateKeyMultibase);
  const expected = PARITY_DEFECT.get(name);
  const sameX = equalBytes(published.subarray(1), derived.subarray(1));
  const derivedHex = hex(derived);
  const known = expected === derivedHex && sameX && published[0] === 0x02 && derived[0] === 0x03;
  // A corrected defect also differs from the frozen reference.
  const check: Check = {
    id: `K-PUBLIC:${name}`,
    ok: expected === undefined ? sameX && published[0] === derived[0] : known,
    detail: `same X coordinate: ${sameX}; published ${hex(published)}, derived ${derivedHex}` +
      (expected !== undefined && !known ? `; expected derived key ${expected} and published prefix 02` : ''),
  };
  const defect = known ? { id: `K-PARITY:${name}`, detail: `published prefix 02 instead of 03 (${expected})` } : undefined;
  return { verificationMethod, secretKey, check, defect };
}

/** Build the 25 single-proof files using just the document, shared key pair and two aux_rand files. */
export async function buildV010Singles(reference: Reference, documentLoader: DocumentLoader): Promise<BuiltSet & { document: Json }> {
  const files: SetFile[] = [];
  const decoder = new TextDecoder('utf-8', { fatal: true });
  const input = (path: string, note: string): string => {
    const bytes = reference.read(path);
    files.push({ path, bytes, cls: 'input', note });
    return decoder.decode(bytes);
  };
  const out = (path: string, bytes: Bytes) => { files.push({ path, bytes, cls: 'generated' }); };

  const document: Json = JSON.parse(input('unsigned.json', 'the document'));
  const pair = JSON.parse(input('keyPair.json', 'the shared single-proof key pair'));
  const { verificationMethod, secretKey, check } = checkV010Key('keyPair', pair);
  const checks = [check];
  const secretKeys = new Map([[verificationMethod, secretKey]]);

  // Both proofs have a recorded aux_rand, so we can compute their signatures and all other outputs.
  for(const [suite, tag] of [[RDFC, 'DataInt'], [JCS, 'JCS']] as const) {
    const auxRand = unhex(input(`${suite}/randomAuxHex${tag}.txt`, `the aux_rand of the ${suite} proof`));
    const options = { type: TYPE, cryptosuite: suite, created: '2023-02-24T23:36:38Z', verificationMethod, proofPurpose: PURPOSE };
    const { proof, trace } = await createProof(document, options, bip340Signer(secretKeys, auxRand), documentLoader);
    const secured = { ...document, proof };
    out(`${suite}/proofConfig${tag}.json`, jsonText(trace.proofConfig));
    out(`${suite}/canonDoc${tag}.txt`, utf8(trace.transformedDocument));
    out(`${suite}/proofCanon${tag}.txt`, utf8(trace.canonicalProofConfig));
    out(`${suite}/docHash${tag}.txt`, utf8(hex(trace.transformedDocumentHash)));
    out(`${suite}/proofHash${tag}.txt`, utf8(hex(trace.proofConfigHash)));
    out(`${suite}/combinedHash${tag}.txt`, utf8(hex(trace.hashData)));
    if(suite === JCS) out(`${suite}/hashDataJCS.txt`, utf8(hex(trace.hashData)));
    out(`${suite}/finalHash${tag}.txt`, utf8(hex(trace.m)));
    out(`${suite}/sigHex${tag}.txt`, utf8(hex(trace.proofBytes)));
    out(`${suite}/sigBTC58${tag}.txt`, utf8(proof.proofValue));
    out(`${suite}/signed${tag}.json`, jsonText(secured));
    const v = await verifyProof(secured, documentLoader);
    checks.push({ ok: v.verified, id: `V-SINGLE:${suite}`, detail: `Verify Proof of the generated document gives ${v.verified}${v.error ? ` (${v.error})` : ''}` });
  }

  return { document, files, checks, referenceSignatures: [], knownDefects: [] };
}

/** A signer for the four signatures whose aux_rand was not recorded. */
const referenceSigner = (signature: Bytes): Signer => ({ sign: () => signature });

export async function buildV010(reference: Reference, documentLoader: DocumentLoader): Promise<BuiltSet> {
  const { document, files, checks, knownDefects } = await buildV010Singles(reference, documentLoader);
  const decoder = new TextDecoder('utf-8', { fatal: true });
  const text = (bytes: Bytes) => decoder.decode(bytes);
  const out = (path: string, bytes: Bytes, cls: FileClass = 'generated') => { files.push({ path, bytes, cls }); };
  const D = 'proof-set-chain';
  const path = `${D}/multiKeyPairs.json`;
  const bytes = reference.read(path);
  files.push({ path, bytes, cls: 'input', note: 'the four proof-set and chain key pairs' });
  const multi = JSON.parse(text(bytes));
  const secretKeys = new Map<string, Bytes>();
  const [k1, k2, k3, k4] = ['keyPair1', 'keyPair2', 'keyPair3', 'keyPair4'].map(name => {
    const { verificationMethod, secretKey, check, defect } = checkV010Key(name, multi[name]);
    checks.push(check);
    if(defect) knownDefects.push(defect);
    secretKeys.set(verificationMethod, secretKey);
    return verificationMethod;
  });

  // ---- The proof set (P1, P2) and the proof chain (P3 after P1 and P2; P4 after P3). All use bip340-rdfc-2025.
  const P1: Json = { type: TYPE, id: 'urn:uuid:26329423-bec9-4b2e-88cb-a7c7d9dc4544', cryptosuite: RDFC, created: '2023-02-24T23:36:38Z', verificationMethod: k1, proofPurpose: PURPOSE };
  const P2: Json = { type: TYPE, id: 'urn:uuid:8cc9022b-6b14-4cf3-8571-74972c5feb54', cryptosuite: RDFC, created: '2023-02-24T23:36:38Z', verificationMethod: k2, proofPurpose: PURPOSE };
  const P3: Json = { type: TYPE, id: 'urn:uuid:d94f792a-c546-4d06-b38a-da070ab56c23', cryptosuite: RDFC, created: '2023-02-26T22:06:38Z', verificationMethod: k3, proofPurpose: PURPOSE, previousProof: [P1.id, P2.id] };
  const P4: Json = { type: TYPE, cryptosuite: RDFC, created: '2023-02-26T22:16:38Z', verificationMethod: k4, proofPurpose: PURPOSE, previousProof: P3.id };
  const steps: { label: string; options: Json; config: string; signedConfig: string; tempDoc?: string; signedDoc: string }[] = [
    { label: 'P1', options: P1, config: 'proofSetConfig1.json', signedConfig: 'proofSetConfigSigned1.json', signedDoc: 'signedProofSet1.json' },
    { label: 'P2', options: P2, config: 'proofSetConfig2.json', signedConfig: 'proofSetConfigSigned2.json', signedDoc: 'signedProofSet2.json' },
    { label: 'P3', options: P3, config: 'proofChainConfig1.json', signedConfig: 'proofChainConfigSigned1.json', tempDoc: 'proofChainTempDoc1.json', signedDoc: 'signedProofChain1.json' },
    { label: 'P4', options: P4, config: 'proofChainConfig2.json', signedConfig: 'proofChainConfigSigned2.json', tempDoc: 'proofChainTempDoc2.json', signedDoc: 'signedProofChain2.json' },
  ];
  const fixedSigners = [0x00, 0xff].map(byte => bip340Signer(secretKeys, new Uint8Array(32).fill(byte)));
  const pathsBySignature = new Map<string, Set<string>>();
  const signedFile = (name: string, value: Json) => {
    const path = `${D}/${name}`;
    // A signed configuration is itself a proof; a document contains one proof or a list.
    const proofs = value.proof ?? value;
    for(const { proofValue } of Array.isArray(proofs) ? proofs : [proofs]) {
      const paths = pathsBySignature.get(proofValue);
      if(paths) paths.add(path);
      else pathsBySignature.set(proofValue, new Set([path]));
    }
    out(path, jsonText(value), 'reference-signature');
  };
  let current: Json = document;
  for(const s of steps) {
    out(`${D}/${s.config}`, jsonText(s.options));
    const signature = multibaseDecode(JSON.parse(text(reference.read(`${D}/${s.signedConfig}`))).proofValue);
    const r = await addProof(current, s.options, referenceSigner(signature), documentLoader);
    const v = await verifyProofOf(r.inputDocument, r.proof, documentLoader);
    checks.push({ ok: v.verified, id: `V-REFERENCE-SIGNATURE:${s.label}`, detail: `Verify Proof with the signature of the reference gives ${v.verified}${v.error ? ` (${v.error})` : ''}; m=${hex(r.trace.m)}` });
    const notFixed = fixedSigners.every(signer => !equalBytes(signer.sign(r.trace.m, s.options.verificationMethod), signature));
    checks.push({ ok: notFixed, id: `A-NOT-FIXED:${s.label}`, detail: `the signature of the reference ${notFixed ? 'differs from' : 'EQUALS'} BIP340 Sign with an aux_rand of 32 bytes 00 or 32 bytes FF` });
    signedFile(s.signedConfig, r.proof);
    if(s.tempDoc) signedFile(s.tempDoc, r.inputDocument);
    signedFile(s.signedDoc, r.securedDocument);
    current = r.securedDocument;
  }
  const all = await verifyProofs(current, documentLoader);
  checks.push({ ok: all.verified && all.results.length === 4, id: 'V-CHAIN', detail: `the 4 proofs of the last document verify: ${all.results.map(r => r.verified).join(', ')}` });

  const referenceSignatures: ReferenceSignature[] = steps.map(({ label, options }, i) => ({
    label,
    verificationMethod: options.verificationMethod,
    files: [...pathsBySignature.get(current.proof[i].proofValue)!],
  }));

  return { files, checks, referenceSignatures, knownDefects };
}
