/**
 * The vector set of `v0.1.0`: the 40 files of `TestVectors/` at that tag, as definitions of this generator.
 *
 * The files of `v0.1.0` are the frozen reference. This module does not change them. It builds each file again,
 * so that `reproduce.ts` can compare the result with the reference, byte for byte.
 *
 * Inputs (read from the reference): the document, the secret keys, and the 2 `aux_rand` values.
 * Definitions (in this module): the proof options of the 6 proofs, and the name and form of each file.
 * The 4 signatures of the proof set and chain have an `aux_rand` that is not known. For these, the module
 * takes the signature from the reference and verifies it.
 *
 * The set keeps one known defect of `v0.1.0`: the public Multikey of `keyPair1`, `keyPair3`, and `keyPair4`
 * starts with the byte 02, but the secret key gives a point with an odd Y (03). The verification methods of
 * the files use the published value, so this module reads the public Multikey of each key pair from the
 * reference. It computes the key from the secret key only to check the X coordinate and to state the defect.
 */
import type { DocumentLoader } from '../contexts.ts';
import { type FileClass, type Reference, type SetFile, jsonText } from '../fileset.ts';
import { didKeyVerificationMethod, keyPairFromSecret, multibaseDecode, retrievePublicKeyBytes } from '../keys.ts';
import { addProof, verifyProofs } from '../proof-sets.ts';
import { type Signer, bip340Signer, createProof, verifyProof, verifyProofOf } from '../suite.ts';
import { type Bytes, type Json, clone, equalBytes, hex, unhex, utf8 } from '../util.ts';

export type Check = { ok: boolean; id: string; detail: string };
export type ReferenceSignature = { label: string; verificationMethod: string; files: string[]; cause: string };
export type KnownDefect = { id: string; detail: string };
export type BuiltSet = { files: SetFile[]; checks: Check[]; referenceSignatures: ReferenceSignature[]; knownDefects: KnownDefect[] };

const TYPE = 'DataIntegrityProof';
const PURPOSE = 'assertionMethod';
const RDFC = 'bip340-rdfc-2025';
const JCS = 'bip340-jcs-2025';
/** The key pairs of `v0.1.0` with a published public key of the wrong parity. */
const PARITY_DEFECT = ['keyPair1', 'keyPair3', 'keyPair4'];

/** A signer that returns a signature of the reference. Use it only for a signature with an `aux_rand` that is not known. */
const referenceSigner = (signature: Bytes): Signer => ({ sign: () => signature });

const CAUSE = 'The aux_rand of this signature is not known: the files of v0.1.0 do not give it, and the signature '
  + 'differs from BIP340 Sign with an aux_rand of 32 bytes 00 and of 32 bytes FF. BIP340 Sign gives a different '
  + 'valid signature for each aux_rand, so the generator cannot compute these bytes.';

export async function buildV010(reference: Reference, documentLoader: DocumentLoader): Promise<BuiltSet> {
  const files: SetFile[] = [];
  const checks: Check[] = [];
  const referenceSignatures: ReferenceSignature[] = [];
  const knownDefects: KnownDefect[] = [];
  const text = (bytes: Bytes): string => new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  const input = (path: string, note: string): string => {
    const bytes = reference.read(path);
    files.push({ path, bytes, cls: 'input', note });
    return text(bytes);
  };
  const out = (path: string, bytes: Bytes, cls: FileClass = 'generated', note?: string) => { files.push({ path, bytes, cls, note }); };

  // ---- Inputs: the document and the keys. The verification method of a key pair uses the published public key.
  const document: Json = JSON.parse(input('unsigned.json', 'the document'));
  const secretKeys = new Map<string, Bytes>();
  const key = (name: string, pair: Json): string => {
    const computed = keyPairFromSecret(pair.privateKeyMultibase);
    const verificationMethod = didKeyVerificationMethod(pair.publicKeyMultibase);
    const published = retrievePublicKeyBytes(verificationMethod);
    const sameX = equalBytes(published.slice(1), computed.publicKey.slice(1));
    const sameParity = published[0] === computed.publicKey[0];
    const defect = PARITY_DEFECT.includes(name);
    const state = `the published public key has the X coordinate of the secret key: ${sameX}; first byte published ${hex(published.slice(0, 1))}, computed ${hex(computed.publicKey.slice(0, 1))}`;
    checks.push({ ok: sameX && sameParity === !defect, id: `K-PUBLIC:${name}`, detail: `${state} (${defect ? 'known defect of v0.1.0: wrong parity byte' : 'equal'})` });
    if(!sameParity) knownDefects.push({ id: `K-PARITY:${name}`, detail: `the published public key starts with ${hex(published.slice(0, 1))}, but the secret key gives a point with an odd Y (${hex(computed.publicKey)})` });
    secretKeys.set(verificationMethod, computed.secretKey);
    return verificationMethod;
  };
  const single = key('keyPair', JSON.parse(input('keyPair.json', 'the key pair of the 2 single proofs')));
  const multi: Json = JSON.parse(input('proof-set-chain/multiKeyPairs.json', 'the 4 key pairs of the proof set and chain'));
  const [k1, k2, k3, k4] = ['keyPair1', 'keyPair2', 'keyPair3', 'keyPair4'].map(name => key(name, multi[name]));

  // ---- The 2 single proofs. Each has a stated aux_rand, so each file is computed.
  for(const { suite, dir, tag } of [{ suite: RDFC, dir: RDFC, tag: 'DataInt' }, { suite: JCS, dir: JCS, tag: 'JCS' }]) {
    const auxRand = unhex(input(`${dir}/randomAuxHex${tag}.txt`, `the aux_rand of the ${suite} proof`));
    const options: Json = { type: TYPE, cryptosuite: suite, created: '2023-02-24T23:36:38Z', verificationMethod: single, proofPurpose: PURPOSE };
    const { proof, trace } = await createProof(document, options, bip340Signer(secretKeys, auxRand), documentLoader);
    const secured = { ...document, proof };
    out(`${dir}/proofConfig${tag}.json`, jsonText(trace.proofConfig));
    out(`${dir}/canonDoc${tag}.txt`, utf8(trace.transformedDocument));
    out(`${dir}/proofCanon${tag}.txt`, utf8(trace.canonicalProofConfig));
    out(`${dir}/docHash${tag}.txt`, utf8(hex(trace.transformedDocumentHash)));
    out(`${dir}/proofHash${tag}.txt`, utf8(hex(trace.proofConfigHash)));
    out(`${dir}/combinedHash${tag}.txt`, utf8(hex(trace.hashData)));
    if(suite === JCS) out(`${dir}/hashDataJCS.txt`, utf8(hex(trace.hashData)));
    out(`${dir}/finalHash${tag}.txt`, utf8(hex(trace.m)));
    out(`${dir}/sigHex${tag}.txt`, utf8(hex(trace.proofBytes)));
    out(`${dir}/sigBTC58${tag}.txt`, utf8(proof.proofValue));
    out(`${dir}/signed${tag}.json`, jsonText(secured));
    const v = await verifyProof(secured, documentLoader);
    checks.push({ ok: v.verified, id: `V-SINGLE:${suite}`, detail: `Verify Proof of the generated document gives ${v.verified}${v.error ? ` (${v.error})` : ''}` });
  }

  // ---- The proof set (P1, P2) and the proof chain (P3 after P1 and P2; P4 after P3). All use bip340-rdfc-2025.
  const P1: Json = { type: TYPE, id: 'urn:uuid:26329423-bec9-4b2e-88cb-a7c7d9dc4544', cryptosuite: RDFC, created: '2023-02-24T23:36:38Z', verificationMethod: k1, proofPurpose: PURPOSE };
  const P2: Json = { type: TYPE, id: 'urn:uuid:8cc9022b-6b14-4cf3-8571-74972c5feb54', cryptosuite: RDFC, created: '2023-02-24T23:36:38Z', verificationMethod: k2, proofPurpose: PURPOSE };
  const P3: Json = { type: TYPE, id: 'urn:uuid:d94f792a-c546-4d06-b38a-da070ab56c23', cryptosuite: RDFC, created: '2023-02-26T22:06:38Z', verificationMethod: k3, proofPurpose: PURPOSE, previousProof: [P1.id, P2.id] };
  const P4: Json = { type: TYPE, cryptosuite: RDFC, created: '2023-02-26T22:16:38Z', verificationMethod: k4, proofPurpose: PURPOSE, previousProof: P3.id };
  const D = 'proof-set-chain';
  const steps: { label: string; options: Json; config: string; signedConfig: string; tempDoc?: string; signedDoc: string }[] = [
    { label: 'P1', options: P1, config: 'proofSetConfig1.json', signedConfig: 'proofSetConfigSigned1.json', signedDoc: 'signedProofSet1.json' },
    { label: 'P2', options: P2, config: 'proofSetConfig2.json', signedConfig: 'proofSetConfigSigned2.json', signedDoc: 'signedProofSet2.json' },
    { label: 'P3', options: P3, config: 'proofChainConfig1.json', signedConfig: 'proofChainConfigSigned1.json', tempDoc: 'proofChainTempDoc1.json', signedDoc: 'signedProofChain1.json' },
    { label: 'P4', options: P4, config: 'proofChainConfig2.json', signedConfig: 'proofChainConfigSigned2.json', tempDoc: 'proofChainTempDoc2.json', signedDoc: 'signedProofChain2.json' },
  ];
  const fixedAux = [unhex('00'.repeat(32)), unhex('ff'.repeat(32))];
  let current: Json = document;
  for(const s of steps) {
    out(`${D}/${s.config}`, jsonText(s.options));
    const signature = multibaseDecode(JSON.parse(text(reference.read(`${D}/${s.signedConfig}`))).proofValue);
    const r = await addProof(current, s.options, referenceSigner(signature), documentLoader);
    const v = await verifyProofOf(r.inputDocument, r.proof, documentLoader);
    checks.push({ ok: v.verified, id: `V-REFERENCE-SIGNATURE:${s.label}`, detail: `Verify Proof with the signature of the reference gives ${v.verified}${v.error ? ` (${v.error})` : ''}; m=${hex(r.trace.m)}` });
    const notFixed = fixedAux.every(a => !equalBytes(bip340Signer(secretKeys, a).sign(r.trace.m, s.options.verificationMethod), signature));
    checks.push({ ok: notFixed, id: `A-NOT-FIXED:${s.label}`, detail: `the signature of the reference ${notFixed ? 'differs from' : 'EQUALS'} BIP340 Sign with an aux_rand of 32 bytes 00 or 32 bytes FF` });
    const note = `with the signature of ${s.label} from the reference`;
    const written = [s.signedConfig, ...(s.tempDoc ? [s.tempDoc] : []), s.signedDoc];
    out(`${D}/${s.signedConfig}`, jsonText(r.proof), 'reference-signature', note);
    if(s.tempDoc) out(`${D}/${s.tempDoc}`, jsonText(r.inputDocument), 'reference-signature', 'the input document of the proof; it holds earlier signatures of the reference');
    out(`${D}/${s.signedDoc}`, jsonText(r.securedDocument), 'reference-signature', note);
    referenceSignatures.push({ label: s.label, verificationMethod: s.options.verificationMethod, files: written.map(f => `${D}/${f}`), cause: CAUSE });
    current = r.securedDocument;
  }
  const all = await verifyProofs(current, documentLoader);
  checks.push({ ok: all.verified && all.results.length === 4, id: 'V-CHAIN', detail: `the 4 proofs of the last document verify: ${all.results.map(r => r.verified).join(', ')}` });

  return { files, checks, referenceSignatures, knownDefects };
}
