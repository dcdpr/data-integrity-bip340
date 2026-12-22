/**
 * Rebuild vector files from `TestVectors/` at the `v0.1.0` tag.
 *
 * The 40 published files are the frozen reference. Return the inputs and computed outputs in memory
 * for byte-for-byte comparison; do not write to the reference.
 *
 * Inputs (read from the reference): the document, the secret keys, and the 2 `aux_rand` values.
 * Definitions (in this module): the proof options of the 2 single proofs, and the name and form of each file.
 * The module does not build the 15 files of the proof set and the proof chain yet.
 *
 * Use the published public Multikey in each verification method. The single proofs share one key pair
 * with the correct parity. Three other pairs (`keyPair1`, `keyPair3`, and `keyPair4`) have the right X
 * coordinate but a compressed-key prefix of 02 instead of 03. Derive each public key to check the
 * published X coordinate and parity, not to replace the published key.
 */
import type { DocumentLoader } from '../contexts.ts';
import { type FileClass, type Reference, type SetFile, jsonText } from '../fileset.ts';
import { didKeyVerificationMethod, keyPairFromSecret, retrievePublicKeyBytes } from '../keys.ts';
import { bip340Signer, createProof, verifyProof } from '../suite.ts';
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
    const sameX = equalBytes(published.subarray(1), computed.publicKey.subarray(1));
    const sameParity = published[0] === computed.publicKey[0];
    const expectDefect = PARITY_DEFECT.includes(name);
    const knownDefect = expectDefect && sameX && published[0] === 0x02 && computed.publicKey[0] === 0x03;
    const state = `same X coordinate: ${sameX}; compressed-key prefix: published ${hex(published.subarray(0, 1))}, derived ${hex(computed.publicKey.subarray(0, 1))}`;
    checks.push({ ok: expectDefect ? knownDefect : sameX && sameParity, id: `K-PUBLIC:${name}`, detail: state });
    if(knownDefect) knownDefects.push({ id: `K-PARITY:${name}`, detail: `the published compressed key starts with 02, but the derived key starts with 03 (${hex(computed.publicKey)})` });
    secretKeys.set(verificationMethod, computed.secretKey);
    return verificationMethod;
  };
  const single = key('keyPair', JSON.parse(input('keyPair.json', 'the key pair of the 2 single proofs')));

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

  return { files, checks, referenceSignatures, knownDefects };
}
