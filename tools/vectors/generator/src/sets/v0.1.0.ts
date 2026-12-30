/**
 * Rebuild the 25 single-proof files of `v0.1.0` in memory.
 * The four inputs are the unsigned document, the shared key pair, and one `aux_rand` file
 * per proof. The proof options, paths, and serialization formats are defined here.
 */
import type { DocumentLoader } from '../contexts.ts';
import { type Reference, type SetFile, jsonText } from '../fileset.ts';
import { didKeyVerificationMethod, keyPairFromSecret, retrievePublicKeyBytes } from '../keys.ts';
import { bip340Signer, createProof, verifyProof } from '../suite.ts';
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

export async function buildV010(reference: Reference, documentLoader: DocumentLoader): Promise<BuiltSet> {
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

  return { files, checks, referenceSignatures: [], knownDefects: [] };
}
