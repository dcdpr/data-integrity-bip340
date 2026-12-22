/**
 * The cryptosuites `bip340-rdfc-2025` and `bip340-jcs-2025`, step by step.
 *
 * Sources of the steps:
 *   - VC Data Integrity 1.1 (Working Draft of 2026-12-16): Create Proof, Verify Proof, and the common functions
 *     https://www.w3.org/TR/2026/WD-vc-data-integrity-1.1-20261216/#create-proof
 *     https://www.w3.org/TR/2026/WD-vc-data-integrity-1.1-20261216/#verify-proof-0
 *     https://www.w3.org/TR/2026/WD-vc-data-integrity-1.1-20261216/#common-functions
 *   - this specification: the parameter values, the rule for a document with no `@context` member, the
 *     Signature Function, and the Verification Function
 *     https://dcdpr.github.io/data-integrity-bip340/#bip340-cryptosuites
 *     https://dcdpr.github.io/data-integrity-bip340/#signature-function
 *     https://dcdpr.github.io/data-integrity-bip340/#verification-function
 *
 * The code uses primitives only: BIP340, SHA-256, base58, JCS (RFC 8785), and RDFC-1.0. It imports no
 * implementation of a cryptosuite, so its results are an independent check of such implementations.
 */
import { schnorr } from '@noble/curves/secp256k1.js';
import { sha256 } from '@noble/hashes/sha2.js';
import canonicalize from 'canonicalize';
import jsonld from 'jsonld';
import type { DocumentLoader } from './contexts.ts';
import { multibaseDecode, multibaseEncode, retrievePublicKeyBytes } from './keys.ts';
import { type Bytes, type Json, clone, concat, SuiteError, utf8 } from './util.ts';

/** The signer: it holds the secret keys and the auxiliary random data `a`. */
export interface Signer {
  /** BIP340 Sign(sk, m, a), where `sk` is the secret key of the verification method. Returns 64 bytes. */
  sign(m: Bytes, verificationMethod: string): Bytes;
}

/** A signer with the given secret keys (by verification method) and one fixed `aux_rand` value. */
export function bip340Signer(secretKeys: Map<string, Bytes>, auxRand: Bytes): Signer {
  if(auxRand.length !== 32) throw new Error('aux_rand must have 32 bytes');
  return {
    sign(m, verificationMethod) {
      const sk = secretKeys.get(verificationMethod);
      if(!sk) throw new SuiteError('PROOF_GENERATION_ERROR', `no secret key for ${verificationMethod}`);
      return schnorr.sign(m, sk, auxRand);
    },
  };
}

/** The values of one Create Proof or Verify Proof run. The vector files show them. */
export type Trace = {
  /** The proof configuration, after the `@context` step. */
  proofConfig: Json;
  canonicalProofConfig: string;
  transformedDocument: string;
  proofConfigHash: Bytes;
  transformedDocumentHash: Bytes;
  /** 64 bytes: `proofConfigHash` and then `transformedDocumentHash`. */
  hashData: Bytes;
  /** The BIP340 message: SHA-256 of `hashData` (32 bytes). */
  m: Bytes;
  /** The 64-byte signature. */
  proofBytes: Bytes;
};

type Params = { canonScheme: 'rdfc' | 'jcs'; hashName: 'SHA-256'; proofEncoding: 'base58'; injectContext: boolean; hoistContext: boolean };

/**
 * The parameter values of the section "BIP340 Cryptosuites". `sigFunc` and `verifyFunc` are the 2 functions
 * below. Only `bip340-jcs-2025` sets `injectContext` and `hoistContext` to `true`.
 */
export const PARAMETERS: Record<string, Params> = {
  'bip340-rdfc-2025': { canonScheme: 'rdfc', hashName: 'SHA-256', proofEncoding: 'base58', injectContext: false, hoistContext: false },
  'bip340-jcs-2025': { canonScheme: 'jcs', hashName: 'SHA-256', proofEncoding: 'base58', injectContext: true, hoistContext: true },
};

function parametersFor(name: unknown): Params | undefined {
  return typeof name === 'string' && Object.hasOwn(PARAMETERS, name) ? PARAMETERS[name] : undefined;
}

// ------------------------------------------------------------------ this specification

/** Signature Function (`sigFunc`), steps 1 to 3. */
function signatureFunction(hashData: Bytes, signer: Signer, verificationMethod: string, trace: Partial<Trace>): Bytes {
  const m = sha256(hashData);                                // step 1
  trace.m = m;
  const proofBytes = signer.sign(m, verificationMethod);     // step 2
  if(proofBytes.length !== 64) throw new SuiteError('PROOF_GENERATION_ERROR', 'the signature does not have 64 bytes');
  return proofBytes;                                         // step 3
}

/** Verification Function (`verifyFunc`), steps 1 to 4. */
function verificationFunction(hashData: Bytes, proofBytes: Bytes, publicKeyBytes: Bytes, trace: Partial<Trace>): boolean {
  const pk = publicKeyBytes.subarray(-32);                   // step 1: the last 32 bytes of the 33-byte key data
  const m = sha256(hashData);                                // step 2
  trace.m = m;
  try {
    return schnorr.verify(proofBytes, m, pk);                // steps 3 and 4
  } catch {
    return false; // The library throws for some malformed inputs.
  }
}

// ------------------------------------------------------------------ VC Data Integrity 1.1: common functions

export async function canonical(value: Json, canonScheme: string, documentLoader: DocumentLoader): Promise<string> {
  if(canonScheme === 'rdfc') {
    return await jsonld.canonize(clone(value), { algorithm: 'RDFC-1.0', format: 'application/n-quads', documentLoader, safe: true });
  }
  if(canonScheme === 'jcs') return canonicalize(value) as string;
  throw new SuiteError('PROOF_TRANSFORMATION_ERROR', `canonScheme ${canonScheme}`);
}

/** Transformation. */
async function transformation(unsecuredDocument: Json, options: Json, cryptosuite: string, canonScheme: string, documentLoader: DocumentLoader): Promise<string> {
  if(options.type !== 'DataIntegrityProof' || options.cryptosuite !== cryptosuite) {
    throw new SuiteError('PROOF_TRANSFORMATION_ERROR', 'type or cryptosuite');
  }
  return await canonical(unsecuredDocument, canonScheme, documentLoader);
}

/**
 * The regular expression of XSD 1.1 Part 2, section 3.3.7.2 (`dateTime`). The time zone offset is optional.
 * https://www.w3.org/TR/xmlschema11-2/#dateTime-lexical-mapping
 */
const XSD_DATETIME = /^-?([1-9]\d{3,}|0\d{3})-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])T(([01]\d|2[0-3]):[0-5]\d:[0-5]\d(\.\d+)?|24:00:00(\.0+)?)(Z|[+-]((0\d|1[0-3]):[0-5]\d|14:00))?$/;

/**
 * True for a valid XSD `dateTime`. The regular expression does not check that the day exists in the month.
 * https://www.w3.org/TR/xmlschema11-2/#con-dateTime-day
 */
export function isDateTime(value: Json): boolean {
  const match = typeof value === 'string' ? XSD_DATETIME.exec(value) : null;
  if(!match) return false;
  const [year, month, day] = [Number(match[1].slice(-4)), Number(match[2]), Number(match[3])];
  const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
  return day <= [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][month - 1];
}

/**
 * Proof Configuration, steps 1 to 7. Step 4 sets the `@context` member of the proof configuration to the
 * `@context` member of the document. This specification adds one rule: if the document has no `@context`
 * member, step 4 does not change the proof configuration.
 */
async function proofConfiguration(options: Json, cryptosuite: string, canonScheme: string, unsecuredDocument: Json, documentLoader: DocumentLoader, trace: Partial<Trace>): Promise<string> {
  const proofConfig = clone(options);
  if(proofConfig.type !== 'DataIntegrityProof' || proofConfig.cryptosuite !== cryptosuite) {
    throw new SuiteError('INVALID_PROOF_CONFIGURATION', 'type or cryptosuite');
  }
  if(proofConfig.created !== undefined && !isDateTime(proofConfig.created)) {
    throw new SuiteError('INVALID_PROOF_DATETIME', 'created');
  }
  if(unsecuredDocument['@context'] !== undefined) proofConfig['@context'] = clone(unsecuredDocument['@context']);
  trace.proofConfig = clone(proofConfig);
  return await canonical(proofConfig, canonScheme, documentLoader);
}

/** Hashing (the SHA-256 branches). The hash input is the UTF-8 encoding of each canonical text. */
function hashing(transformedDocument: string, canonicalProofConfig: string, hashName: string, trace: Partial<Trace>): Bytes {
  if(hashName !== 'SHA-256') throw new Error(`hashName ${hashName}`);
  const transformedDocumentHash = sha256(utf8(transformedDocument));
  const proofConfigHash = sha256(utf8(canonicalProofConfig));
  const hashData = concat(proofConfigHash, transformedDocumentHash);
  Object.assign(trace, { transformedDocument, canonicalProofConfig, transformedDocumentHash, proofConfigHash, hashData });
  return hashData;
}

// ------------------------------------------------------------------ VC Data Integrity 1.1: Create Proof, Verify Proof

const values = (context: Json): Json[] => Array.isArray(context) ? context : [context];

/**
 * Verify Proof, step 5.1: the `@context` member of the secured document starts with all values of the
 * `@context` member of the proof, in the same order. A value that is not an array counts as one value.
 * https://www.w3.org/TR/2026/WD-vc-data-integrity-1.1-20261216/#verify-proof-0
 */
export function startsWithAllValues(securedDocument: Json, proofContext: Json): boolean {
  if(securedDocument['@context'] === undefined) return false;
  const want = values(proofContext);
  const have = values(securedDocument['@context']);
  return want.length <= have.length && want.every((value, i) => {
    const other = have[i];
    if(value === other) return true;
    return value !== null && other !== null && typeof value === 'object' && typeof other === 'object' &&
      canonicalize(value) === canonicalize(other);
  });
}

/** Create Proof, steps 1 to 8. Returns the proof and the values of the run. */
export async function createProof(unsecuredDocument: Json, options: Json, signer: Signer, documentLoader: DocumentLoader): Promise<{ proof: Json; trace: Trace }> {
  const cryptosuite = options.cryptosuite;
  const p = parametersFor(cryptosuite);
  if(options.type !== 'DataIntegrityProof' || !p) throw new SuiteError('PROOF_GENERATION_ERROR', `type ${options.type}, cryptosuite ${cryptosuite}`);
  const trace: Partial<Trace> = {};
  const proof = clone(options);                                                                                              // step 1
  if(p.injectContext && unsecuredDocument['@context'] !== undefined) proof['@context'] = clone(unsecuredDocument['@context']); // step 2
  const proofConfig = await proofConfiguration(options, cryptosuite, p.canonScheme, unsecuredDocument, documentLoader, trace); // step 3
  const transformedData = await transformation(unsecuredDocument, options, cryptosuite, p.canonScheme, documentLoader);     // step 4
  const hashData = hashing(transformedData, proofConfig, p.hashName, trace);                                                 // step 5
  const proofBytes = signatureFunction(hashData, signer, options.verificationMethod, trace);                                 // step 6 (Proof Serialization)
  trace.proofBytes = proofBytes;
  proof.proofValue = multibaseEncode(proofBytes);                                                                            // step 7 (`proofEncoding` base58)
  return { proof, trace: trace as Trace };                                                                                   // step 8
}

/** The `error` text of a Verify Proof run that stops at step 5.1. */
export const CONTEXT_CHECK = 'the @context of the document does not start with the @context of the proof';

export type VerifyResult = { verified: boolean; verifiedDocument: Json | null; error?: string; trace: Partial<Trace> };

/**
 * Verify Proof, steps 2 to 10, for one proof. For a set or chain, the caller supplies the input
 * document for that proof, including the secured document's `@context` for step 5.1.
 * https://www.w3.org/TR/2026/WD-vc-data-integrity-1.1-20261216/#verify-proof-0
 */
export async function verifyProofOf(inputDocument: Json, proof: Json, documentLoader: DocumentLoader): Promise<VerifyResult> {
  const trace: Partial<Trace> = {};
  try {
    const unsecuredDocument = clone(inputDocument);
    // Step 2
    const proofOptions = clone(proof);
    delete proofOptions.proofValue;
    // Step 3: select the suite. Transformation checks the proof type at step 6.
    const cryptosuite = proof.cryptosuite;
    const p = parametersFor(cryptosuite);
    if(!p) throw new SuiteError('PROOF_VERIFICATION_ERROR', 'unsupported cryptosuite');
    // Step 4
    const proofBytes = multibaseDecode(proof.proofValue);
    trace.proofBytes = proofBytes;
    // Step 5
    if(p.hoistContext && proofOptions['@context'] !== undefined) {
      if(!startsWithAllValues(inputDocument, proofOptions['@context'])) {
        return { verified: false, verifiedDocument: null, error: CONTEXT_CHECK, trace };
      }
      unsecuredDocument['@context'] = proofOptions['@context'];
    }
    // Step 6. The trace keeps the result even if step 7 fails.
    const transformedData = await transformation(unsecuredDocument, proofOptions, cryptosuite, p.canonScheme, documentLoader);
    trace.transformedDocument = transformedData;
    // Step 7
    const proofConfig = await proofConfiguration(proofOptions, cryptosuite, p.canonScheme, unsecuredDocument, documentLoader, trace);
    // Step 8
    const hashData = hashing(transformedData, proofConfig, p.hashName, trace);
    // Step 9
    const publicKeyBytes = retrievePublicKeyBytes(proofOptions.verificationMethod);
    const verified = verificationFunction(hashData, proofBytes, publicKeyBytes, trace);
    // Step 10
    return { verified, verifiedDocument: verified ? unsecuredDocument : null, trace };
  } catch(e) {
    return { verified: false, verifiedDocument: null, error: String((e as Error).message), trace };
  }
}

/** Verify Proof, steps 1 to 10, for a secured document with one proof. */
export async function verifyProof(securedDocument: Json, documentLoader: DocumentLoader): Promise<VerifyResult> {
  const { proof, ...inputDocument } = securedDocument;       // step 1: verifyProofOf makes the deep copy
  return verifyProofOf(inputDocument, proof, documentLoader);
}
