/**
 * The cryptosuites `bip340-rdfc-2025` and `bip340-jcs-2025`, step by step.
 *
 * Sources of the steps:
 *   - VC Data Integrity 1.1 (Working Draft of 2026-12-16), "Cryptosuite Common Algorithms": Create Proof,
 *     Verify Proof, Transformation, Hashing, Proof Configuration, Proof Serialization, Proof Verification;
 *   - this specification: Instantiate Cryptosuite, the section "BIP340 Cryptosuites" (the parameter values
 *     and the rule for a document with no `@context` member), the Signature Function, and the Verification
 *     Function.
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

async function canonical(value: Json, canonScheme: string, documentLoader: DocumentLoader): Promise<string> {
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
function isDateTime(value: Json): boolean {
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
 */
function startsWithAllValues(securedDocument: Json, proofContext: Json): boolean {
  if(securedDocument['@context'] === undefined) return false;
  const want = values(proofContext);
  const have = values(securedDocument['@context']);
  return want.length <= have.length && want.every((value, i) =>
    value === have[i] || canonicalize(value) === canonicalize(have[i]));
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
 * Verify Proof, steps 2 to 10, for one proof and its input document. For a proof of a set or chain, the
 * caller gives the input document of that proof (see `proof-sets.ts`). An error of a step gives `verified`
 * false. The input document has the `@context` member of the secured document, so step 5.1 reads it there.
 */
export async function verifyProofOf(inputDocument: Json, proof: Json, documentLoader: DocumentLoader): Promise<VerifyResult> {
  const trace: Partial<Trace> = {};
  try {
    const unsecuredDocument = clone(inputDocument);
    const proofOptions = clone(proof);                                                                                       // step 2
    delete proofOptions.proofValue;
    const cryptosuite = proof.cryptosuite;                                                                                   // step 3
    const p = parametersFor(cryptosuite);
    if(proof.type !== 'DataIntegrityProof' || !p) throw new SuiteError('PROOF_VERIFICATION_ERROR', `type ${proof.type}, cryptosuite ${cryptosuite}`);
    const proofBytes = multibaseDecode(proof.proofValue);                                                                    // step 4
    trace.proofBytes = proofBytes;
    if(p.hoistContext && proofOptions['@context'] !== undefined) {                                                           // step 5
      if(!startsWithAllValues(inputDocument, proofOptions['@context'])) {                                                    // step 5.1
        return { verified: false, verifiedDocument: null, error: CONTEXT_CHECK, trace };
      }
      unsecuredDocument['@context'] = proofOptions['@context'];                                                              // step 5.2
    }
    const transformedData = await transformation(unsecuredDocument, proofOptions, cryptosuite, p.canonScheme, documentLoader); // step 6
    trace.transformedDocument = transformedData; // Keep step 6 even if proof configuration fails.
    const proofConfig = await proofConfiguration(proofOptions, cryptosuite, p.canonScheme, unsecuredDocument, documentLoader, trace); // step 7
    const hashData = hashing(transformedData, proofConfig, p.hashName, trace);                                               // step 8
    const publicKeyBytes = retrievePublicKeyBytes(proofOptions.verificationMethod);                                          // step 9 (Proof Verification)
    const verified = verificationFunction(hashData, proofBytes, publicKeyBytes, trace);
    return { verified, verifiedDocument: verified ? unsecuredDocument : null, trace };                                       // step 10
  } catch(e) {
    return { verified: false, verifiedDocument: null, error: String((e as Error).message), trace };
  }
}

/** Verify Proof, steps 1 to 10, for a secured document with one proof. */
export async function verifyProof(securedDocument: Json, documentLoader: DocumentLoader): Promise<VerifyResult> {
  const { proof, ...inputDocument } = securedDocument;       // step 1: verifyProofOf makes the deep copy
  return verifyProofOf(inputDocument, proof, documentLoader);
}
