/**
 * Proof sets and proof chains (VC Data Integrity, section "Proof Sets and Chains"). This layer is above the
 * cryptosuites: it selects the input document of each proof.
 */
import type { DocumentLoader } from './contexts.ts';
import { type Signer, type Trace, type VerifyResult, createProof, verifyProofOf } from './suite.ts';
import { type Json, clone, SuiteError } from './util.ts';

const asList = (v: Json): Json[] => v === undefined ? [] : Array.isArray(v) ? v : [v];

type SelectionError = 'PROOF_GENERATION_ERROR' | 'PROOF_VERIFICATION_ERROR';

/** Select the signed input. Nested values are shared until the caller makes its copy. */
function selectInput(unsigned: Json, allProofs: Json[], previousProof: Json, errorType: SelectionError): Json {
  // The vector examples omit `proof` here. Adding `proof: []` changes the JCS input.
  if(previousProof === undefined) return unsigned;

  const ids = asList(previousProof);
  if(!ids.every(id => typeof id === 'string')) {
    throw new SuiteError(errorType, 'previousProof must be a string or a list of strings');
  }
  const wanted = new Set(ids);
  const matches = allProofs.filter(p => wanted.has(p?.id));
  for(const match of matches) wanted.delete(match.id);
  if(wanted.size > 0) throw new SuiteError(errorType, `previousProof names no proof: ${wanted.values().next().value}`);
  return { ...unsigned, proof: matches };
}

/** Return an independent copy of the input document, with the named proofs in document order. */
export function inputDocumentOf(document: Json, allProofs: Json[], proof: Json): Json {
  const { proof: _, ...unsigned } = document;
  return clone(selectInput(unsigned, allProofs, proof.previousProof, 'PROOF_GENERATION_ERROR'));
}

export type AddProofResult = {
  proof: Json;
  /** The document that the new proof signs. */
  inputDocument: Json;
  /** The document with the earlier proofs and the new proof. */
  securedDocument: Json;
  trace: Trace;
};

/**
 * Add one proof to a document. The first proof with no `previousProof` becomes the value of `proof` (Add Proof).
 * Each later proof makes `proof` a list (Add Proof Set/Chain).
 */
export async function addProof(document: Json, options: Json, signer: Signer, documentLoader: DocumentLoader): Promise<AddProofResult> {
  const securedDocument = clone(document);
  const existing = asList(securedDocument.proof);
  const inputDocument = inputDocumentOf(securedDocument, existing, options);
  const { proof, trace } = await createProof(inputDocument, options, signer, documentLoader);
  securedDocument.proof = existing.length === 0 ? proof : [...existing, proof];
  return { proof, inputDocument, securedDocument, trace };
}

/** Individual results describe single-proof checks; the combined result requires every proof to verify. */
export async function verifyProofs(securedDocument: Json, documentLoader: DocumentLoader): Promise<{ verified: boolean; results: VerifyResult[] }> {
  const { proof: proofs, ...unsigned } = clone(securedDocument);
  const allProofs = asList(proofs);
  const results: VerifyResult[] = [];
  for(const proof of allProofs) {
    try {
      const input = selectInput(unsigned, allProofs, proof.previousProof, 'PROOF_VERIFICATION_ERROR');
      results.push(await verifyProofOf(input, proof, documentLoader));
    } catch(e) {
      results.push({ verified: false, verifiedDocument: null, error: String((e as Error).message), trace: {} });
    }
  }
  return { verified: results.length > 0 && results.every(r => r.verified), results };
}
