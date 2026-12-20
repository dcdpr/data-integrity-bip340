/**
 * Proof sets and proof chains (VC Data Integrity, section "Proof Sets and Chains"). This layer is above the
 * cryptosuites: it selects the input document of each proof.
 */
import type { DocumentLoader } from './contexts.ts';
import { type Signer, type Trace, type VerifyResult, createProof, verifyProofOf } from './suite.ts';
import { type Json, clone, SuiteError } from './util.ts';

const asList = (v: Json): Json[] => v === undefined ? [] : Array.isArray(v) ? v : [v];

/**
 * The input document of a proof: the document with no `proof`, and, if the proof has `previousProof`, a
 * `proof` member with the list of the proofs that `previousProof` names.
 */
export function inputDocumentOf(unsecuredDocument: Json, allProofs: Json[], proof: Json): Json {
  const inputDocument = clone(unsecuredDocument);
  delete inputDocument.proof;
  if(proof.previousProof !== undefined) {
    inputDocument.proof = asList(proof.previousProof).map((id: string) => {
      const found = allProofs.find(p => p.id === id);
      if(!found) throw new SuiteError('PROOF_GENERATION_ERROR', `previousProof names no proof: ${id}`);
      return clone(found);
    });
  }
  return inputDocument;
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
  const existing = asList(document.proof);
  const unsecuredDocument = clone(document);
  delete unsecuredDocument.proof;
  const inputDocument = inputDocumentOf(unsecuredDocument, existing, options);
  const { proof, trace } = await createProof(inputDocument, options, signer, documentLoader);
  const securedDocument = { ...unsecuredDocument, proof: existing.length === 0 ? proof : [...clone(existing), proof] };
  return { proof, inputDocument, securedDocument, trace };
}

/** Verify each proof of a secured document (one proof, a proof set, or a proof chain). */
export async function verifyProofs(securedDocument: Json, documentLoader: DocumentLoader): Promise<{ verified: boolean; results: VerifyResult[] }> {
  const allProofs = asList(securedDocument.proof);
  const results: VerifyResult[] = [];
  for(const proof of allProofs) {
    try {
      results.push(await verifyProofOf(inputDocumentOf(securedDocument, allProofs, proof), proof, documentLoader));
    } catch(e) {
      results.push({ verified: false, verifiedDocument: null, error: String((e as Error).message), trace: {} });
    }
  }
  return { verified: results.length > 0 && results.every(r => r.verified), results };
}
