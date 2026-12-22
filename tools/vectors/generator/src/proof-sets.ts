/**
 * Proof sets and chains. The document layer selects the input for each cryptosuite check.
 * https://www.w3.org/TR/2026/WD-vc-data-integrity-1.1-20261216/#proof-sets
 * https://www.w3.org/TR/2026/WD-vc-data-integrity-1.1-20261216/#proof-chains
 */
import type { DocumentLoader } from './contexts.ts';
import { type Signer, type Trace, type VerifyResult, createProof, verifyProofOf } from './suite.ts';
import { type Json, clone, SuiteError } from './util.ts';

const asList = (v: Json): Json[] => v === undefined ? [] : Array.isArray(v) ? v : [v];

type ProofError = 'PROOF_GENERATION_ERROR' | 'PROOF_VERIFICATION_ERROR';

/** Check the document-layer proof fields. An optional proof ID must be a URL (VC DI 1.1 §2.1). */
function checkProofFields(proof: Json, errorType: ProofError): void {
  for(const field of ['type', 'verificationMethod', 'proofPurpose']) {
    if(typeof proof?.[field] !== 'string' || proof[field].length === 0) {
      throw new SuiteError(errorType, `${field} must be a nonempty string`);
    }
  }
  if(proof.id !== undefined && (typeof proof.id !== 'string' || !URL.canParse(proof.id))) {
    throw new SuiteError(errorType, 'id must be an absolute URL string');
  }
}

/** The generator requires unique proof IDs. A null position marks an ambiguous ID. */
function indexProofs(all: Json[] | undefined) {
  if(all === undefined) return undefined;
  const byId = new Map<string, number | null>();
  for(const [i, proof] of all.entries()) {
    const id = proof?.id;
    if(typeof id === 'string') byId.set(id, byId.has(id) ? null : i);
  }
  return { all, byId };
}

/**
 * In a list, set `proof` to the proofs named by `previousProof`, or to [] if it names none (Add Proof
 * Set/Chain, step 6, and Verify Proof Sets and Chains, step 3.3). The empty list changes the JCS bytes.
 * With the published RDFC contexts, it adds no RDF statements.
 * https://www.w3.org/TR/2026/WD-vc-data-integrity-1.1-20261216/#add-proof-set-chain
 * https://www.w3.org/TR/2026/WD-vc-data-integrity-1.1-20261216/#verify-proof-sets-and-chains
 */
function selectInput(unsigned: Json, proofs: ReturnType<typeof indexProofs>, previousProof: Json, errorType: ProofError) {
  const dependencies: number[] = [];
  for(const id of new Set(asList(previousProof))) {
    if(typeof id !== 'string') throw new SuiteError(errorType, 'previousProof must be a string or a list of strings');
    const i = proofs?.byId.get(id);
    if(i === undefined) throw new SuiteError(errorType, `previousProof names no proof: ${id}`);
    if(i === null) throw new SuiteError(errorType, `previousProof names multiple proofs: ${id}`);
    dependencies.push(i);
  }
  // A single proof has no peers. Even `previousProof: []` leaves its input unchanged.
  if(!proofs) return { input: unsigned, dependencies };
  // Sign each matching proof once, in document order, without reordering the signed options.
  dependencies.sort((a, b) => a - b);
  const input = { ...unsigned, proof: dependencies.map(i => proofs.all[i]) };
  return { input, dependencies };
}

/** Pass undefined for Add Proof, or the existing list (even if empty) for Add Proof Set/Chain. */
export function inputDocumentOf(document: Json, allProofs: Json[] | undefined, proof: Json): Json {
  const { proof: _, ...unsigned } = document;
  return clone(selectInput(unsigned, indexProofs(allProofs), proof.previousProof, 'PROOF_GENERATION_ERROR').input);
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
 * Add one proof to a document. Without a `proof` member, use Add Proof: the proof signs the document as it is and
 * becomes the value of `proof`. Otherwise, use Add Proof Set/Chain: the result is a list. Start a set with
 * `proof: []`, because a `bip340-jcs-2025` proof from Add Proof does not verify in a list.
 * https://www.w3.org/TR/2026/WD-vc-data-integrity-1.1-20261216/#add-proof
 */
export async function addProof(document: Json, options: Json, signer: Signer, documentLoader: DocumentLoader): Promise<AddProofResult> {
  const securedDocument = clone(document);
  const existing = securedDocument.proof === undefined ? undefined : asList(securedDocument.proof);
  const snapshot = clone(options);
  checkProofFields(snapshot, 'PROOF_GENERATION_ERROR');
  if(snapshot.id !== undefined && existing?.some(p => p?.id === snapshot.id)) {
    throw new SuiteError('PROOF_GENERATION_ERROR', `duplicate proof id: ${snapshot.id}`);
  }
  const inputDocument = inputDocumentOf(securedDocument, existing, snapshot);
  const { proof, trace } = await createProof(inputDocument, snapshot, signer, documentLoader);
  securedDocument.proof = existing ? [...existing, proof] : proof;
  return { proof, inputDocument, securedDocument, trace };
}

/**
 * A proof requires every predecessor to verify, even if its own signature checks out.
 * Process predecessors before dependents without assuming document order or recursing.
 * https://www.w3.org/TR/2026/WD-vc-data-integrity-1.1-20261216/#dfn-previousproof
 */
function chainResults(checks: VerifyResult[], dependencies: number[][]): VerifyResult[] {
  const results = checks.slice();
  const dependents = checks.map((): number[] => []);
  const remaining = dependencies.map(parents => parents.length);
  const ready: number[] = [];
  for(const [i, parents] of dependencies.entries()) {
    if(!parents.length) ready.push(i);
    for(const parent of parents) dependents[parent].push(i);
  }

  function fail(i: number, reason: string) {
    const error = `PROOF_VERIFICATION_ERROR: ${reason}`;
    results[i] = { verified: false, verifiedDocument: null, error, trace: checks[i].trace };
  }
  while(ready.length) {
    const i = ready.pop()!;
    for(const child of dependents[i]) {
      if(!results[i].verified && results[child].verified) fail(child, 'a previous proof did not verify');
      if(--remaining[child] === 0) ready.push(child);
    }
  }
  // Only cycles and proofs that depend on them remain.
  for(const [i, count] of remaining.entries()) {
    if(count > 0) fail(i, 'cyclic previousProof dependency');
  }
  return results;
}

/**
 * Generator results in document order: `checks` are independent checks, `results` include
 * dependencies. The combined boolean requires a nonempty set and no failed results.
 * The generator does not return a combined document or media type.
 */
export async function verifyProofs(securedDocument: Json, documentLoader: DocumentLoader) {
  const { proof: proofs, ...unsigned } = clone(securedDocument);
  const all = asList(proofs);
  const indexed = Array.isArray(proofs) ? indexProofs(proofs) : undefined;
  const checks: VerifyResult[] = [];
  const dependencies = all.map((): number[] => []);
  for(const [i, proof] of all.entries()) {
    try {
      checkProofFields(proof, 'PROOF_VERIFICATION_ERROR');
      if(indexed?.byId.get(proof.id) === null) {
        throw new SuiteError('PROOF_VERIFICATION_ERROR', `duplicate proof id: ${proof.id}`);
      }
      const selection = selectInput(unsigned, indexed, proof.previousProof, 'PROOF_VERIFICATION_ERROR');
      dependencies[i] = selection.dependencies;
      checks.push(await verifyProofOf(selection.input, proof, documentLoader));
    } catch(e) {
      checks.push({ verified: false, verifiedDocument: null, error: String((e as Error).message), trace: {} });
    }
  }
  const results = chainResults(checks, dependencies);
  return { verified: results.length > 0 && results.every(r => r.verified), results, checks };
}
