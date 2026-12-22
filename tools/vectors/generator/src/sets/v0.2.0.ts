/**
 * The vector set `v0.2.0`: the test vectors that this generator defines for `bip340-rdfc-2025` and
 * `bip340-jcs-2025`.
 *
 * Build the set in memory from the definitions below. Derive the public keys from the test secret keys
 * and build the unsigned documents without reading `TestVectors/`.
 *
 * Each case states its expected result. The builder runs Verify Proof on the case, and a different result is a
 * failed check, so `generate.ts` writes nothing.
 */
import { schnorr } from '@noble/curves/secp256k1.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { base64urlnopad } from '@scure/base';
import canonicalize from 'canonicalize';
import type { DocumentLoader } from '../contexts.ts';
import { type SetFile, jsonFile } from '../fileset.ts';
import {
  type KeyPair, didKeyVerificationMethod, keyPairFromSecret, multibaseDecode, multibaseEncode, retrievePublicKeyBytes,
} from '../keys.ts';
import { addProof, verifyProofs } from '../proof-sets.ts';
import { CONTEXT_CHECK, PARAMETERS, bip340Signer, canonical, isDateTime, startsWithAllValues } from '../suite.ts';
import { type Bytes, type Json, clone, concat, hex, utf8 } from '../util.ts';
import { type Check, JCS, PURPOSE, RDFC, TYPE } from './common.ts';

export const SET_NAME = 'v0.2.0';

const SUITES = { rdfc: RDFC, jcs: JCS };
const CREATED = '2025-01-01T00:00:00Z';
const V2 = 'https://www.w3.org/ns/credentials/v2';
const EXAMPLES = 'https://www.w3.org/ns/credentials/examples/v2';

/**
 * The secret keys. These are test keys: 32 equal bytes each. Each public key is computed from the secret key,
 * and `evenY` states the parity that the computed key must have.
 */
const KEYS: Record<string, { secretKeyMultibase: string; evenY: boolean }> = {
  key1: { secretKeyMultibase: 'z3vLU8jFufNkg167RhALM8yhnPS1V6vgTnQW7dbZu1S6TsNy', evenY: true },  // 32 bytes 02
  key2: { secretKeyMultibase: 'z3vLU4oxmMuk5hntHbupuqenVWfFEwiUniigZDvuqdPViY4G', evenY: false }, // 32 bytes 01
  key3: { secretKeyMultibase: 'z3vLUCeZ3xqmGJPLZnQqnSJd5GCmjG8t8r6Kg3GDxPUhDChg', evenY: true },  // 32 bytes 03
  key4: { secretKeyMultibase: 'z3vLUGZrCGJmrbgZhsfMDjdYN8yXyRM5oun9ESvt1mXHxY2P', evenY: false }, // 32 bytes 04
};

/** The document of the `v0.1.0` vectors. */
const CREDENTIAL: Json = {
  '@context': [V2, EXAMPLES],
  id: 'urn:uuid:58172aac-d8ba-11ed-83dd-0b3aef56cc33',
  type: ['VerifiableCredential', 'AlumniCredential'],
  name: 'Alumni Credential',
  description: 'A minimum viable example of an Alumni Credential.',
  issuer: 'https://vc.example/issuers/5678',
  validFrom: '2023-01-01T00:00:00Z',
  credentialSubject: { id: 'did:example:abcdefgh', alumniOf: 'The School of Examples' },
};
const { '@context': _context, ...CREDENTIAL_NO_CONTEXT } = CREDENTIAL;

const DOCUMENTS: Record<string, Json> = {
  'credential': CREDENTIAL,
  // The text includes 2-, 3- and 4-byte UTF-8 characters. Keep both spellings of é:
  // e followed by a combining acute accent and the single precomposed character.
  'credential-non-ascii': {
    ...CREDENTIAL,
    name: 'Dipl\u00f4me d\u2019ancien \u00e9l\u00e8ve',
    description: 'Za\u017c\u00f3\u0142\u0107 g\u0119\u015bl\u0105 ja\u017a\u0144. \u5352\u696d\u8a3c\u660e\u66f8 \u{1f393}. e\u0301 and \u00e9 are different text.',
    credentialSubject: { id: 'did:example:abcdefgh', alumniOf: 'H\u00f8gskolen i \u00d8stfold' },
  },
  // Only the credentials v2 context, without the examples context or its terms.
  'credential-minimal': {
    '@context': [V2],
    id: 'urn:uuid:58172aac-d8ba-11ed-83dd-0b3aef56cc33',
    type: ['VerifiableCredential'],
    issuer: 'https://vc.example/issuers/5678',
    validFrom: '2023-01-01T00:00:00Z',
    credentialSubject: { id: 'did:example:abcdefgh' },
  },
  // JCS input: the base credential with its `@context` member omitted.
  'credential-no-context': CREDENTIAL_NO_CONTEXT,
};

/**
 * The first failing step in this generator and the error that identifies it.
 * https://www.w3.org/TR/2026/WD-vc-data-integrity-1.1-20261216/#verify-proof-0
 * https://www.w3.org/TR/2026/WD-vc-data-integrity-1.1-20261216/#verify-proof-sets-and-chains
 * https://www.w3.org/TR/vc-data-integrity/#securing-data-losslessly
 * https://dcdpr.github.io/data-integrity-bip340/#multikey
 * https://dcdpr.github.io/data-integrity-bip340/#verification-function
 */
const FAILURES = {
  decode: {
    step: 'Verify Proof, step 4: proofValue is not a base58-btc Multibase value',
    error: /base58-btc Multibase/,
  },
  context: {
    step: 'Verify Proof, step 5: the @context of the document does not start with the @context of the proof',
    error: new RegExp(`^${CONTEXT_CHECK}$`),
  },
  droppedData: {
    step: 'Verify Proof, step 6 (Transformation): JSON-LD processing drops data',
    error: /^Safe mode validation error/,
  },
  created: {
    step: 'Verify Proof, step 7 (Proof Configuration, step 3): created is not a valid XSD dateTime',
    error: /^INVALID_PROOF_DATETIME/,
  },
  publicKey: {
    step: 'Verify Proof, step 9: the verification method does not give a compressed secp256k1 public key',
    error: /^INVALID_VERIFICATION_METHOD/,
  },
  bip340: {
    step: 'Verification Function, step 3: BIP340 Verify gives false',
    error: /^BIP340 Verify gives false$/,
  },
  previousProof: {
    step: 'Verify Proof Sets and Chains, step 3.2: previousProof names a proof that the document does not have',
    error: /previousProof names no proof/,
  },
};

/** The expected result of a case. By default, the case verifies. */
type Outcome = {
  /** The case must not verify: the step that rejects it, and the cause in words. */
  reject?: { failure: keyof typeof FAILURES; cause: string };
  /** The result with the `@context` steps of `v0.1.0`, if it differs. */
  earlier?: boolean;
  /** For a list, direct checks in document order. Lookup must succeed; dependency results are not included. */
  proofs?: boolean[];
  /** Expected results after requiring the named proofs to verify, if different. Not a manifest field. */
  withDependencies?: boolean[];
};

/** What a case signs, and how. The defaults give the base case: the credential, signed with `key1`. */
type CreateCase = Outcome & {
  purpose: string;
  /** The name of a document in `DOCUMENTS`. */
  document?: string;
  key?: string;
  /** Repeat this byte 32 times (00 in the base case). Otherwise use SHA-256 of `aux_rand of v0.2.0/<case-id>`. */
  aux?: number;
  /** Proof options to add or replace. The value `undefined` removes one. */
  options?: Json;
  /** Start a proof set: put the first proof in a list. */
  newSet?: boolean;
  /** The case whose secured document gets this proof. */
  to?: string;
};

/** A change to the secured document of the case `from`, made after signing. */
type DeriveCase = Outcome & { purpose: string; from: string; change: string; edit: (document: Json) => Json | void };

export type BuiltV020 = { files: SetFile[]; checks: Check[]; cases: Json[] };

const auxOf = (id: string, fill?: number): Bytes =>
  fill === undefined ? sha256(utf8(`aux_rand of ${SET_NAME}/${id}`)) : new Uint8Array(32).fill(fill);

/** The verification method of a key pair, with another first byte in the 33-byte public key data. */
const withFirstByte = (key: KeyPair, byte: number): string =>
  didKeyVerificationMethod(multibaseEncode(Uint8Array.of(0xe7, 0x01, byte, ...key.publicKey.slice(1))));

/**
 * Sign the specified input without the checks of Create Proof. A correct signature on that input keeps a
 * signature failure from masking a missing check.
 */
export async function signUnchecked(
  document: Json, options: Json, secretKey: Bytes, auxRand: Bytes, documentLoader: DocumentLoader,
): Promise<Json> {
  const { canonScheme, injectContext } = PARAMETERS[options.cryptosuite];
  const context = document['@context'] === undefined ? {} : { '@context': document['@context'] };
  const hash = async (value: Json) => sha256(utf8(await canonical(value, canonScheme, documentLoader)));
  const hashData = concat(await hash({ ...options, ...context }), await hash(document));
  const signature = schnorr.sign(sha256(hashData), secretKey, auxRand);
  return { ...options, ...(injectContext ? context : {}), proofValue: multibaseEncode(signature) };
}

const reversed = (o: Json): Json => Object.fromEntries(Object.entries(o).reverse());

/**
 * Run the `@context` steps of v0.1.0 JCS with the current key rules. Both texts check the same ordered prefix.
 * v0.1.0 hashes the options as received, even when only the document has an `@context`.
 * https://github.com/dcdpr/data-integrity-bip340/blob/v0.1.0/index.html#L927-L1136
 */
export function verifyEarlierJcs({ proof, ...document }: Json): boolean {
  const { proofValue, ...options } = proof;
  const hash = (value: Json) => sha256(utf8(canonicalize(value) as string));
  try {
    const proofBytes = multibaseDecode(proofValue);
    if(options['@context'] !== undefined) {
      if(!startsWithAllValues(document, options['@context'])) return false;
      document['@context'] = options['@context'];
    }
    if(options.type !== TYPE || options.cryptosuite !== JCS) return false;
    if(options.created !== undefined && !isDateTime(options.created)) return false;
    const m = sha256(concat(hash(options), hash(document)));
    return schnorr.verify(proofBytes, m, retrievePublicKeyBytes(options.verificationMethod).slice(-32));
  } catch {
    return false;
  }
}

export async function buildV020(documentLoader: DocumentLoader): Promise<BuiltV020> {
  const files: SetFile[] = [];
  const checks: Check[] = [];
  const cases: Json[] = [];
  const out = (path: string, bytes: Bytes) => { files.push({ path, bytes, cls: 'generated' }); };
  const check = (ok: boolean, id: string, detail: string) => { checks.push({ ok, id, detail }); };

  // ---- Keys and documents.
  const keys: Record<string, KeyPair> = {};
  const keyFile: Json = {};
  for(const [name, def] of Object.entries(KEYS)) {
    const k = keyPairFromSecret(def.secretKeyMultibase);
    keys[name] = k;
    const publicKey = hex(k.publicKey);
    check(k.evenY === def.evenY, `K-PARITY:${name}`, `public key ${publicKey}: expected ${def.evenY ? 'even' : 'odd'} Y, got ${k.evenY ? 'even' : 'odd'} Y`);
    keyFile[name] = {
      secretKeyMultibase: k.secretKeyMultibase,
      publicKeyMultibase: k.publicKeyMultibase,
      verificationMethod: k.verificationMethod,
      secretKey: hex(k.secretKey),
      publicKey,
      evenY: k.evenY,
    };
  }
  out('keys.json', jsonFile({ note: 'Test keys. Each secret key is public. Do not use these keys for another purpose.', keys: keyFile }));
  for(const [name, value] of Object.entries(DOCUMENTS)) out(`documents/${name}.json`, jsonFile(value));

  for(const [tag, suite] of Object.entries(SUITES)) {
    const secured = new Map<string, Json>();

    /** Proof options in the member order of the `v0.1.0` vectors. JSON drops the `undefined` members. */
    const optionsOf = (overrides: Json, key = 'key1'): Json => {
      // Reserve the position of id, then omit undefined members before signing, not just when writing JSON.
      const options: Json = {
        type: TYPE, id: undefined, cryptosuite: suite, created: CREATED,
        verificationMethod: keys[key].verificationMethod, proofPurpose: PURPOSE, ...overrides,
      };
      for(const name of Object.keys(options)) {
        if(options[name] === undefined) delete options[name];
      }
      return options;
    };

    /** Add a case to the manifest, and compare its expected result with Verify Proof. */
    const addCase = async (
      name: string, purpose: string, document: Json, origin: Json, { reject, earlier, proofs, withDependencies }: Outcome,
    ) => {
      const id = `${tag}-${name}`;
      const path = `cases/${id}/secured.json`;
      out(path, jsonFile(document));
      secured.set(name, document);
      const result = await verifyProofs(document, documentLoader);
      const verified = reject === undefined;
      check(result.verified === verified, `V-RESULT:${id}`, `Verify Proof gives ${result.verified}, expected ${verified}`);
      if(reject) {
        const errors = result.checks.filter(r => !r.verified).map(({ error, trace }) => {
          // JSON-LD can report the same error when canonicalizing the document or the proof configuration.
          if(trace.transformedDocument !== undefined && error && FAILURES.droppedData.error.test(error)) {
            return `Proof Configuration: ${error}`;
          }
          return error ?? (trace.m ? 'BIP340 Verify gives false' : 'no verification message');
        });
        const matches = errors.length > 0 && errors.every(e => FAILURES[reject.failure].error.test(e));
        check(matches, `V-STEP:${id}`, `expected ${reject.failure}, got: ${errors.join('; ') || 'no failed proof'}`);
      }
      if(suite === JCS && !Array.isArray(document.proof)) {
        const got = verifyEarlierJcs(document);
        check(got === (earlier ?? verified), `V-EARLIER:${id}`, `Verify Proof of v0.1.0 gives ${got}, expected ${earlier ?? verified}`);
      }
      const checkProofs = (label: string, results: typeof result.checks, expected: boolean[]) => {
        const actual = results.map(r => r.verified);
        const ok = actual.length === expected.length && actual.every((value, i) => value === expected[i]);
        check(ok, `${label}:${id}`, `the proofs give ${actual}, expected ${expected}`);
      };
      checkProofs('V-PROOFS', result.checks, proofs ?? [verified]);
      // The combined result is already false if a predecessor failed. Check its dependents explicitly.
      if(proofs) checkProofs('V-CHAIN', result.results, withDependencies ?? proofs);
      // JSON drops the `undefined` members.
      cases.push({
        id, cryptosuite: suite, purpose, secured: path, ...origin, verified,
        proofs,
        verifiedEarlierText: earlier,
        error: reject && { step: FAILURES[reject.failure].step, cause: reject.cause },
      });
    };

    /** Run Create Proof and record its inputs and intermediate values. */
    const create = async (name: string, c: CreateCase) => {
      const { document = 'credential', key = 'key1' } = c;
      const id = `${tag}-${name}`;
      const dir = `cases/${id}`;
      const options = optionsOf(c.options, key);
      const auxRand = auxOf(id, c.aux);
      const signer = bip340Signer(new Map([[options.verificationMethod, keys[key].secretKey]]), auxRand);
      const start = c.newSet ? { ...DOCUMENTS[document], proof: [] } : DOCUMENTS[document];
      const target = c.to === undefined ? start : secured.get(c.to);
      const { proof, trace, inputDocument, securedDocument } = await addProof(target, options, signer, documentLoader);
      // In a set or chain, the proof signs a `proof` list: the proofs that it names, or an empty list.
      const inList = inputDocument.proof !== undefined;
      if(inList) out(`${dir}/inputDocument.json`, jsonFile(inputDocument));
      out(`${dir}/options.json`, jsonFile(options));
      // The .txt files hold exactly the bytes that are hashed.
      out(`${dir}/transformedDocument.txt`, utf8(trace.transformedDocument));
      out(`${dir}/canonicalProofConfig.txt`, utf8(trace.canonicalProofConfig));
      out(`${dir}/trace.json`, jsonFile({
        proofConfig: trace.proofConfig,
        proofConfigHash: hex(trace.proofConfigHash),
        transformedDocumentHash: hex(trace.transformedDocumentHash),
        hashData: hex(trace.hashData),
        m: hex(trace.m),
        auxRand: hex(auxRand),
        proofBytes: hex(trace.proofBytes),
        proofValue: proof.proofValue,
      }));
      await addCase(name, c.purpose, securedDocument, { create: {
        document: inList ? `${dir}/inputDocument.json` : `documents/${document}.json`,
        options: `${dir}/options.json`,
        transformedDocument: `${dir}/transformedDocument.txt`,
        canonicalProofConfig: `${dir}/canonicalProofConfig.txt`,
        trace: `${dir}/trace.json`,
        key,
        auxRand: hex(auxRand),
        addedTo: c.to && `${tag}-${c.to}`,
      } }, c);
    };

    const derive = async (name: string, c: DeriveCase) => {
      const base = secured.get(c.from);
      const copy = clone(base);
      const document = c.edit(copy) ?? copy;
      check(JSON.stringify(document) !== JSON.stringify(base), `D-CHANGED:${tag}-${name}`, `the document differs from ${tag}-${c.from}`);
      await addCase(name, c.purpose, document, { derivedFrom: `${tag}-${c.from}`, change: c.change }, c);
    };
    const editSignature = (change: (signature: Bytes) => string) => (document: Json) => {
      document.proof.proofValue = change(multibaseDecode(document.proof.proofValue));
    };

    /** Sign even when the document layer would reject the options. */
    const signInvalid = async (name: string, c: Outcome & { purpose: string; options: Json }) => {
      const { credential } = DOCUMENTS;
      // A missing reference leaves no matches. Keep a list in the output to exercise chain verification.
      const missing = c.options.previousProof !== undefined;
      const input = missing ? { ...credential, proof: [] } : credential;
      const auxRand = auxOf(`${tag}-${name}`);
      const proof = await signUnchecked(input, optionsOf(c.options), keys.key1.secretKey, auxRand, documentLoader);
      await addCase(name, c.purpose, { ...credential, proof: missing ? [proof] : proof }, {}, c);
    };

    // ---- Single proofs.
    await create('even-key', {
      aux: 0x00,
      purpose: 'The base case. The public key has an even Y coordinate, and aux_rand is 32 bytes of 00.',
    });
    await create('odd-key', {
      key: 'key2', aux: 0xff,
      purpose: 'The public key has an odd Y coordinate, and aux_rand is 32 bytes of FF.',
    });
    await create('no-created', {
      options: { created: undefined },
      purpose: 'The proof options have no created member.',
    });
    await create('non-ascii', {
      document: 'credential-non-ascii', key: 'key2',
      purpose: 'The document has text that is not ASCII. The hash input is the UTF-8 encoding of the canonical text, with no Unicode normalization.',
    });
    await create('parity-byte', {
      key: 'key2', options: { verificationMethod: withFirstByte(keys.key2, 0x02) },
      purpose: 'The public key data of key2 starts with 03, but the verification method gives it with 02. The Verification Function uses only the last 32 bytes, so the proof verifies. Three key pairs of the v0.1.0 vectors have the same mismatch.',
    });
    await create('minimal', {
      document: 'credential-minimal',
      purpose: 'A document with one context.',
    });

    // ---- The `@context` of the proof options, the proof, and the document.
    await create('options-with-context', {
      options: { '@context': [V2, EXAMPLES] },
      purpose: 'The proof options have the same @context as the document, and the proof keeps it. The proof configuration takes its @context from the document.',
    });
    if(suite === JCS) {
      await create('no-context', {
        document: 'credential-no-context',
        purpose: 'Neither the document nor the proof options have an @context, so the proof and the proof configuration have none.',
      });
      await create('no-context-options-with-context', {
        document: 'credential-no-context', options: { '@context': [V2, EXAMPLES] },
        purpose: 'The proof options have an @context, but the document has none. Create Proof signs the @context of the options, and Verify Proof rejects the result.',
        reject: { failure: 'context', cause: 'The proof has an @context, and the document has none.' },
      });
      await derive('proof-context-removed', {
        from: 'even-key', change: 'The proof has no @context.',
        edit: d => { delete d.proof['@context']; },
        purpose: 'The @context of the proof is removed after signing. The proof configuration takes its @context from the document, so the signed bytes do not change, and the proof verifies.',
        earlier: false,
      });
      await derive('proof-context-extended', {
        from: 'minimal', change: 'The @context of the proof has one more value at the end.',
        edit: d => { d.proof['@context'].push(EXAMPLES); },
        purpose: 'The @context of the proof gets a second value after signing. The @context of the document has only the first one.',
        reject: { failure: 'context', cause: 'The @context of the proof is not the signed value.' },
      });
    }
    await derive('proof-context-order', {
      from: 'options-with-context', change: 'The values in the @context of the proof are in the opposite order.',
      edit: d => { d.proof['@context'].reverse(); },
      ...(suite === JCS ? {
        purpose: 'The @context values of the proof change order after signing. They must be in the same order as in the document.',
        reject: { failure: 'context', cause: 'The @context of the proof is not the signed value.' },
      } : {
        purpose: 'The @context values of the proof change order after signing. Verify Proof does not use the @context of the proof, so the proof verifies.',
      }),
    });
    await derive('document-context-extended', {
      from: 'minimal', change: 'The @context of the document has one more value at the end.',
      edit: d => { d['@context'].push(EXAMPLES); },
      purpose: suite === JCS
        ? 'The @context of the document gets one more value after signing. It still starts with the @context of the proof, so Verify Proof uses the @context of the proof, and the proof verifies. The verified document has the @context of the proof.'
        : 'The @context of the document gets one more value after signing. The new context changes no term of this document, so the RDF datasets do not change, and the proof verifies.',
    });
    await derive('document-context-order', {
      from: 'even-key', change: 'The values in the @context of the document are in the opposite order.',
      edit: d => { d['@context'].reverse(); },
      ...(suite === JCS ? {
        purpose: 'The @context values of the document change order after signing. The @context must start with the values of the proof in the same order.',
        reject: { failure: 'context', cause: 'The @context of the document is not the signed value.' },
      } : {
        purpose: 'The @context values of the document change order after signing. The order of these two contexts changes no term, so the RDF datasets do not change, and the proof verifies.',
      }),
    });
    await derive('member-order', {
      from: 'even-key', change: 'The members of the document and of the proof are in the opposite order.',
      edit: ({ proof, ...rest }) => ({ proof: reversed(proof), ...reversed(rest) }),
      purpose: 'The member order of the JSON text changes after signing. The canonical forms do not change, so the proof verifies.',
    });

    // ---- Cases that must not verify.
    await derive('document-changed', {
      from: 'even-key', change: 'credentialSubject.alumniOf has another value.',
      edit: d => { d.credentialSubject.alumniOf = 'Another School'; },
      purpose: 'A value in the document changes after signing.',
      reject: { failure: 'bip340', cause: 'The document is not the signed document.' },
    });
    // The credentials v2 context has no term for this member, so JSON-LD processing drops it.
    await derive('undefined-member', {
      from: 'minimal', change: 'The document has the new member nickname, which its @context does not define.',
      edit: d => { d.nickname = 'Not signed'; },
      ...(suite === JCS ? {
        purpose: 'A member that the @context does not define is added after signing. JCS covers each member of the document.',
        reject: { failure: 'bip340', cause: 'The document is not the signed document.' },
      } : {
        purpose: 'A member that the @context does not define is added after signing. JSON-LD processing drops it, so the RDF dataset is still the signed one. A verifier must raise an error for dropped data.',
        reject: { failure: 'droppedData', cause: 'The proof does not protect the new member.' },
      }),
    });
    await derive('proof-option-changed', {
      from: 'even-key', change: 'proof.created is one second later.',
      edit: d => { d.proof.created = '2025-01-01T00:00:01Z'; },
      purpose: 'A proof option changes after signing.',
      reject: { failure: 'bip340', cause: 'The proof configuration is not the signed proof configuration.' },
    });
    await signInvalid('created-invalid', {
      options: { created: '2025-02-30T00:00:00Z' },
      purpose: 'The value of created is 30 February. The signature is correct for it.',
      reject: { failure: 'created', cause: 'The date does not exist, so created is not a valid XSD dateTime.' },
    });
    await derive('verification-method-changed', {
      from: 'even-key', change: 'proof.verificationMethod names key3.',
      edit: d => { d.proof.verificationMethod = keys.key3.verificationMethod; },
      purpose: 'The verification method changes to another key after signing.',
      reject: { failure: 'bip340', cause: 'The proof configuration is not the signed one, and the public key is not the key of the signer.' },
    });
    await signInvalid('public-key-first-byte', {
      options: { verificationMethod: withFirstByte(keys.key1, 0x04) },
      purpose: 'The public key data starts with 04 in place of 02. The last 32 bytes are the key of the signer, and the signature is correct for them.',
      reject: { failure: 'publicKey', cause: 'The first byte of a compressed public key is 02 or 03.' },
    });
    await create('wrong-secret-key', {
      key: 'key3', options: { verificationMethod: keys.key1.verificationMethod },
      purpose: 'key3 makes the signature, but the verification method names key1.',
      reject: { failure: 'bip340', cause: 'The public key is not the key of the signer.' },
    });
    const other = suite === JCS ? RDFC : JCS;
    await derive('cryptosuite-changed', {
      from: 'even-key', change: `proof.cryptosuite is ${other}.`,
      edit: d => { d.proof.cryptosuite = other; },
      purpose: 'The proof names the other cryptosuite after signing.',
      reject: { failure: 'bip340', cause: 'The proof configuration and the canonical forms are not the signed ones.' },
    });
    await derive('signature-changed', {
      from: 'even-key', change: 'The last bit of the signature is inverted.',
      edit: editSignature(sig => multibaseEncode(Uint8Array.of(...sig.slice(0, 63), sig[63] ^ 1))),
      purpose: 'One bit of the signature changes.',
      reject: { failure: 'bip340', cause: 'The signature is not a signature of the message.' },
    });
    await derive('signature-63-bytes', {
      from: 'even-key', change: 'proofValue encodes only the first 63 bytes of the signature.',
      edit: editSignature(sig => multibaseEncode(sig.slice(0, 63))),
      purpose: 'The signature is one byte too short.',
      reject: { failure: 'bip340', cause: 'A BIP340 signature has 64 bytes.' },
    });
    await derive('signature-65-bytes', {
      from: 'even-key', change: 'proofValue encodes the signature and an extra byte 00.',
      edit: editSignature(sig => multibaseEncode(concat(sig, Uint8Array.of(0)))),
      purpose: 'The signature is one byte too long.',
      reject: { failure: 'bip340', cause: 'A BIP340 signature has 64 bytes.' },
    });
    await derive('proof-value-base64url', {
      from: 'even-key', change: 'proofValue is the base64url Multibase encoding (header u) of the same signature.',
      edit: editSignature(sig => 'u' + base64urlnopad.encode(sig)),
      purpose: 'proofValue has the wrong Multibase encoding.',
      reject: { failure: 'decode', cause: 'proofValue must use base58-btc, with the header z.' },
    });

    // ---- A proof set (P1 and P2), and a proof chain (P3 names P1 and P2, and P4 names P3).
    const P1 = 'urn:uuid:11111111-1111-4111-8111-111111111111';
    const P2 = 'urn:uuid:22222222-2222-4222-8222-222222222222';
    const P3 = 'urn:uuid:33333333-3333-4333-8333-333333333333';
    await create('proof-set-1', {
      newSet: true, options: { id: P1 },
      purpose: 'The first proof of a proof set: P1, made with key1. The proof member is a list with one proof. P1 signs the document with an empty proof list.',
      proofs: [true],
    });
    await create('proof-set-2', {
      to: 'proof-set-1', key: 'key2', options: { id: P2 },
      purpose: 'A proof set: P1, and P2 made with key2. Each proof signs the document with an empty proof list.',
      proofs: [true, true],
    });
    await create('proof-chain-1', {
      to: 'proof-set-2', key: 'key3', options: { id: P3, created: '2025-01-02T00:00:00Z', previousProof: [P1, P2] },
      purpose: 'A proof chain: P3, made with key3, names P1 and P2 in a list. P3 signs the document together with P1 and P2.',
      proofs: [true, true, true],
    });
    await create('proof-chain-2', {
      to: 'proof-chain-1', key: 'key4', options: { created: '2025-01-03T00:00:00Z', previousProof: P3 },
      purpose: 'A longer proof chain: P4, made with key4, has no id and names P3 in a string. P4 signs the document together with P3 only.',
      proofs: [true, true, true, true],
    });
    await derive('proof-chain-previous-changed', {
      from: 'proof-chain-2', change: 'The created member of P2 is one second later.',
      edit: d => { d.proof[1].created = '2025-01-01T00:00:01Z'; },
      purpose: 'P2 changes after signing. P2 does not verify, and P3 does not verify because it signs P2. The signature of P4 is still correct, but P4 does not count as verified, because it names P3.',
      proofs: [true, false, false, true],
      withDependencies: [true, false, false, false],
      reject: { failure: 'bip340', cause: 'P2 is not the signed proof, and P3 signs the original P2.' },
    });
    await signInvalid('previous-proof-missing', {
      options: { previousProof: P1 },
      purpose: 'The lookup of previousProof fails before the signature check. Ignoring the missing proof and using an empty proof list would make the signature verify.',
      proofs: [false],
      reject: { failure: 'previousProof', cause: 'No proof of the document has the id that previousProof gives.' },
    });
  }

  out('manifest.json', jsonFile({
    set: SET_NAME,
    description: 'Test vectors of the cryptosuites bip340-rdfc-2025 and bip340-jcs-2025.',
    keys: 'keys.json',
    cases,
  }));
  return { files, checks, cases };
}
