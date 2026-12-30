/**
 * Keys: Multikey encoding of secp256k1 keys, and `did:key` verification methods.
 * This layer is outside the cryptosuite algorithms.
 */
import { schnorr, secp256k1 } from '@noble/curves/secp256k1.js';
import { base58 } from '@scure/base';
import { type Bytes, type Json, concat, equalBytes, SuiteError } from './util.ts';

/** Multicodec header of a secp256k1 public key (33-byte compressed form). */
const PUBLIC_HEADER = Uint8Array.of(0xe7, 0x01);
/** Multicodec header of a secp256k1 secret key (32 bytes). */
const SECRET_HEADER = Uint8Array.of(0x81, 0x26);

/** Decode a base58-btc Multibase value (header `z`). */
export function multibaseDecode(value: Json): Bytes {
  if(typeof value !== 'string' || !value.startsWith('z')) {
    throw new SuiteError('PROOF_VERIFICATION_ERROR', 'the value is not a base58-btc Multibase string');
  }
  return base58.decode(value.slice(1));
}

/** Encode bytes as a base58-btc Multibase value (header `z`). */
export const multibaseEncode = (bytes: Bytes): string => 'z' + base58.encode(bytes);

export type KeyPair = {
  /** The 32-byte secret key `sk`. */
  secretKey: Bytes;
  secretKeyMultibase: string;
  /** The 33-byte compressed public key. The first byte gives the parity of the Y coordinate. */
  publicKey: Bytes;
  /** The Multikey of `publicKey`. */
  publicKeyMultibase: string;
  /** The `did:key` verification method of `publicKeyMultibase`. */
  verificationMethod: string;
  /** True if the Y coordinate of the public key is even (first byte `02`). */
  evenY: boolean;
};

/** The `did:key` verification method of a public Multikey: `did:key:<key>#<key>`. */
export const didKeyVerificationMethod = (publicKeyMultibase: string): string => `did:key:${publicKeyMultibase}#${publicKeyMultibase}`;

/** Make a key pair from a secret Multikey. The public key is computed, not read. */
export function keyPairFromSecret(secretKeyMultibase: string): KeyPair {
  const raw = multibaseDecode(secretKeyMultibase);
  if(raw.length !== 34 || !equalBytes(raw.slice(0, 2), SECRET_HEADER)) {
    throw new Error('the value is not a secp256k1 secret Multikey');
  }
  const secretKey = raw.slice(2);
  const compressed = secp256k1.getPublicKey(secretKey, true);
  // The x-only key of BIP340 must be the last 32 bytes of the compressed key.
  if(!equalBytes(compressed.slice(1), schnorr.getPublicKey(secretKey))) {
    throw new Error('the x-only public key differs from the compressed public key');
  }
  const publicKeyMultibase = multibaseEncode(concat(PUBLIC_HEADER, compressed));
  return {
    secretKey,
    secretKeyMultibase,
    publicKey: compressed,
    publicKeyMultibase,
    verificationMethod: didKeyVerificationMethod(publicKeyMultibase),
    evenY: compressed[0] === 0x02,
  };
}

/** Retrieve the 33-byte public key data of a `did:key` verification method. */
export function retrievePublicKeyBytes(verificationMethod: Json): Bytes {
  if(typeof verificationMethod !== 'string') {
    throw new SuiteError('INVALID_VERIFICATION_METHOD', 'verificationMethod must be a string');
  }
  // The key is a base58-btc Multibase value, and the fragment repeats it.
  const match = /^did:key:(z[1-9A-HJ-NP-Za-km-z]+)#\1$/.exec(verificationMethod);
  if(!match) {
    throw new SuiteError('INVALID_VERIFICATION_METHOD', `verificationMethod ${verificationMethod}`);
  }
  const raw = multibaseDecode(match[1]);
  const key = raw.subarray(PUBLIC_HEADER.length);
  if(!equalBytes(raw.subarray(0, PUBLIC_HEADER.length), PUBLIC_HEADER) || !secp256k1.utils.isValidPublicKey(key, true)) {
    throw new SuiteError('INVALID_VERIFICATION_METHOD', 'the key is not a compressed secp256k1 public Multikey');
  }
  return key;
}
