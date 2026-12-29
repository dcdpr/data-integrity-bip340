/** Types and byte helpers of the vector generator. */
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';

export type Json = any;
export type Bytes = Uint8Array;

export const utf8 = (s: string): Bytes => new TextEncoder().encode(s);
/** Lowercase hexadecimal text of the bytes. */
export const hex = (b: Bytes): string => bytesToHex(b);
/** The bytes of a hexadecimal string (uppercase or lowercase). */
export const unhex = (s: string): Bytes => hexToBytes(s);
export const clone = <T>(v: T): T => structuredClone(v);

export function concat(a: Bytes, b: Bytes): Bytes {
  const out = new Uint8Array(a.length + b.length);
  out.set(a);
  out.set(b, a.length);
  return out;
}

export function equalBytes(a: Bytes, b: Bytes): boolean {
  return a.length === b.length && a.every((v, i) => v === b[i]);
}

/** An error of an algorithm. `type` is the error name of VC Data Integrity. */
export class SuiteError extends Error {
  constructor(public type: string, message: string) {
    super(`${type}: ${message}`);
  }
}
