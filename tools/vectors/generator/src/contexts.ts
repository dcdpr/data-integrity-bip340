/** A JSON-LD document loader for the pinned contexts of `tools/vectors/contexts/`. It makes no network request. */
import { sha256 } from '@noble/hashes/sha2.js';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { type Json, clone, hex } from './util.ts';

export type DocumentLoader = (url: string) => Promise<{ contextUrl: null; documentUrl: string; document: Json }>;

/** Read `manifest.json` of the directory, check the SHA-256 digest of each context file, and return the loader. */
export function pinnedDocumentLoader(contextDir: string): DocumentLoader {
  const manifest = JSON.parse(readFileSync(join(contextDir, 'manifest.json'), 'utf8'));
  const contexts = new Map<string, Json>();
  for(const entry of manifest.contexts) {
    const raw = readFileSync(join(contextDir, entry.file));
    if(hex(sha256(new Uint8Array(raw))) !== entry.sha256) {
      throw new Error(`the digest of a pinned context differs from the manifest: ${entry.url}`);
    }
    contexts.set(entry.url, JSON.parse(raw.toString('utf8')));
  }
  return async (url: string) => {
    if(!contexts.has(url)) throw new Error(`the context is not pinned: ${url}`);
    return { contextUrl: null, documentUrl: url, document: clone(contexts.get(url)) };
  };
}
