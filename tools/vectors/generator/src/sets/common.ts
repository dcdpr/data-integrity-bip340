/** The result of one check made while building a vector set. */
export type Check = { ok: boolean; id: string; detail: string };

export const TYPE = 'DataIntegrityProof';
export const PURPOSE = 'assertionMethod';
export const RDFC = 'bip340-rdfc-2025';
export const JCS = 'bip340-jcs-2025';
