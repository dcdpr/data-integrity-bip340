/**
 * Types for the package `jsonld`, which has no type declarations. The package `@types/jsonld` describes an
 * earlier version: it does not have the algorithm `RDFC-1.0`. This file declares only the function that
 * the generator calls, with the options that the generator gives.
 */
declare module 'jsonld' {
  const jsonld: {
    canonize(
      input: unknown,
      options: {
        algorithm: 'RDFC-1.0';
        format: 'application/n-quads';
        documentLoader: (url: string) => Promise<{ contextUrl: null; documentUrl: string; document: unknown }>;
        safe: true;
      },
    ): Promise<string>;
  };
  export default jsonld;
}
