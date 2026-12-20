# Contributing to the Data Integrity BIP340 Cryptosuites

This repository has the specification of the cryptosuites `bip340-jcs-2025`
and `bip340-rdfc-2025` (`index.html`), their test vectors (`TestVectors/`),
and the tools that check both (`tools/`).

## Issues

Open a GitHub issue for each problem or proposal. Name the section of
`index.html` or the test vector file. Quote the text, or give the bytes,
that you think are wrong.

## Pull requests

1. Keep each pull request to one topic.
2. Say in the description if the change alters the bytes that are signed, a
   key encoding, or which proofs verify.
3. Make sure that the checks pass. The workflows `spec` and `vectors` run
   them on each pull request.
   [TestVectors/README.md](TestVectors/README.md) gives the commands for the
   test vectors, and `.github/workflows/spec.yml` has the commands for the
   specification.
4. If you are not the only author of a pull request, name all authors in the
   description.

## License and conduct

[LICENSE.md](LICENSE.md) gives the license of the documents in this
repository. [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) applies to all activity
here.
