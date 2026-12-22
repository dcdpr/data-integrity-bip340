## Data Integrity BIP340 Cryptosuites

This specification describes two Data Integrity cryptographic suites,
`bip340-jcs-2025` and `bip340-rdfc-2025`, for use when creating or verifying a
digital signature with the Schnorr signature algorithm for secp256k1 (BIP340).

We encourage contributions meeting the
[Contribution Guidelines](CONTRIBUTING.md). While we prefer the creation of
issues and Pull Requests in the GitHub repository, discussions also occur on the
[public-credentials](http://lists.w3.org/Archives/Public/public-credentials/) mailing list.

Draft specification: https://dcdpr.github.io/data-integrity-bip340/


# Test Vectors

The test vectors are in [`TestVectors/`](TestVectors/README.md), in 2 sets. The files of the first set, `v0.1.0`, were generated using the following library: https://github.com/LegReq/bip340-cryptosuite-test-vectors

The generator in [`tools/vectors/generator/`](tools/vectors/generator/README.md) makes the second set, `v0.2.0`.

