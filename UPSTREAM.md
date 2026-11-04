# Upstream sync log

This specification started from the files of the W3C specification
[Data Integrity EdDSA Cryptosuites](https://github.com/w3c/vc-di-eddsa)
(`w3c/vc-di-eddsa`). It uses the algorithms of
[Verifiable Credential Data Integrity](https://github.com/w3c/vc-data-integrity)
(`w3c/vc-data-integrity`). The 2 upstream documents continue to change. This
log records which upstream changes were examined and what this specification
did with each.

## How to update the log

Update the log before each release.

1. In a clone of the upstream repository, list the commits to `index.html`
   after the "Checked to" commit:
   `git log --reverse --format='%h %as %s' <checked to>..origin/main -- index.html`
2. Add one row for each commit, with a status and a reason.
3. Move "Checked to" to the last commit of the list.

The status is one of these values:

- `adopted`: this specification has the change. The reason names the commit
  or the pull request of this repository.
- `not applicable`: the change is specific to the upstream document or to the
  W3C process.
- `superseded`: a later upstream commit removed the change.
- `open`: this specification did not act on the change, or the change is not
  examined yet. The reason says which.

The date of a row is the author date of the upstream commit.

## vc-di-eddsa

- Fork point: `cf987a4` (2024-10-19). The first commit of this repository
  holds the files of that commit.
- Checked to: `07cb4c5` (2026-12-14), the last upstream commit to `index.html`
  on 2026-12-20.

The table has one row for each upstream commit to `index.html` after the fork
point.

| Upstream commit | Date | Change | Status | Reason |
|---|---|---|---|---|
| `dd2ca81` | 2024-11-22 | Funding note in the acknowledgements | not applicable | The note is about the funding of the EdDSA specification. |
| `5df6cf5` | 2024-12-13 | Candidate Recommendation dates; anchors `Multikey` and `add-proof-set-chain`; Multibase link | adopted | `a67a95a` has the 2 anchors and the Multibase link. The dates are W3C process. |
| `8fe612f` | 2025-01-02 | Employment authorization document test vector | not applicable | The vector is an EdDSA vector. |
| `ceb27b1` | 2025-01-19 | Acknowledgements | not applicable | The list names the contributors of the EdDSA specification. |
| `fb1d514` | 2025-01-19 | Editors and authors | not applicable | The list names the editors and authors of the EdDSA specification. |
| `f0f963d` | 2025-02-02 | Proposed Recommendation preparation | not applicable | W3C process. |
| `8e2b38b` | 2025-02-17 | Text and references of the key retrieval steps | not applicable | The signature and verification functions of this specification take the key bytes as inputs. They have no retrieval step. |
| `0b30acc` | 2025-02-04 | Controller document references changed to `cid-1.0` | adopted | `a67a95a` removed the last `controller-document` reference. |
| `ac603c8` | 2025-02-04 | Related document name "Controlled Identifiers v1.0" | adopted | `a67a95a`. |
| `63e3e50` | 2025-02-17 | Citation key `CID` in place of `cid-1.0` | adopted | The citations use the key `CID`. |
| `d55652a` | 2025-02-17 | Proposed Recommendation information | not applicable | W3C process, and the editors and the revision history of the EdDSA specification. |
| `8f96b0b` | 2025-02-23 | Warning about the `@context` step of JCS proofs | superseded | Upstream removed the note in `3cf6631`. |
| `03a6f7d` | 2025-02-23 | Reference of the public key retrieval step changed to `CID` | not applicable | See `8e2b38b`. |
| `2e9f868` | 2025-04-25 | Errata link | not applicable | W3C process. |
| `e2d2f19` | 2025-04-27 | Recommendation preparation | not applicable | W3C process. |
| `abb673e` | 2025-05-15 | Version 1.1 of the EdDSA specification; related links changed to the 1.1 and 2.1 documents | open | The title, the short name, and the status are those of the EdDSA specification. The list "Related Specifications" of this specification still names the earlier version of 4 documents. |
| `d7483de` | 2026-08-19 | Editor notes that mark the sections to change for the common algorithms | superseded | Upstream removed the notes in `3cf6631`. |
| `3cf6631` | 2026-08-19 | VC Data Integrity 1.1 reference; cryptosuite parameters; common algorithms in place of the algorithms of each cryptosuite | adopted | Pull request 26 for `bip340-rdfc-2025`, pull request 27 for `bip340-jcs-2025`. |
| `9bf436d` | 2026-08-20 | Link to `eddsa-rdfc-2022` | not applicable | The link is an EdDSA link. |
| `13e7070` | 2026-08-24 | Spelling in the EdDSA parameter text | not applicable | This specification does not have these sentences. |
| `ffab8dd` | 2026-12-04 | `injectContext` and `hoistContext` set to `true` for `eddsa-jcs-2022` | adopted | `4273fc4` sets the 2 parameters to `true` for `bip340-jcs-2025`. |
| `07cb4c5` | 2026-12-14 | Cryptosuites `eddsa-rdfc-2026` and `eddsa-jcs-2026` for Ed448 | not applicable | The cryptosuites are EdDSA cryptosuites. |

## VC Data Integrity

This specification cites 2 versions of VC Data Integrity:

- Version 1.1, W3C Working Draft of 2026-12-16
  (<https://www.w3.org/TR/2026/WD-vc-data-integrity-1.1-20261216/>), for the
  section "Cryptosuite Common Algorithms".
- Version 1.0, W3C Recommendation of 2025-05-15
  (<https://www.w3.org/TR/2025/REC-vc-data-integrity-20250515/>), for each
  other citation.

The version 1.1 citation names a dated draft. The date is in the `localBiblio`
entry of `index.html` and in `tools/spec/make_anchors.py`, which makes the
anchor lists for the link check. A new upstream draft has no effect until a
commit changes the date.

- Upstream: the editor's draft of version 1.1. The last upstream commit to
  `index.html` on 2026-12-20 is `5151aec` (2026-12-16).
- Checked to: the Working Draft of 2026-12-16, for the section "Cryptosuite
  Common Algorithms" only. That draft has the upstream changes to `5151aec`.
- The upstream commits to the other sections are not examined.

Pull request 26 adopted the common algorithms from the Working Draft of
2026-11-16. The table has the later upstream changes to the common algorithms.

| Upstream commit | Date | Change | Status | Reason |
|---|---|---|---|---|
| `821842f` | 2026-12-07 | Parameters `injectContext` and `hoistContext` for the `@context` steps of JCS proofs | adopted | `4273fc4` sets the 2 parameters to `true` for `bip340-jcs-2025`. `bip340-rdfc-2025` keeps the default value `false`. |
| `60381a9` | 2026-12-11 | New definition of `proofEncoding` | superseded | `12b2be0` reverted the change on the same day. |
| `5151aec` | 2026-12-16 | Values of `proofEncoding` defined; `base64` renamed to `base64url` | adopted | The 2 cryptosuites use the value `base58`, which keeps its name. `4273fc4` cites the draft that has the definition. |
