# THREAT-MODEL (merkle-works)

**Spec version:** 0.1 (2026-12-13) · **Applies from:** merkle-works 0.1.3-rc1 ·
**Draft:** draft-ietf-plants-merkle-tree-certs-09 (see [SURVEY-plants-mtc.md](SURVEY-plants-mtc.md))

## 1. What is protected

- **Authenticity of a TLS server's certificate.** A relying party accepts an MTC only if its
  serial number is in none of the configured revoked ranges, its issuer is the configured CA
  ID, the inclusion proof evaluates to the subtree hash, and either that hash equals a
  configured trusted subtree's, or the CA cosigner and a quorum of trusted cosigners signed
  that subtree (MTC §2, §7; the draft's §7.2). A forged certificate, a forged proof, or a
  proof for a different entry fails verification.
- **Append-only behavior of the issuance log.** Cosigners sign subtrees and checkpoints;
  consistency proofs (MTC §4.4) let a verifier check that a smaller signed view is contained
  in a larger signed view, so the CA cannot rewrite history without losing cosignatures.
- **Secrets and keys.** Cosigner/CA keys are held and used through `krypto` types; the crate
  implements no primitive, so a primitive flaw is `krypto`'s to fix, and this crate is
  exposed to it — both are pinned exactly in `Cargo.toml`.

## 2. Against whom

- **A network attacker** altering the handshake: answered by TLS itself (`nettls`), not this
  crate; the crate only decides whether the presented MTC is valid.
- **A malicious or compromised CA** logging entries it should not: answered by monitors and
  cosigner quorums in the PKI around the log, not by this crate; the crate verifies the
  math, not the CA's honesty. A relying party can refuse such entries by their serial
  numbers, with revoked ranges in its configuration (the draft's §7.5).
- **A forger** crafting an MTCProof: answered by strict parsing (ordering, duplicates,
  lengths) and by cosignature verification over the exact `CosignedSubtree` bytes, with the
  `subtree/v1` label as domain separation (MTC §5, §12.8 of the draft).

## 3. What is promised, and under which conditions

- A verification result is only as good as the configuration the caller supplies: the CA
  ID, the trusted cosigners (trust anchor IDs → keys, algorithms) and their quorum, the
  revoked ranges and the trusted subtrees. The crate never invents trust.
- The pinned draft revision is stated in the crate (`DRAFT`); behavior follows that
  revision exactly and is not mixed across revisions (SPEC §4).
- No panic and no partial acceptance on untrusted input.

## 4. What is the caller's

- Supplying the configuration of the draft's §7.1: the CA ID, the trusted cosigner set with
  the CA cosigner among it, their keys (via trust anchor IDs) and the quorum, the revoked
  ranges, and trusted subtrees only after assuring itself that they are consistent with the
  log (the draft's §7.4).
- The checks `verify_standalone_mtc` leaves to the relying party, listed in its
  documentation, such as the validity time and the name.
- Keeping the draft pin current (SPEC §4) and the `krypto` pin current.
- Operating TLS and the server (`nettls`, the application); operating logs and cosigners as
  PKI infrastructure (outside this crate).
