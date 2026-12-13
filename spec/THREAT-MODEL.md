# THREAT-MODEL (merkle-works)

**Spec version:** 0.1 (2026-12-13) · **Applies from:** merkle-works 0.1.0-rc2 ·
**Draft:** draft-ietf-plants-merkle-tree-certs-09 (see [SURVEY-plants-mtc.md](SURVEY-plants-mtc.md))

## 1. What is protected

- **Authenticity of a TLS server's certificate.** A relying party accepts an MTC only if the
  inclusion proof evaluates to the subtree hash and a quorum of trusted cosigners signed
  that subtree (MTC §2, §7). A forged certificate, a forged proof, or a proof for a
  different entry fails verification.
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
  math, not the CA's honesty.
- **A forger** crafting an MTCProof: answered by strict parsing (ordering, duplicates,
  lengths) and by cosignature verification over the exact `CosignedSubtree` bytes, with the
  `subtree/v1` label as domain separation (MTC §5, §12.8 of the draft).

## 3. What is promised, and under which conditions

- A verification result is only as good as the configured trusted cosigners and their
  quorum: the caller supplies them (trust anchor IDs → keys, algorithms). The crate never
  invents trust.
- The pinned draft revision is stated in the crate (`DRAFT`); behavior follows that
  revision exactly and is not mixed across revisions (SPEC §4).
- No panic and no partial acceptance on untrusted input.

## 4. What is the caller's

- Supplying the trusted cosigner set, quorum, and their keys (via trust anchor IDs).
- Keeping the draft pin current (SPEC §4) and the `krypto` pin current.
- Operating TLS and the server (`nettls`, the application); operating logs and cosigners as
  PKI infrastructure (outside this crate).
