# Test PKI — public half only

Public demo trust anchors and sample standalone MTC for `merkle-works`
(<https://github.com/rjorgensen123/merkle-works>). No private keys are stored here.

| File | Contents |
|---|---|
| `anchors.txt` | log ID (`32473.100.0.1`), cosigner ID (`32473.100`: the CA cosigner, whose ID is the CA ID), quorum (`1`) |
| `cosigner-pub.der` | CA cosigner ML-DSA-65 public key as DER `SubjectPublicKeyInfo` |
| `mtc.der` | sample standalone MTC (X.509, `id-alg-mtcProof`) issued in log 1, serial `(1 << 48) \| index` of its log entry |

Author: Roger Jørgensen <rogerj@gmail.com>
Co-Authored-By: Antigravity (agy) <antigravity@google.com>
