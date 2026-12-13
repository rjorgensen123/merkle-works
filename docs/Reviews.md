# Reviews of merkle-works

This page records independent reviews of the crate: who looked, at which version, at what, and
what came of each finding. A review here is a reading of the code and its documents by someone,
or some model, other than the author of the change. It is not an audit by a security firm unless
the entry says so.

## How a review is done

- **One version, named.** A review is of a commit or a released version, and says which. Findings
  are checked against that version's code, not against a description of it.
- **A stated scope.** The whole crate, or a part: the tree and the proofs, the formats, the TLS
  setup, the documents. What was not looked at is said too.
- **The frame is the specification.** `spec/SPEC.md` and `spec/THREAT-MODEL.md` say what the crate
  must do; `docs/API.md` says what it promises. A finding is a place where the code does not hold
  one of them, or where they do not hold up.
- **Read only.** A reviewer reports; changes are made afterwards, each as its own commit.
- **Findings come as [SECURITY.md](../SECURITY.md) asks of a report:** the file and line, what the
  code does there, why that is wrong as a concrete consequence, and how to see it.
