# The specification of merkle-works

These documents say what merkle-works is, how it is built and why. They are written to be read
without the code: a reader should be able to judge the design from them, and to tell whether
the code does what they say. They give the direction, the important lines, the formats and the
architecture, with the reasons; wire formats are exact, and elsewhere whoever writes the code
chooses within the frame. They hold no code, and stand on this crate alone: a document points
only to the others here, to the draft it implements (named with its exact revision), and to the
sibling crates `krypto` (the crate builds on it) and `nettls` (the crate's tests use it; it
is meant to build on the crate), which each names where they are relevant.

## Where to start

Read **SPEC.md** first. It gives the purpose, the principles, the pinned draft revision, the
scope and the API shape. Then read **THREAT-MODEL.md** to judge what the crate protects,
against whom and under which conditions. **SURVEY-plants-mtc.md** holds the facts about the
draft and its deployment that SPEC.md cites as **MTC §n**.

## The documents

| Document | What it specifies |
|---|---|
| [SPEC.md](SPEC.md) | what the crate is, its principles, the pinned draft revision, scope, API shape, tests |
| [THREAT-MODEL.md](THREAT-MODEL.md) | what is protected, against whom, what is promised and under which conditions, what is the caller's |
| [SURVEY-plants-mtc.md](SURVEY-plants-mtc.md) | the draft (identity, revision, mechanism, wire formats) and the deployment status, with sources |

Each document names at its top the version of merkle-works and the draft revision it
describes.

This code and its documentation were written by Mistral Vibe and Antigravity (agy), AIs, guided by Roger Jørgensen.
