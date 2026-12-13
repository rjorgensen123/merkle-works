# Contributing

## What is welcome

**Bug reports.** If something does not behave as the documentation says, or a
guarantee does not hold, open an issue. These get looked at first.

**Security findings.** Not as an issue — see [SECURITY.md](SECURITY.md), which also
says what a report must contain.

## Code and features

Neither is refused. Both are low priority.

**Code.** If you have written something, describe it in an issue and attach the diff.
It will be read. Whether it lands, and when, depends on whether it fits what the crate
is for — and on time, of which there is not much. Do not expect a quick answer, and do
not take silence as rejection.

Code is accepted only under the crate's own terms: MIT **or** Apache-2.0, at the
recipient's choice. See [Contributions](README.md#contributions) in the README for
what that means and why.

**Feature requests.** Possible, and worth asking about. But the crate offers one
canonical way of doing each thing on purpose, so a second way is not a small change:
it is a decision about what every consumer then has to agree on. Say what you are
trying to do rather than which function you want — the problem is easier to judge than
the solution.

## If you are filing an issue

Say which version of this crate — it is in `Cargo.toml`.

Include what someone else needs to see the same thing: the calls you made, what the
crate returned, and the actual output or error. Remove keys, certificates and any
secret you do not want published before you paste anything.
