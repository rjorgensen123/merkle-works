# Security Policy

## Supported versions

The latest release. Older versions get no fixes — if you are on one, the answer to
a vulnerability is to upgrade.

| Version | Supported |
|---------|-----------|
| 0.1.x   | yes       |

## Reporting a vulnerability

**Do not open a public issue.**

Use the private issue tracker on the development server — it opens a thread only you and
the maintainer can see.

If that is not available to you, email **rogerj@gmail.com** with `merkle-works` in
the subject line.

## What a report must contain

A report is read when it shows that someone looked at this code. That means:

- **The file and line.** Which function, in which file, at which version or commit.
- **What the code actually does there** — not what a name suggests it does.
- **Why that is wrong**, stated as a concrete consequence: what an attacker gets,
  or what guarantee fails, and under what conditions.
- **How to see it.** A reproduction, a test, or a precise sequence of calls. If it
  cannot be reproduced, say so and explain what you did observe.

A proof of concept helps but is not required. A clear description of a real flaw is
worth more than a broken exploit.

## Reports produced with AI assistance

Use whatever tools you like to find a problem. But **a person must have checked the
finding against this code before it is sent, and that person must be able to answer
questions about it.**

The reason is arithmetic, not principle. A plausible-sounding report costs minutes
to produce and hours to disprove: the file has to be read, the claim traced, the
behaviour reproduced, and the conclusion written down. A handful of unverified
reports can consume more maintainer time than every real vulnerability this crate
will ever have — and they crowd out the real ones.

So no output pasted straight from a model. A report that reads as unreviewed
generated text will be closed without analysis and without a second look. The usual
signs:

- a claim with no file and no line
- code quoted that does not exist in this repository
- a reproduction that does not run, or that tests something else
- a vulnerability class named in the abstract, with nothing tying it to this code
- confident language and no evidence

If you did use a tool, say so. That is not held against you — it is useful context,
and an honest report that names its method is treated exactly like any other. What
is held against you is sending something you have not verified yourself.

## What to expect

This is a spare-time project with a single maintainer. **There is no guaranteed
response time.** You will get an answer when there is one, and it will say which of
these it is: a fix, a documented limitation, or an explanation of why the behaviour
is not what it appears to be.

A fix will not be published without telling you first, and you will be credited
unless you ask not to be.

## Scope

What is in scope here is what this crate does:

- how the TLS channel is set up and pinned, through `nettls`
- how the Merkle tree over the served content is built, and how inclusion proofs are
  made and verified
- how secrets are taken, held and dropped, through `krypto`
- what errors and log events carry: never key material, never unverified content

**A flaw in a dependency is not this crate's to fix either** — report it to that
project. **But say that it exists.** This crate is exposed to it, and that is worth
knowing even though the repair happens elsewhere: a version can be pinned, a release
can be yanked, or the documentation can say what not to rely on until it is fixed.
An issue saying *"this dependency has this problem, here is the upstream report"* is
enough — no analysis needed.

**Not in scope:** that a dependency has a newer version, or that a documented and
deliberate limitation exists. Those are issues, not vulnerabilities, and they are
welcome as such.
