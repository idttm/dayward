# Security policy

## Report a vulnerability

Please report privately through GitHub:
[**Report a vulnerability**](https://github.com/idttm/dayward/security/advisories/new).
Do not open a public issue for a suspected vulnerability.

Include what you can of:

- which part is affected: the specification, the vectors, the Swift reference or a named port;
- the exact input (a test vector is ideal) and what happens;
- what an attacker gains, and what they need to have.

This is a small project with no paid response team and no fixed response time. Reports are
acknowledged and handled as quickly as possible, and reporters are credited unless they ask not to be.

## Supported versions

Only the latest release is supported. Before 1.0, fixes are not backported.

## What counts

| Kind | Examples |
|---|---|
| Specification defect | a rule that allows key substitution, cross-purpose replay, or two conformant readings of one signed document |
| Implementation defect | a port accepting what the vectors or a MUST reject; a crash or unbounded work on peer, link or relay input; a secret or mailbox id in an error or a log |
| Gate defect | a conformance runner that reports success without running every case |

Documented limits are not vulnerabilities by themselves: no forward secrecy, relay-visible metadata,
first-contact substitution, mailbox flooding by someone who holds the mailbox id. They are listed in
[`Spec/SECURITY.md` §15.2](Spec/SECURITY.md#152-what-v01-does-not-guarantee). A way to make one of
them worse than described is worth reporting.

## Audit status

**Dayward has not been independently audited.** Conformance means an implementation reproduces the
vectors. It is not a security certification, and it says nothing about the application around it.
