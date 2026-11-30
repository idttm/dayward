## What and why

<!-- What changes, which problem it solves, and the issue or Spec/ section. -->

## Wire impact

- [ ] No canonical bytes, label, constant, verdict or existing vector case changes.
- [ ] Something on the wire changes. It is described here and in `CHANGELOG.md`, and follows `docs/VERSIONING.md`.

## Checks

<!-- List the commands you ran and their results. Say what you could not run. -->

- [ ] A regression test fails without this change and passes with it.
- [ ] Every port that the change concerns is updated, or the remaining difference is stated here.
- [ ] If `Spec/vectors` changed on purpose: `python3 tools/interop/pin_vectors.py` was run and the manifest is committed.
- [ ] Documentation and `CHANGELOG.md` match the new behavior.
- [ ] No real keys, links, mailbox addresses or message contents are included.

Vulnerabilities: use the [private advisory form](https://github.com/idttm/dayward/security/advisories/new), not a pull request.
