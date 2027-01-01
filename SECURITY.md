# Security

## Report a problem

Please report a vulnerability in private, through [a security advisory](https://github.com/theorange7/foudia-context-hub/security/advisories/new), and not in a public issue. Say what you did, what happened and which version you ran. Leave out your own tokens, keys and notes.

This is a personal project, so there is no promised response time. Fixes land on `main`, and older versions get none.

## What to report

- An agent that reads, writes or learns about something its grants do not allow.
- A way to connect without a valid token or sign-in, or to keep a revoked one working.
- A write that is missing from the audit chain, or a chain that verifies after a change.
- A secret in a log, an alert, an answer to an agent or the notebook's storage.
