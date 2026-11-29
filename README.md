# T.I.V.I.S.S. — security subsystem

**T.I.V.I.S.S.** ("Though I'm Vanquished, I'm Still Stronger") is the
**security subsystem** of the **R.I.S.A.R.M.S.** ecosystem. Its former
independent AI-agent role — personality, conversation, voice, model providers
and ownership handover — was retired on 2026-11-28. The agent packages were
removed from this repository; only the security implementation remains.

## Packages

| Distribution | Path | Purpose |
| --- | --- | --- |
| `tiviss-security-protocol` | `security/protocol/` | Wire contract: framing, capability tokens, PDP request/decision schema |
| `tiviss-security-ipc` | `security/ipc/` | Unix-domain-socket transport with length-prefixed framing |
| `tiviss-security-host` | `security/host/` | Fail-closed `PolicyEngine`, local PDP server and `tiviss-security-host` CLI |
| `tiviss-security-client` | `security/client/` | Client for the local PDP daemon |

All four are standard-library only. The device-facing client that talks to
C.O.R.E. lives in the separate `TIVISS-CLIENT` repository (`tiviss-client`
0.2.0): policy retrieval and revocation, durable offline security events,
verified transfers, optional scanning and quarantine. The desktop surface is
the Security page in `RISARMS-ui`.

## What it enforces

- Deny-by-default policy evaluation with deny-wins precedence.
- HMAC-SHA256 capability tokens with expiry and constant-time comparison.
- A local PDP reachable over a Unix-domain socket. Platforms without
  `AF_UNIX` fail with an actionable error; there is no permissive fallback.
- Structured allow/deny decisions with request ids and obligations.

## Install and test

```bash
pip install -r requirements-dev.txt   # editable security distributions + pytest
python -m pytest -q
ruff check --select E9,F,I security
```

Tests that bind Unix-domain sockets are skipped on platforms without
`AF_UNIX` (for example Windows) and run in CI on Linux.

## Contracts

- Transport encryption, payload integrity and encryption at rest are separate
  properties and are documented separately.
- No end-to-end encryption or "server compromise cannot affect a device" claim
  is made.
- New wire documents are versioned; an unknown schema version is rejected.

See `RISARMS-DOCS/systems/tiviss.md` for the ecosystem-level description.
