## Demo

[![Watch the video](https://img.youtube.com/vi/UGBLgMz8eIE/0.jpg)](https://www.youtube.com/watch?v=UGBLgMz8eIE)

## Scope

Only the AAA server is in scope. The Resource Server and Catalogue server are explicitly out of scope due to resource limitations of running it locally. It is intended to only be run on self hosted local instances of the AAA server.

## Setup

Refer https://github.com/datakaveri/iudx-aaa-server/blob/main/readme/setup.md.

**Keycloak**

Some additional steps not covered in the doc after client creation:

- after client creation, allow service account roles, direct access grants
- client scopes -> public-dedicated -> configure new mapper -> audience -> select client -> public -> add
- client scopes -> add client scopes -> kc-admin-api -> add as default
- service account roles -> assign roles -> client roles -> view-user, manage-user, view-realm

## Test Directory Structure

```
tests/
  conftest.py                        # role-based client fixtures, token helpers
  test_authz_bypass_techniques.py    # authorization bypass attempts
  test_broken_authentication.py      # token/session validation checks
  test_priv_escl.py                  # privilege escalation checks
```

## What each file covers

- **conftest.py** — Sets up authenticated clients for each role (admin,
  provider, consumer, anonymous) via Keycloak, plus helpers for token
  inspection and forging test tokens.
- **test_authz_bypass_techniques.py** — Checks that admin-only routes
  can't be reached by manipulating the request itself (path variants,
  HTTP method tampering, method-override headers).
- **test_broken_authentication.py** — Checks that the server correctly
  rejects invalid, forged, expired, or malformed tokens/headers.
- **test_priv_escl.py** — Checks that lower-privileged roles (consumer,
  provider, anonymous) cannot perform admin-level or cross-role actions.

## Running

Requires a running AAA server, Keycloak realm, and `.env` with test
user credentials and endpoint URLs (see `conftest.py` for required
variables).

```bash
pytest tests/
```
