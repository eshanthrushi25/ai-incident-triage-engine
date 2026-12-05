---
id: auth-token-failures
title: Login and token validation failures
category: authentication
keywords: 401, Unauthorized, invalid token, token expired, JWT, JWKS, signature verification failed, invalid_grant, OAuth, SAML, SSO, login failed, session expired, clock skew, identity provider
---

# Login and token validation failures

## When to use

A spike in 401 responses or log lines such as "invalid token", "JWT signature verification failed", "invalid_grant", "unable to fetch JWKS" or "token used before issued".

## Steps

1. Check whether failures affect all users or one client, region or identity provider, using the 401 rate by client ID.
2. Check that the identity provider's signing keys can be fetched: `curl -sS -o /dev/null -w "%{http_code}\n" https://<idp-host>/.well-known/jwks.json`
3. Check the clock on the validating hosts, since skew makes valid tokens look expired or not yet valid: `timedatectl status`
4. Check whether a signing key rotation or auth config change went out just before the first failure.
5. If a config change caused it, roll it back: `kubectl -n <namespace> rollout undo deployment/<deployment>`
6. Post a status update if users are being logged out, and do not disable token checks as a workaround.

## Escalate

Page Identity and Access if the identity provider itself is down.
