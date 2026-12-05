---
id: tls-certificate
title: TLS certificate expired or handshake failures
category: network
keywords: certificate has expired, x509, certificate verify failed, CERTIFICATE_VERIFY_FAILED, SSL handshake failed, TLS handshake error, unknown authority, SSLError, PKIX path building failed, self signed certificate
---

# TLS certificate expired or handshake failures

## When to use

Calls fail with "x509: certificate has expired", "certificate verify failed", "SSL handshake failed" or "PKIX path building failed".

## Steps

1. Find which hostname the failing calls go to from the first handshake error.
2. Check the certificate dates for that host: `echo | openssl s_client -connect <host>:443 -servername <host> 2>/dev/null | openssl x509 -noout -dates -subject -issuer`
3. If the certificate is managed by cert-manager, check whether renewal failed: `kubectl -n <namespace> get certificate,certificaterequest`
4. Read the renewal error for the failing certificate: `kubectl -n <namespace> describe certificate <certificate-name>`
5. Renew or replace the certificate through the normal certificate process, then restart the pods that cache it: `kubectl -n <namespace> rollout restart deployment/<deployment>`
6. Run the openssl check from step 2 again and confirm the new expiry date.

## Escalate

Ask Network Engineering for help if the certificate belongs to a shared load balancer.
