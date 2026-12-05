---
id: security-suspicious-access
title: Suspicious access or leaked credentials
category: security
keywords: unauthorized access, brute force, failed login attempts, suspicious, credential stuffing, leaked secret, exposed key, privilege escalation, SQL injection, malware, data exfiltration, account takeover, 403 Forbidden spike
---

# Suspicious access or leaked credentials

## When to use

Logs show many failed logins from a few sources, access from unexpected places, a leaked key, or attack patterns such as SQL injection attempts.

## Steps

1. Do not delete logs or restart affected hosts: preserve the evidence first.
2. Note the source IPs, accounts and time range from the suspicious log lines.
3. Open a security incident and bring in Security Incident Response before taking further action.
4. If a credential was exposed, rotate it now and revoke the old one, following the secrets rotation process.
5. Block abusive source IPs at the edge, with the security team's agreement.
6. Agree all customer-facing wording with the security team before anything is published.

## Escalate

Security Incident Response leads every security incident.
