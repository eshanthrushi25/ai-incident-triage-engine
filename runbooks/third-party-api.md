---
id: third-party-api
title: Third-party API errors, timeouts and rate limits
category: third_party
keywords: upstream, vendor, provider, payment gateway, Stripe, Twilio, external API, 502 Bad Gateway, 503 Service Unavailable, 504 Gateway Timeout, 429 Too Many Requests, rate limit, read timeout, circuit breaker open
---

# Third-party API errors, timeouts and rate limits

## When to use

Calls to an outside provider fail or slow down: "502 Bad Gateway", "504 Gateway Timeout", "429 Too Many Requests", "read timed out", "circuit breaker is OPEN".

## Steps

1. From the errors, note which provider and endpoint are failing and the status codes returned.
2. Check the provider's public status page for a declared incident.
3. Measure the provider's response from your network: `curl -sS -o /dev/null -w "status=%{http_code} time=%{time_total}s\n" https://<provider-host>/<health-path>`
4. If you get 429 responses, check whether your own traffic spiked or retries multiplied the calls, using the request rate dashboard.
5. Turn on the fallback or degrade gracefully (queue the work, show a friendly message) using the feature flag for this provider.
6. Open a ticket with the provider including request IDs, timestamps and error codes.

## Escalate

Tell Integrations and Vendor Management, who own the provider contract.
