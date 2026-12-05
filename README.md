# AI Incident Triage Engine

**PromptWars submission. Vertical: IT and application outages.**

An on-call engineer pastes an incident report (an alert, a user complaint or a log snippet) and gets back:

- a **severity** (SEV1 to SEV4),
- the **owning team**,
- the **first actions** to take, in order,
- whether to page on-call, notify stakeholders and update the status page,
- and the **reasons** behind every decision, in plain English.

It works with no API key at all (deterministic rules). With a Gemini key, the AI refines the result, but it can never make an incident look less severe than the rules say.

## Contents

- [The problem](#the-problem)
- [How it works](#how-it-works)
- [Safety layer](#safety-layer)
- [Web security](#web-security)
- [Efficiency](#efficiency)
- [Accessibility](#accessibility)
- [Testing](#testing)
- [API](#api)
- [Run it locally](#run-it-locally)
- [Configuration](#configuration)
- [Honest limits](#honest-limits)

## The problem

At 3 a.m. an alert fires or a customer writes in. The on-call engineer has to decide fast: how bad is this, whose problem is it, and what do I do first? Getting it wrong costs either a missed outage or a team woken up for nothing.

This tool gives that engineer a consistent first answer they can check at a glance, with every decision explained, so they can act or overrule it.

| Category | Owning team |
| --- | --- |
| database | Database Reliability |
| network | Network Engineering |
| authentication | Identity and Access |
| deployment | Release Engineering |
| performance | Site Reliability (SRE) |
| infrastructure | Platform Infrastructure |
| security | Security Incident Response |
| third_party | Integrations and Vendor Management |
| application | Application team (service owner) |

Teams, service tiers and runbook steps are data in `app/triage/catalog.py`, so a real organisation can swap in its own without touching the logic.

## How it works

```mermaid
flowchart TD
    A["POST /triage: incident report"] --> B{"Body under 32 KB and<br/>client under rate limit?"}
    B -- no --> X["413, or 429 with Retry-After"]
    B -- yes --> C{"Valid report?"}
    C -- no --> Y["422, input never echoed"]
    C -- yes --> K{"Same report cached?"}
    K -- yes --> R["TriageResult: severity, team,<br/>first actions, reasons"]
    K -- no --> D["Step 1: rules triage, local and deterministic"]
    D --> E["Step 2: redact secrets and personal data,<br/>flag prompt injection"]
    E --> F{"Gemini key set?"}
    F -- no --> R
    F -- yes --> G["Step 3: Gemini sees only the redacted report,<br/>fenced as untrusted data"]
    G -- "timeout, error or bad JSON" --> R
    G -- suggestion --> H["Step 4: rules run again with the AI's hints:<br/>severity can go up, never down"]
    H --> R
```

- **Rules first.** `app/triage/rules.py` is pure, deterministic code. Impact words ("outage", "data loss"), the number of users affected and the service tier set a minimum severity. Staging and development are capped at SEV3, and security issues are always at least SEV2. The same report always gets the same answer.
- **Optional AI refinement.** If `GEMINI_API_KEY` is set, Gemini gets the redacted report plus the rules' verdict and may suggest a severity, a category, up to 3 extra first actions (marked `AI:`) and a one-line summary.
- **The rules have the last word.** The AI's severity goes back through the rules: it can raise severity, never lower it, and the staging cap and security floor still apply.
- **Rules fallback.** No key, a timeout, an HTTP error, invalid JSON or a wrong shape all return the rules result with a plain reason ("AI enrichment was unavailable (timed out)"), never an error.

The response field `source` says what produced it: `rules` or `ai+rules`.

## Safety layer

Code: `app/safety/`, `app/ai/`, `app/triage/engine.py`.

- **Redaction before any AI call.** Private keys, tokens, AWS and API keys, `password=`-style secrets, emails, IP addresses, card numbers (Luhn-checked) and phone numbers become labelled placeholders such as `[REDACTED_EMAIL]`. The AI never sees the values. A reason line names the kinds found (never the values) and says to rotate a pasted secret.
- **Prompt-injection flagging.** Patterns catch instruction overrides, role changes, prompt extraction, fake chat markup, output hijacks and authority claims, including look-alike Cyrillic letters and split words. A flagged report is still triaged, but only the AI's summary is kept (its severity, category and actions are ignored) and `needs_human_review` is set.
- **AI text is untrusted.** The report goes to Gemini as a JSON string inside fences that cannot be faked. The answer must match a strict schema, is size-capped (64 KB) and cleaned of control characters. The page shows it with `textContent` only, never `innerHTML`.
- **The key stays secret.** It is read from the environment, sent only in the `x-goog-api-key` header (never the URL), and every AI failure becomes a fixed reason, so no error text can leak it. `/health` says whether AI is on, never the key.
- **Report text is never logged.**

## Web security

Code: `app/web/`.

- **Strict Content Security Policy:** `default-src 'none'`, scripts, styles and fetches from this server only, no inline code, no framing. (FastAPI's `/docs` page is off because its inline scripts would break this; `/openapi.json` still works.)
- **Security headers on every response, errors included:** `X-Content-Type-Options`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, cross-origin policies, HSTS, and `Cache-Control: no-store` on `/triage`.
- **32 KB body cap.** Bigger bodies get 413 before any JSON is parsed, including chunked bodies with no `Content-Length`.
- **Per-IP rate limit.** A sliding window (30 requests a minute by default). Over the limit you get **429** with a `Retry-After` header. It runs even for invalid bodies.
- **Errors never echo input.** A 422 keeps only the field location, message and error type (FastAPI's default would repeat the submitted value, which could be a pasted secret). Any crash returns a generic 500 with no traceback.

## Efficiency

- **Result cache.** Bounded LRU (256 entries) with a 10-minute TTL, keyed by a SHA-256 hash of the full report, so no report text is stored as a key. Only AI-backed results are cached: a rules-only fallback after an AI failure is not, so the next try can use the AI again.
- **Pooled HTTP client.** One `httpx.Client` is reused for every Gemini call, with a timeout (10 s by default) and no redirects.
- **Plain ASGI middleware.** The security headers and body cap are raw ASGI, not `BaseHTTPMiddleware`, so they add almost no overhead.
- **Cheap rules.** Regexes are compiled once at import, and the redaction patterns have bounded repeats, so a long or hostile report cannot make matching slow. With no key, a triage takes milliseconds. Memory is bounded everywhere: the rate limiter tracks at most 10,000 clients.
- **No heavy dependencies.** FastAPI, uvicorn, httpx and pydantic. No AI SDK, no frontend framework, no build step.

## Accessibility

The page at `/` (`app/static/`):

- Every field has a visible `<label>`, hints are tied to fields with `aria-describedby`, and there is a skip link.
- Works fully by keyboard, with a clear focus ring on every control.
- Results and errors are announced by screen readers through an `aria-live` region.
- Colours meet WCAG AA contrast in both light and dark mode (follows the system setting).
- Fits a 375 px phone screen with no sideways scrolling, and respects reduced motion.

## Testing

```bash
.venv/bin/pytest
```

**325 tests pass** in under a second. No test touches the real network: the Gemini client is tested against `httpx.MockTransport`, and the API tests use fake AI clients and a fake clock, so nothing sleeps.

| File | Tests | What it covers |
| --- | --- | --- |
| `test_rules.py` | 57 | Severity, category, owning team, staging cap, security floor |
| `test_redact.py` | 65 | Each secret and personal-data kind; normal incident text left alone |
| `test_injection.py` | 54 | Injection patterns, look-alike letters, normal on-call wording stays clean |
| `test_api.py` | 39 | Endpoints, headers, CSP, 413, 422 without echo, 429, generic 500 |
| `test_engine.py`, `test_gemini.py` | 60 | AI merge, AI can't lower severity, fallback on every failure, key never leaks |
| Other files | 50 | Models, cache, rate limiter, health |

## API

### `POST /triage`

Request:

```json
{
  "title": "Checkout returns 500 errors",
  "description": "Since the 14:05 deploy, about 30% of checkout requests fail with HTTP 500. Payments dashboard shows errors spiking.",
  "service": "checkout",
  "environment": "production",
  "users_affected": 2500,
  "recent_deploy": true,
  "reporter_role": "monitoring_alert"
}
```

Only `title` (3 to 200 characters) and `description` (10 to 5,000 characters) are required. `environment` is `production`, `staging` or `development`. `reporter_role` is `engineer`, `support`, `customer` or `monitoring_alert`. Unknown fields are rejected.

Response (rules-only, shortened: the real one has 7 actions and 12 reasons):

```json
{
  "severity": "SEV1",
  "category": "application",
  "owning_team": "Application team (service owner)",
  "first_actions": [
    "Declare an incident: open an incident channel and name an incident commander.",
    "A deploy went out recently: check what changed and consider rolling it back first.",
    "Read the error logs and stack traces for the affected service and find the first failure."
  ],
  "page_oncall": true,
  "notify_stakeholders": true,
  "update_status_page": true,
  "reasons": [
    "Service 'checkout' is tier 1 (business-critical).",
    "2,500 users affected (1,000 or more): at least SEV2.",
    "Impact on a tier 1 (business-critical) service: raised one level, SEV2 to SEV1.",
    "AI enrichment is off (not configured): rules-only result."
  ],
  "confidence": 0.95,
  "needs_human_review": false,
  "source": "rules"
}
```

Status codes: `200` result, `413` body too large, `422` invalid report, `429` too many requests (see `Retry-After`), `500` generic error.

### `GET /health`

```json
{"status": "ok", "version": "0.1.0", "ai_enabled": false}
```

### `GET /`

The accessible triage page.

## Run it locally

Needs Python 3.9 or newer.

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/uvicorn app.main:app --reload
```

Then open http://127.0.0.1:8000/ and click **Fill in an example**, then **Triage incident**.

**Behind a proxy or load balancer** (Cloud Run, nginx and so on), start uvicorn with `--proxy-headers --forwarded-allow-ips=<proxy IP>`. Without it, every client shares the proxy's IP and so one rate-limit bucket.

## Configuration

All settings come from environment variables. Copy `.env.example` to `.env` and start uvicorn with `--env-file .env`. Never commit `.env`.

| Variable | Default | What it does |
| --- | --- | --- |
| `GEMINI_API_KEY` | empty | Optional. Empty means rules-only mode: no AI calls at all. Free key: https://aistudio.google.com/apikey |
| `GEMINI_MODEL` | `gemini-flash-latest` | Gemini model name. |
| `LLM_TIMEOUT_SECONDS` | `10` | Timeout for one AI call, after which the rules result is returned. |
| `RATE_LIMIT_PER_MINUTE` | `30` | `POST /triage` requests allowed per client IP per minute. |

## Honest limits

- **Per-process state.** The rate limiter and cache live in memory, so each worker or instance has its own. A multi-instance deployment would need a shared store such as Redis.
- **No single-flight.** Two identical reports arriving at the same moment can both call Gemini before either result is cached.
- **Gemini not tested live.** The client is tested against mocked Google responses only; it has not been run against the real API with a key.
- **Body-size edge case.** A client that escapes every non-ASCII character as `\uXXXX` could push a valid, emoji-heavy report over 32 KB and get 413. Browsers send UTF-8 as is, so the page is not affected.
- **Rules are English keyword rules.** Injection detection is a tripwire, not a guarantee: the real protection is that the AI never sees secrets and can never lower severity.
