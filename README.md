# AI Incident Triage Engine

[![CI](https://github.com/eshanthrushi25/ai-incident-triage-engine/actions/workflows/ci.yml/badge.svg)](https://github.com/eshanthrushi25/ai-incident-triage-engine/actions/workflows/ci.yml)

**PromptWars submission. Raw, noisy logs and a markdown runbook repository in. A strict JSON incident report out: root cause, severity, owning team, and a remediation checklist where every step cites a runbook step.**

**Live demo: https://incident-triage-999119135365.asia-south1.run.app** (Google Cloud Run, Gemini on). Click **Load sample logs**, then **Analyze logs**: a SEV1 database incident in about 3 seconds, with every checklist step linked to the runbook it came from.

An on-call engineer pastes the logs from an outage. The engine filters out the noise, groups repeated errors, finds the earliest failure that explains the rest, retrieves the matching runbooks (BM25), and builds a checklist from those runbooks only. With a Gemini key, a structured prompt lets the AI pick and order the steps and write the root-cause summary, but it can only cite step IDs that were retrieved, and every command shown is copied from a runbook. With no key, the same pipeline runs without the AI and gives the same answer for the same logs every time.

## Contents

- [Challenge mapping](#challenge-mapping)
- [The three evaluation-focus items](#the-three-evaluation-focus-items)
- [How it works](#how-it-works)
- [Try it](#try-it)
- [Runbooks](#runbooks)
- [The JSON schema](#the-json-schema)
- [Security](#security)
- [Efficiency](#efficiency)
- [Accessibility](#accessibility)
- [Testing](#testing)
- [API reference](#api-reference)
- [Run it locally](#run-it-locally)
- [Deploy to Cloud Run](#deploy-to-cloud-run)
- [Configuration](#configuration)
- [Honest limits](#honest-limits)

## Challenge mapping

| Requirement | Where it is done | How |
| --- | --- | --- |
| Ingest raw, noisy logs | `app/logs/parser.py` | Splits records, keeps stack traces whole (Python, Java, Go, Node), normalises levels, reads JSON lines |
| Noise filtering | `app/logs/parser.py` | Drops DEBUG, health checks, probes and routine INFO; collapses repeats into one anomaly with a count |
| Markdown runbook repository | `runbooks/*.md`, `app/rag/runbooks.py` | 12 runbooks with front matter and numbered steps; a strict loader stops the app if one is malformed |
| RAG retrieval | `app/rag/retriever.py` | BM25 over titles, keywords and steps; root cause weighted over symptoms |
| Correlate anomalies, find the root cause | `app/logs/parser.py`, `app/analysis/engine.py` | Earliest top-ranked error is the root cause, later errors are its symptoms, a deploy just before it is linked |
| Structured prompting | `app/ai/rca.py`, `app/ai/gemini.py` | Fixed prompt sections, logs fenced as untrusted data, per-request response schema with enums, temperature 0 |
| Remediation checklist with cited runbook steps | `app/rag/grounding.py` | Only retrieved step IDs survive; step text copied verbatim; full citation on every item |
| Strict JSON incident report | `app/analysis/models.py`, `schemas/incident-analysis.v1.json` | Pydantic models with `extra="forbid"` and bounded fields; the published schema is tested against the code |
| API | `app/main.py` | `POST /analyze`, `GET /runbooks`, `GET /runbooks/{id}`, `GET /schema/incident-analysis.json` |
| Page for humans | `app/static/` | Accessible page: paste logs or load the sample, read the report |
| Tests | `tests/test_analysis.py`, `tests/test_analyze_api.py` and 14 more | 506 tests, no real network |
| Lint, types and CI | `pyproject.toml`, `.github/workflows/ci.yml` | ruff (pyflakes, pycodestyle, import order, bugbear, bandit security rules, docstrings, complexity at most 10, no magic numbers); one `ruff format` style; `mypy --strict` on the app; GitHub Actions runs lint, format, types and tests on Python 3.9 and 3.12 |

## The three evaluation-focus items

### 1. Grounding: zero hallucinated commands, every step cites a source

Enforced in code, not only asked of the AI. Code: `app/rag/grounding.py`, `app/ai/rca.py`.

- **The AI cannot write a citation that does not exist.** The Gemini response schema is built per request: `step_id` is an enum of the step IDs from the retrieved runbooks, and the anomaly fields are enums of the anomaly IDs found in these logs.
- **The engine checks again anyway.** A step is kept only if its ID is one of the retrieved steps. Invented IDs, real steps from runbooks that were not retrieved, and repeats are dropped and counted in `reasons`.
- **Every command comes from a runbook.** A checklist item's `action` is the runbook step text, copied verbatim, and `commands` are the backtick spans inside it. The AI never writes a command.
- **AI notes are plain English.** Anything in backticks is removed from a note; a note that still looks like a shell command (`kubectl ...`, `rm ...`) is dropped.
- **Every item carries a full citation:** `step_id` (`db-connection-pool#2`), runbook ID, title, file path and step number. `GET /runbooks/{id}` returns the exact markdown, so anyone can check a citation.
- **Never empty, never uncited.** With no AI, or when no AI step survives, the checklist is the top runbook's steps in order.

Tests: `tests/test_analysis.py` checks that every `action` equals the runbook step text, that every command appears in the cited runbook file, that invented and non-retrieved steps are dropped, and that notes lose commands. `tests/test_analyze_api.py` fetches every cited runbook over HTTP and finds the step in it.

### 2. A deterministic JSON schema

Code: `app/analysis/models.py`, `app/analysis/schema.py`, `schemas/incident-analysis.v1.json`.

- **One contract:** `IncidentAnalysis`, versioned as `schema_version: "incident-analysis/v1"`. Every object forbids extra fields; every string and list has a maximum length; IDs have patterns (`inc-[0-9a-f]{12}`, `A\d{1,2}`, `<runbook>#<n>`); severities, categories and levels are enums.
- **Published and tested.** `schemas/incident-analysis.v1.json` is generated from the models (`python -m app.analysis.schema`), and a test fails if the file and the code ever differ. `GET /schema/incident-analysis.json` serves the same schema for webhook and tool integrations.
- **Same logs, same report.** The rules path is pure code: the same logs always give the same JSON, and `incident_id` is a hash of the logs. The AI runs at temperature 0, and its answer must match the response schema before the engine reads it.
- **Every response validates.** FastAPI validates each `/analyze` response against `IncidentAnalysis`, and the tests validate them again.

### 3. Noise filtering

Code: `app/logs/parser.py`.

1. **Records, not lines.** A record starts at a timestamp, a level, a JSON object or a Go panic. Indented lines, `at ...` frames, `Caused by:`, `Traceback` and exception lines join the record above, so a stack trace stays in one piece and its exception type is read.
2. **Drop the noise.** DEBUG and TRACE always go. INFO goes unless it holds failure words or records a change (deploy, rollout, config change, migration), which is kept to correlate with the errors. Health checks, probes, heartbeats and metric flushes go unless they are warnings or worse.
3. **Collapse repeats.** Records with the same signature (numbers, UUIDs, IPs, hex and timestamps replaced) become one anomaly with a count and first and last line.
4. **Rank.** Fatal before error before warning, stack traces first, then a damped count, so 500 copies of one line cannot bury a single crash.

On the bundled sample (`app/static/sample-logs.txt`, 48 lines), 18 of 30 records are dropped as noise, 5 duplicates collapse, and 7 anomalies remain. The root cause is the first `sqlalchemy.exc.TimeoutError: QueuePool limit ... reached`, linked to the `checkout v2.14.0` rollout logged three minutes before it (line 9). The `noise` block of every report gives these numbers.

## How it works

```mermaid
flowchart TD
    A["POST /analyze: raw logs"] --> B{"Body under 512 KB, client under rate limit,<br/>logs valid?"}
    B -- no --> X["413, 429 with Retry-After, or 422 (input never echoed)"]
    B -- yes --> C["1. Noise filtering: records, stack traces,<br/>drop noise, collapse repeats, rank"]
    C --> D["2. Correlation: earliest error = root cause,<br/>later errors = symptoms, deploy just before = clue"]
    D --> E["3. Retrieval: BM25 over the runbooks"]
    E --> F["4. Rules: severity floors, category, owning team, escalation"]
    F --> G["5. Safety: redact secrets and personal data,<br/>flag prompt injection"]
    G --> H{"Gemini key set and<br/>anomalies found?"}
    H -- no --> R["IncidentAnalysis JSON"]
    H -- yes --> I["6. Gemini: structured prompt, redacted anomalies fenced,<br/>schema enums = retrieved step IDs"]
    I -- "timeout, error or bad JSON" --> R
    I --> J["7. Grounding: drop uncited steps, copy step text verbatim,<br/>clean notes; severity can go up, never down"]
    J --> R
```

- **Rules first.** Severity comes from `app/triage/rules.py`: fatal records give at least SEV2, 25 or more error records give at least SEV2, any error gives at least SEV3, outage words and service tier raise it, staging and development are capped at SEV3, and security issues are always at least SEV2.
- **The AI refines, the rules decide.** The AI may suggest a severity, a category, the root-cause anomaly, the evidence and the order of steps. Its severity goes back through the rules: it can raise severity, never lower it.
- **Any AI failure returns the rules report** with a plain reason, such as `AI enrichment was unavailable (timed out): rules-only result.` The field `source` says `rules` or `ai+rules`.
- **No anomalies, no AI call.** Logs that are all noise give SEV4 and an empty checklist without spending a request.

## Try it

Open the [live demo](https://incident-triage-999119135365.asia-south1.run.app), or start the server (see [Run it locally](#run-it-locally)) and open http://127.0.0.1:8000/. Click **Load sample logs** and **Analyze logs**. Or use curl:

```bash
python3 -c 'import json; print(json.dumps({"logs": open("app/static/sample-logs.txt").read()}))' > /tmp/body.json
curl -s http://127.0.0.1:8000/analyze -H 'content-type: application/json' --data @/tmp/body.json
```

Request fields: `logs` (required, 20 to 200,000 characters), and optional `service`, `environment` (`production`, `staging` or `development`), `users_affected` and `recent_deploy`. Unknown fields are rejected.

Response for the sample, rules-only, shortened (the real one has 7 checklist steps, 7 anomalies, 3 runbooks and 11 reasons):

```json
{
  "schema_version": "incident-analysis/v1",
  "incident_id": "inc-cffe6d28cd4a",
  "severity": "SEV1",
  "category": "database",
  "owning_team": "Database Reliability",
  "root_cause": {
    "summary": "First failure: sqlalchemy.exc.TimeoutError: QueuePool limit of size 5 overflow 0 reached, connection timed out, timeout 30.00 (line 16, 3 times). Later anomalies A2, A3, A5, A6 look like its symptoms. A change was logged just before it (line 9): deployer Deployment checkout v2.14.0 rolled out (image checkout:2.14.0, 6 replicas)",
    "anomaly_id": "A1",
    "exception": "sqlalchemy.exc.TimeoutError",
    "first_seen": "2026-12-05T14:03:11.207Z",
    "preceding_change": "line 9: deployer Deployment checkout v2.14.0 rolled out (image checkout:2.14.0, 6 replicas)",
    "symptoms": ["A2", "A3", "A5", "A6"],
    "evidence": [
      {"anomaly_id": "A1", "line": 16, "level": "ERROR", "excerpt": "sqlalchemy.exc.TimeoutError: QueuePool limit of size 5 overflow 0 reached, connection timed out, timeout 30.00"}
    ],
    "confidence": 0.85
  },
  "remediation_checklist": [
    {
      "order": 2,
      "action": "Count connections on the primary by state: `psql -h <db-host> -U <admin-user> -d postgres -c \"SELECT state, count(*) FROM pg_stat_activity GROUP BY state;\"`",
      "commands": ["psql -h <db-host> -U <admin-user> -d postgres -c \"SELECT state, count(*) FROM pg_stat_activity GROUP BY state;\""],
      "citation": {
        "step_id": "db-connection-pool#2",
        "runbook_id": "db-connection-pool",
        "runbook_title": "Database connection pool exhausted",
        "path": "runbooks/db-connection-pool.md",
        "step": 2
      },
      "note": null,
      "chosen_by": "rules"
    }
  ],
  "noise": {
    "total_lines": 48, "lines_ignored": 0, "log_records": 30, "noise_records_dropped": 18,
    "duplicates_collapsed": 5, "anomalies_found": 7,
    "level_counts": {"DEBUG": 3, "ERROR": 7, "INFO": 16, "WARNING": 4}
  },
  "page_oncall": true,
  "notify_stakeholders": true,
  "update_status_page": true,
  "needs_human_review": false,
  "reasons": [
    "A change event at line 9 came just before the first failure.",
    "AI enrichment is off (not configured): rules-only result.",
    "Category 'database' from the best-matching runbook ('Database connection pool exhausted'), which fits the root cause better than the keywords ('performance'): owned by Database Reliability."
  ],
  "source": "rules"
}
```

The email address in the sample logs (`jane.doe@...`) comes back as `[REDACTED_EMAIL]`: redaction runs before anything leaves the process, AI or not.

## Runbooks

The repository in `runbooks/` is the only source of remediation.

| Runbook ID | Title | Category |
| --- | --- | --- |
| `app-crash-exceptions` | Unhandled exceptions and application crashes | application |
| `auth-token-failures` | Login and token validation failures | authentication |
| `bad-deploy-rollback` | Errors after a deploy or config change | deployment |
| `db-connection-pool` | Database connection pool exhausted | database |
| `db-slow-queries-locks` | Slow queries, lock waits and replication lag | database |
| `disk-full` | Disk full or disk pressure | infrastructure |
| `dns-network` | DNS failures, connection refused and network timeouts | network |
| `high-latency-cpu` | High latency, CPU saturation and thread pool exhaustion | performance |
| `memory-oom` | Out of memory and OOMKilled containers | infrastructure |
| `security-suspicious-access` | Suspicious access or leaked credentials | security |
| `third-party-api` | Third-party API errors, timeouts and rate limits | third_party |
| `tls-certificate` | TLS certificate expired or handshake failures | network |

Each file has front matter (`id`, `title`, `category`, `keywords`), a `## When to use` section, numbered `## Steps` and an `## Escalate` section. Commands go in backticks. A step's citation ID is `<runbook-id>#<step number>`.

**Add a runbook:** drop `runbooks/<id>.md` in the same format and restart. The loader checks it at start-up (ID matches the file name, known category, numbered steps), so a broken runbook stops the app instead of producing bad citations.

**Retrieval details:** BM25 (k1 1.5, b 0.75). Titles and keywords count three times. Text inside backticks is not indexed, so a command cannot win a match on its own. The root-cause text is the query; the other anomalies add 0.3 of their own score, so a loud symptom cannot outrank the cause. If no runbook matches at all, the default runbook for the rules' category is used, and `reasons` says so.

`GET /runbooks` lists them; `GET /runbooks/{id}` returns one as `text/plain`. IDs are checked against a strict pattern and looked up in the loaded library, never as a file path.

## The JSON schema

- File: `schemas/incident-analysis.v1.json` (JSON Schema, generated from `app/analysis/models.py`).
- Endpoint: `GET /schema/incident-analysis.json`.
- Regenerate after changing the models:

```bash
.venv/bin/python -m app.analysis.schema > schemas/incident-analysis.v1.json
```

Top-level fields: `schema_version`, `incident_id`, `severity`, `category`, `owning_team`, `root_cause` (summary, anomaly ID, exception, first seen, preceding change, symptoms, evidence, confidence), `remediation_checklist` (order, action, commands, citation, note, chosen_by), `anomalies`, `runbooks_consulted`, `noise`, `page_oncall`, `notify_stakeholders`, `update_status_page`, `needs_human_review`, `reasons`, `source`.

## Security

Code: `app/safety/`, `app/ai/`, `app/web/`.

- **Redaction before anything leaves.** Private keys, tokens, AWS, Google and other API keys, `password=`-style secrets, credentials in URLs, emails, IP addresses, card numbers (Luhn-checked) and phone numbers become labelled placeholders such as `[REDACTED_EMAIL]`, in the prompt and in the response. A reason line names the kinds found (never the values) and says to rotate a pasted secret.
- **Prompt injection in logs.** Logs are fenced as untrusted JSON data in the prompt. Patterns catch instruction overrides, role changes, fake chat markup and output hijacks, including look-alike letters. When logs are flagged, only the AI's summary is kept: severity, root-cause anomaly and checklist come from the rules and runbooks, and `needs_human_review` is set.
- **The key stays secret.** Read from the environment only, sent only in the `x-goog-api-key` header (never the URL); every AI failure becomes a fixed reason, so no error text can leak it. `/health` says whether AI is on, never the key. Tests check that the key never appears in any response or header.
- **Strict Content Security Policy** (`default-src 'none'`, scripts, styles and fetches from this server only, no inline code, no framing) and security headers on every response, errors included. `Cache-Control: no-store` on `/analyze` and `/triage`.
- **Per-path body limits:** 512 KB for `/analyze`, 32 KB for everything else, checked before any JSON is parsed, chunked bodies included.
- **Per-IP rate limit** (30 requests a minute by default), with `429` and `Retry-After`. The IP is the one Cloud Run's front end appends to `X-Forwarded-For` (the rightmost entry); entries to its left are written by the caller and ignored, so a forged header cannot reset the limit. uvicorn's own proxy parsing is off because it would trust the leftmost entry.
- **Errors never echo input.** A 422 keeps only the field location, message and error type; any crash returns a generic 500. Log text is never logged.
- **The page uses `textContent` only**, never `innerHTML`, and the container runs as a non-root user.

## Efficiency

- **Fast without the AI.** Rules-only analysis on this Mac (measured 2026-12-05, average of 5 runs): about 3 ms for the 4 KB sample, 17 ms for 100,000 characters, 30 ms for 200,000 characters.
- **Built once.** Runbooks are parsed and the BM25 index is built once per process. Regexes are compiled at import and bounded, and the parser reads at most 20,000 lines of 2,000 characters, so hostile input stays cheap.
- **One AI call at most** per request, and none when nothing survives noise filtering. The prompt carries at most 8 anomalies with 8 trace lines each and only the retrieved runbook steps.
- **Result cache.** Bounded LRU (256 entries, 10-minute TTL), keyed by a SHA-256 hash of the request, so no log text is stored as a key. Only AI-backed results are cached; a fallback after an AI failure is not, so the next try can use the AI again.
- **Small footprint.** FastAPI, uvicorn, httpx and pydantic. One pooled `httpx.Client` for Gemini, no AI SDK, no frontend framework, no build step. Security headers and body limits are plain ASGI middleware.

## Accessibility

The page at `/` (`app/static/`):

- Every field has a visible `<label>`, hints are tied to fields with `aria-describedby`, and there is a skip link.
- Works fully by keyboard, with a clear focus ring on every control.
- After **Analyze logs**, focus moves to the report heading and a one-line status ("Report ready: SEV1, database, 7 cited steps.") is announced. The full report is not one long live region.
- Runbook links open in a new tab (and say so to screen readers), so checking a citation never loses the report.
- Colours meet WCAG AA contrast in light and dark mode (follows the system setting).
- Fits a 375 px phone screen with no sideways scrolling, and respects reduced motion.

## Testing

```bash
.venv/bin/ruff check .
.venv/bin/ruff format --check .
.venv/bin/mypy
.venv/bin/pytest
```

GitHub Actions (`.github/workflows/ci.yml`) runs these on every push and pull request, on Python 3.9 (the oldest supported) and 3.12 (what the Cloud Run image runs); mypy runs on the 3.9 job. Lint and type settings live in `pyproject.toml`: pyflakes, pycodestyle, import order, bugbear, simplify, the bandit security checks, a docstring on every public function, cyclomatic complexity at most 10, named constants instead of magic numbers, one `ruff format` style, and `mypy --strict` for `app/`.

**506 tests pass** in under 2 seconds (checked 2026-12-05). No test touches the real network: Gemini is tested through `httpx.MockTransport`, and the pipeline and API tests use fake AI clients and a fake clock, so nothing sleeps.

| File | Tests | What it covers |
| --- | --- | --- |
| `test_analysis.py` | 35 | Pipeline end to end: verbatim cited steps, commands only from runbooks, schema enums, invented steps dropped, notes cleaned, AI raises but never lowers severity, every fallback, injection, secrets, noise-only logs, log floors, category fallback, Gemini request shape |
| `test_analyze_api.py` | 35 | `/analyze` responses validate, schema file equals the code, 422 without echo, 413 and 422 size limits, 429, runbook endpoints and path traversal, key never leaks, cache stores AI results only |
| `test_logs.py` | 45 | Record splitting, stack traces, levels, noise rules, repeat collapse, ranking, root cause and change correlation |
| `test_runbooks.py`, `test_retriever.py`, `test_grounding.py` | 51 | Strict runbook loader, BM25 finds the right runbook for real log lines, grounding rules |
| `test_rules.py`, `test_redact.py`, `test_injection.py` | 177 | Severity and ownership rules, every redaction kind, injection patterns and clean on-call wording |
| Other files | 163 | `/triage` API, headers, CSP, page, AI merge, Gemini client, models, cache, rate limiter, forged `X-Forwarded-For`, health |

## API reference

| Method and path | What it does |
| --- | --- |
| `POST /analyze` | Raw logs in, `IncidentAnalysis` JSON out. Rate limited. |
| `GET /runbooks` | Every runbook: ID, title, category, path, number of steps. |
| `GET /runbooks/{id}` | One runbook's markdown, as cited (`text/plain`). `404` if unknown. |
| `GET /schema/incident-analysis.json` | The JSON Schema of the `/analyze` response. |
| `POST /triage` | The earlier short-report mode: a title and description in, severity, owner and first actions out. Rate limited. |
| `GET /health` | `{"status": "ok", "version": "...", "ai_enabled": false}` |
| `GET /` | The accessible log-analysis page. |

Status codes for the POST routes: `200` result, `413` body too large, `422` invalid request (input not echoed), `429` too many requests (see `Retry-After`), `500` generic error. `/openapi.json` describes every route; the interactive `/docs` page is off because its inline scripts would break the CSP.

## Run it locally

Needs Python 3.9 or newer.

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/uvicorn app.main:app --reload
```

Then open http://127.0.0.1:8000/. To use Gemini, copy `.env.example` to `.env`, add your key and start uvicorn with `--env-file .env`.

With Docker:

```bash
docker build -t triage-engine .
docker run --rm -p 8080:8080 triage-engine
```

## Deploy to Cloud Run

The `Dockerfile` uses `python:3.12-slim`, runs as a non-root user, listens on `$PORT` (8080 by default) and sets `TRUSTED_PROXY_HOPS=1`, so the rate limit reads the client IP that Google's front end appends to `X-Forwarded-For`. From Cloud Shell in a project with billing:

```bash
gcloud run deploy incident-triage --source . --region asia-south1 --allow-unauthenticated
```

Set `GEMINI_API_KEY` as an environment variable or, better, from Secret Manager (`--set-secrets GEMINI_API_KEY=<secret-name>:latest`). Without it the service runs rules-only.

## Configuration

All settings come from environment variables. Never commit `.env`.

| Variable | Default | What it does |
| --- | --- | --- |
| `GEMINI_API_KEY` | empty | Optional. Empty means rules-only mode: no AI calls at all. Free key: https://aistudio.google.com/apikey |
| `GEMINI_MODEL` | `gemini-flash-lite-latest` | Gemini model name. The lite model answers in about 2 seconds with no thinking step; `gemini-flash-latest` is a thinking model and often exceeded the 10-second timeout in testing (2026-12-05). |
| `LLM_TIMEOUT_SECONDS` | `10` | Timeout for one AI call, after which the rules report is returned. |
| `RATE_LIMIT_PER_MINUTE` | `30` | `POST /analyze` and `POST /triage` requests allowed per client IP per minute. |
| `TRUSTED_PROXY_HOPS` | `0` (`1` in the Dockerfile) | Proxies in front of the app that append to `X-Forwarded-For`. The client IP is that many entries from the right. `0` ignores the header (local runs); `1` is Cloud Run; `2` is a load balancer in front of Cloud Run. |

## Honest limits

- **Live AI is checked by hand, not in CI.** On 2026-12-05 the Cloud Run deployment (`gemini-flash-lite-latest`) turned the sample into a SEV1 database report in about 2.6 seconds, and 19 cited steps from 4 different log sets (the sample, a Java OOM, a Go panic and a prompt-injection attempt) matched their runbook steps word for word. The automated tests use mocked Google responses, so they never need a key, and the live service has not been load-tested.
- **Keyword retrieval.** BM25 matches words, not meaning. It finds the right runbook for the real log lines in the tests, but a failure described in words no runbook uses falls back to the category's default runbook.
- **Root cause is a heuristic.** "Earliest top-ranked error" is right for cascading failures like the sample, but logs from several unrelated incidents at once will be read as one incident.
- **Per-process state.** The rate limiter and cache live in memory, so each Cloud Run instance has its own. A multi-instance deployment would need a shared store such as Redis.
- **English rules.** Severity keywords and injection patterns are mostly English. Injection detection is a tripwire, not a guarantee: the real protection is that the AI never sees secrets, can only cite retrieved steps and can never lower severity.
