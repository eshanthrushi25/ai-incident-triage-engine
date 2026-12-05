# AI Incident Triage Engine

**PromptWars submission. Vertical: AI incident triage for IT and application outages.**

An assistant for on-call engineers: paste an incident report (an alert, a user complaint, a log snippet) and get back a severity level, the team that should own it, and the first actions to take.

> Work in progress. Built step by step; see the commit history.

## Run locally

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/uvicorn app.main:app --reload
```

Then open http://127.0.0.1:8000/health

## Test

```bash
.venv/bin/pytest
```
