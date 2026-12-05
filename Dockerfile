# AI Incident Triage Engine: a small image for Cloud Run.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /srv

# Dependencies first, so code changes do not reinstall them.
COPY requirements.txt .
RUN pip install -r requirements.txt

# Only what the app needs at run time: no tests, no secrets.
COPY app/ app/
COPY runbooks/ runbooks/
COPY schemas/ schemas/

# Run as a non-root user that cannot write to the code.
RUN useradd --system --uid 10001 --no-create-home appuser
USER appuser

EXPOSE 8080

# Cloud Run's front end appends the real client IP as the last X-Forwarded-For entry.
# The rate limit reads exactly that entry (app/main.py client_ip); anything to its left
# is written by the client and ignored. uvicorn's own proxy parsing is off because it
# would trust the leftmost, forgeable entry.
ENV TRUSTED_PROXY_HOPS=1

# Shell form so ${PORT} expands (Cloud Run sets it).
CMD uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8080} --no-proxy-headers
