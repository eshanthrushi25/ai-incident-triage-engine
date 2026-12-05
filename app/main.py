"""FastAPI entry point.

Run locally with:  uvicorn app.main:app --reload
Then open http://127.0.0.1:8000/ for the triage page.

Routes:
  GET  /         the accessible triage page (HTML, with its JS and CSS under /static)
  GET  /health   liveness check
  POST /triage   an IncidentReport in, a TriageResult out (rate limited per client IP)

Report text is never logged. Behind a proxy, run uvicorn with --proxy-headers and
--forwarded-allow-ips so the rate limit sees real client IPs, not the proxy's.
"""

from pathlib import Path
from typing import Optional

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from app import __version__
from app.config import get_settings
from app.models import IncidentReport, TriageResult
from app.triage.engine import SuggestionClient
from app.web import (
    MAX_BODY_BYTES,
    BodySizeLimitMiddleware,
    RateLimiter,
    ResultCache,
    SecurityHeadersMiddleware,
    cached_triage,
    internal_error_handler,
    validation_error_handler,
)

STATIC_DIR = Path(__file__).resolve().parent / "static"
TOO_MANY = "Too many requests. Try again later."

router = APIRouter()


@router.api_route("/", methods=["GET", "HEAD"], include_in_schema=False)
def index() -> FileResponse:
    """The triage page. All script and style come from /static, so the strict CSP holds."""
    return FileResponse(STATIC_DIR / "index.html", media_type="text/html")


@router.get("/health")
@router.head("/health", include_in_schema=False)
def health() -> dict:
    """Liveness check. Reports whether AI enrichment is configured, never the key itself."""
    return {
        "status": "ok",
        "version": __version__,
        "ai_enabled": get_settings().ai_enabled,
    }


def client_ip(request: Request) -> str:
    """The caller's IP, as the server sees it."""
    return request.client.host if request.client else "unknown"


def enforce_rate_limit(request: Request) -> None:
    """Refuse the request with 429 and a Retry-After header when the client is over its limit."""
    decision = request.app.state.rate_limiter.check(client_ip(request))
    if not decision.allowed:
        raise HTTPException(
            status_code=429,
            detail=TOO_MANY,
            headers={"Retry-After": str(decision.retry_after)},
        )


@router.post(
    "/triage",
    response_model=TriageResult,
    dependencies=[Depends(enforce_rate_limit)],
    responses={
        413: {"description": "Request body is too large."},
        422: {"description": "The report failed validation. The submitted values are not echoed."},
        429: {"description": "Too many requests. See the Retry-After header."},
    },
)
def triage_endpoint(report: IncidentReport, request: Request) -> TriageResult:
    """Triage one incident report: severity, owning team, first actions and the reasons why."""
    state = request.app.state
    return cached_triage(report, state.result_cache, state.ai_client)


def create_app(
    *,
    rate_limiter: Optional[RateLimiter] = None,
    result_cache: Optional[ResultCache] = None,
    ai_client: Optional[SuggestionClient] = None,
) -> FastAPI:
    """Build the app. Tests pass their own limiter, cache or fake AI client.

    `ai_client` None means the Gemini client from settings (or rules only without a key).
    The interactive /docs page is off: its inline scripts would break the strict CSP.
    """
    application = FastAPI(
        title="AI Incident Triage Engine",
        version=__version__,
        description="Triage IT incidents: severity, owning team and first actions.",
        docs_url=None,
        redoc_url=None,
    )
    if rate_limiter is None:
        rate_limiter = RateLimiter(get_settings().rate_limit_per_minute)
    application.state.rate_limiter = rate_limiter
    application.state.result_cache = result_cache if result_cache is not None else ResultCache()
    application.state.ai_client = ai_client

    # Added last runs first: security headers wrap everything, including 413s.
    application.add_middleware(BodySizeLimitMiddleware, max_bytes=MAX_BODY_BYTES)
    application.add_middleware(SecurityHeadersMiddleware)
    application.add_exception_handler(RequestValidationError, validation_error_handler)
    application.add_exception_handler(Exception, internal_error_handler)

    application.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
    application.include_router(router)
    return application


app = create_app()
