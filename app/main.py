"""FastAPI entry point.

Run locally with:  uvicorn app.main:app --reload
Then open http://127.0.0.1:8000/ for the triage page.

Routes:
  GET  /                               the accessible log-analysis page (JS and CSS under /static)
  GET  /health                         liveness check
  POST /analyze                        raw logs in, a strict JSON IncidentAnalysis out (rate limited)
  POST /triage                         a short IncidentReport in, a TriageResult out (rate limited)
  GET  /runbooks                       the runbook repository
  GET  /runbooks/{id}                  one runbook's markdown, so every citation can be checked
  GET  /schema/incident-analysis.json  the JSON Schema of the /analyze response

Report text is never logged. Behind a proxy, set TRUSTED_PROXY_HOPS (1 on Cloud Run) so the
rate limit reads the client IP the proxy appended to X-Forwarded-For, never one the client wrote.
"""

from pathlib import Path
from typing import Any, Dict, List, Optional, Union

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Request
from fastapi import Path as PathParam
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles

from app import __version__
from app.analysis import IncidentAnalysis, LogAnalysisRequest
from app.analysis.models import RunbookInfo
from app.config import get_settings
from app.models import IncidentReport, TriageResult
from app.rag import default_library
from app.rag.runbooks import RUNBOOK_ID
from app.triage.engine import SuggestionClient
from app.web import (
    BODY_LIMITS,
    MAX_BODY_BYTES,
    BodySizeLimitMiddleware,
    RateLimiter,
    ResultCache,
    SecurityHeadersMiddleware,
    cached_analysis,
    cached_triage,
    internal_error_handler,
    validation_error_handler,
)

STATIC_DIR = Path(__file__).resolve().parent / "static"
TOO_MANY = "Too many requests. Try again later."
NOT_FOUND = "Runbook not found."
LIMITED: Dict[Union[int, str], Dict[str, Any]] = {
    413: {"description": "Request body is too large."},
    422: {"description": "The request failed validation. The submitted values are not echoed."},
    429: {"description": "Too many requests. See the Retry-After header."},
}

router = APIRouter()


@router.api_route("/", methods=["GET", "HEAD"], include_in_schema=False)
def index() -> FileResponse:
    """The triage page. All script and style come from /static, so the strict CSP holds."""
    return FileResponse(STATIC_DIR / "index.html", media_type="text/html")


@router.get("/health")
@router.head("/health", include_in_schema=False)
def health() -> Dict[str, Any]:
    """Liveness check. Reports whether AI enrichment is configured, never the key itself."""
    return {
        "status": "ok",
        "version": __version__,
        "ai_enabled": get_settings().ai_enabled,
    }


MAX_IP_CHARS = 64


def client_ip(request: Request) -> str:
    """The caller's IP, for the rate limit.

    Behind N trusted proxies (`TRUSTED_PROXY_HOPS`, 1 on Cloud Run), each proxy appends the
    address it saw to X-Forwarded-For, so the caller is the Nth entry from the right. Entries
    further left were written by the caller and can be forged, so they are never used: a fake
    X-Forwarded-For header cannot buy a fresh rate-limit allowance.
    """
    hops: int = request.app.state.trusted_proxy_hops
    if hops:
        header = ",".join(request.headers.getlist("x-forwarded-for"))
        hosts = [part.strip() for part in header.split(",") if part.strip()]
        if len(hosts) >= hops:
            return hosts[-hops][:MAX_IP_CHARS]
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


@router.post("/analyze", response_model=IncidentAnalysis, dependencies=[Depends(enforce_rate_limit)], responses=LIMITED)
def analyze_endpoint(body: LogAnalysisRequest, request: Request) -> IncidentAnalysis:
    """Analyse raw logs against the runbook repository: root cause, cited checklist, severity and owner."""
    state = request.app.state
    return cached_analysis(body, state.analysis_cache, state.ai_client)


@router.post("/triage", response_model=TriageResult, dependencies=[Depends(enforce_rate_limit)], responses=LIMITED)
def triage_endpoint(report: IncidentReport, request: Request) -> TriageResult:
    """Triage one short incident report: severity, owning team, first actions and the reasons why."""
    state = request.app.state
    return cached_triage(report, state.result_cache, state.ai_client)


@router.get("/runbooks", response_model=List[RunbookInfo])
def list_runbooks() -> List[RunbookInfo]:
    """Every runbook the analysis can retrieve and cite."""
    return [
        RunbookInfo(id=r.id, title=r.title, category=r.category, path=r.path, steps=len(r.steps))
        for r in default_library()
    ]


@router.get("/runbooks/{runbook_id}", response_class=PlainTextResponse, responses={404: {"description": NOT_FOUND}})
def get_runbook(runbook_id: str = PathParam(..., max_length=80, pattern=RUNBOOK_ID.pattern)) -> PlainTextResponse:
    """One runbook's markdown, exactly as cited. Looked up by ID in the loaded library, never by file path."""
    runbook = default_library().get(runbook_id)
    if runbook is None:
        raise HTTPException(status_code=404, detail=NOT_FOUND)
    return PlainTextResponse(runbook.text, media_type="text/plain; charset=utf-8")


@router.get("/schema/incident-analysis.json")
def incident_analysis_schema() -> Dict[str, Any]:
    """The JSON Schema every /analyze response follows, for webhook and tool integrations."""
    return IncidentAnalysis.model_json_schema()


def create_app(
    *,
    rate_limiter: Optional[RateLimiter] = None,
    result_cache: Optional[ResultCache] = None,
    ai_client: Optional[SuggestionClient] = None,
    analysis_cache: Optional[ResultCache] = None,
    trusted_proxy_hops: Optional[int] = None,
) -> FastAPI:
    """Build the app. Tests pass their own limiter, caches, fake AI client or proxy hop count.

    `ai_client` None means the Gemini client from settings (or rules only without a key).
    `trusted_proxy_hops` None means the value from settings (see `client_ip`).
    The runbooks are loaded here, so a malformed runbook stops the app at start-up.
    The interactive /docs page is off: its inline scripts would break the strict CSP.
    """
    default_library()
    application = FastAPI(
        title="AI Incident Triage Engine",
        version=__version__,
        description="Raw logs and markdown runbooks in; root cause, cited remediation checklist and strict JSON out.",
        docs_url=None,
        redoc_url=None,
    )
    if rate_limiter is None:
        rate_limiter = RateLimiter(get_settings().rate_limit_per_minute)
    application.state.rate_limiter = rate_limiter
    application.state.result_cache = result_cache if result_cache is not None else ResultCache()
    application.state.analysis_cache = analysis_cache if analysis_cache is not None else ResultCache()
    application.state.ai_client = ai_client
    application.state.trusted_proxy_hops = (
        get_settings().trusted_proxy_hops if trusted_proxy_hops is None else trusted_proxy_hops
    )

    # Added last runs first: security headers wrap everything, including 413s.
    application.add_middleware(BodySizeLimitMiddleware, max_bytes=MAX_BODY_BYTES, path_limits=BODY_LIMITS)
    application.add_middleware(SecurityHeadersMiddleware)
    # Starlette types every handler as taking Exception; this one only ever gets RequestValidationError.
    application.add_exception_handler(RequestValidationError, validation_error_handler)  # type: ignore[arg-type]
    application.add_exception_handler(Exception, internal_error_handler)

    application.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
    application.include_router(router)
    return application


app = create_app()
