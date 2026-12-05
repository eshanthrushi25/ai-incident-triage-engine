"""Error responses that never echo what the client sent.

FastAPI's default 422 body repeats the submitted value ("input"), which could
be a pasted secret. Here each error keeps only where it is (`loc`), a fixed
message (`msg`) and the error code (`type`). Unknown field names are replaced
too, since a client can put any text in a key.
"""

from typing import Any, Dict, List, Sequence, Union

from fastapi import Request
from fastapi.exceptions import RequestValidationError
from starlette.responses import JSONResponse

from app.analysis.models import LogAnalysisRequest
from app.models import IncidentReport
from app.web.security import security_headers

KNOWN_NAMES = (
    frozenset(IncidentReport.model_fields)
    | frozenset(LogAnalysisRequest.model_fields)
    | {"body", "path", "runbook_id"}
)
UNKNOWN_FIELD = "(unknown field)"
INTERNAL_ERROR = "Internal server error."


def safe_loc(loc: Sequence[Any]) -> List[Union[str, int]]:
    """The error location with any client-made field name replaced."""
    return [part if isinstance(part, int) or part in KNOWN_NAMES else UNKNOWN_FIELD for part in loc]


def safe_errors(errors: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Validation errors without the submitted input or its context."""
    return [
        {
            "loc": safe_loc(error.get("loc", ())),
            "msg": str(error.get("msg", "Invalid value.")),
            "type": str(error.get("type", "value_error")),
        }
        for error in errors
    ]


def validation_error_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
    """422 with safe error details only."""
    return JSONResponse(status_code=422, content={"detail": safe_errors(exc.errors())})


def internal_error_handler(request: Request, exc: Exception) -> JSONResponse:
    """500 with a fixed message: no traceback or error text reaches the client.

    This response is sent outside the middleware stack, so it adds the security
    headers itself.
    """
    return JSONResponse(
        status_code=500,
        content={"detail": INTERNAL_ERROR},
        headers=security_headers(request.url.path),
    )
