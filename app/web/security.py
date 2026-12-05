"""HTTP hardening: security headers on every response and a request body size cap.

Both are plain ASGI middleware (no BaseHTTPMiddleware), so they add almost no
overhead and work for every route, static file and error response.
"""

from typing import Dict, Mapping, Optional

from fastapi import HTTPException
from starlette.datastructures import MutableHeaders
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

# The largest valid report is about 5,300 characters. 32 KB leaves room for
# JSON quoting and non-ASCII text, and stops huge bodies before they are parsed.
MAX_BODY_BYTES = 32 * 1024
# Raw logs are bigger: up to 200,000 characters, so /analyze alone gets 512 KB.
MAX_ANALYZE_BODY_BYTES = 512 * 1024
TOO_LARGE = "Request body is too large."

TRIAGE_PATH = "/triage"
ANALYZE_PATH = "/analyze"
NO_STORE_PATHS = frozenset({TRIAGE_PATH, ANALYZE_PATH})
BODY_LIMITS: Dict[str, int] = {ANALYZE_PATH: MAX_ANALYZE_BODY_BYTES}

# Strict CSP: only this server's own files, no inline scripts or styles, no
# plugins, no framing. The page uses textContent only, so this is a second wall.
CONTENT_SECURITY_POLICY = "; ".join(
    (
        "default-src 'none'",
        "script-src 'self'",
        "style-src 'self'",
        "img-src 'self'",
        "connect-src 'self'",
        "form-action 'self'",
        "base-uri 'none'",
        "frame-ancestors 'none'",
    )
)

BASE_HEADERS: Dict[str, str] = {
    "Content-Security-Policy": CONTENT_SECURITY_POLICY,
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",  # browsers apply it on HTTPS only
}


def security_headers(path: str) -> Dict[str, str]:
    """The headers to add to a response for `path`. Triage and analysis answers are never cached."""
    headers = dict(BASE_HEADERS)
    if path.rstrip("/") in NO_STORE_PATHS:
        headers["Cache-Control"] = "no-store"
    return headers


class SecurityHeadersMiddleware:
    """Adds `security_headers(path)` to every HTTP response, replacing any earlier value."""

    def __init__(self, app: ASGIApp) -> None:
        """Wrap the ASGI app."""
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Pass the request on, adding the security headers to the response start."""
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        extra = security_headers(scope.get("path", ""))

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                for name, value in extra.items():
                    headers[name] = value
            await send(message)

        await self.app(scope, receive, send_with_headers)


def _declared_length(scope: Scope) -> Optional[int]:
    """The Content-Length header as a number, or None if it is missing or not a number."""
    for name, value in scope.get("headers", ()):
        if name == b"content-length":
            try:
                return int(value)
            except ValueError:
                return None
    return None


class BodySizeLimitMiddleware:
    """Rejects request bodies over the path's limit with 413, before the JSON is parsed.

    Every path gets `max_bytes` unless `path_limits` gives it its own limit, so
    each route accepts only the size it needs. A declared Content-Length that
    is too big is refused at once. A body sent without one (chunked) is
    counted as it arrives and stopped at the limit.
    """

    def __init__(
        self, app: ASGIApp, max_bytes: int = MAX_BODY_BYTES, path_limits: Optional[Mapping[str, int]] = None
    ) -> None:
        """Wrap the ASGI app with a default limit and optional per-path limits."""
        self.app = app
        self.max_bytes = max_bytes
        self.path_limits = dict(path_limits or {})

    def limit_for(self, path: str) -> int:
        """The body size limit for a request path."""
        return self.path_limits.get(path.rstrip("/"), self.max_bytes)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Refuse an oversized body with 413, otherwise pass the request on with a counting receive."""
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        limit = self.limit_for(scope.get("path", ""))
        declared = _declared_length(scope)
        if declared is not None and declared > limit:
            await JSONResponse({"detail": TOO_LARGE}, status_code=413)(scope, receive, send)
            return
        received = 0

        async def limited_receive() -> Message:
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > limit:
                    # FastAPI re-raises HTTPException from body reading, so this becomes a 413.
                    raise HTTPException(status_code=413, detail=TOO_LARGE)
            return message

        await self.app(scope, limited_receive, send)
