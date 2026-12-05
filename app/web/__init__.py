"""The web layer: rate limiting, result cache, security headers and safe errors."""

from app.web.cache import ResultCache, cache_key, cached_analysis, cached_triage
from app.web.errors import internal_error_handler, validation_error_handler
from app.web.rate_limit import RateDecision, RateLimiter
from app.web.security import (
    BODY_LIMITS,
    MAX_ANALYZE_BODY_BYTES,
    MAX_BODY_BYTES,
    BodySizeLimitMiddleware,
    SecurityHeadersMiddleware,
    security_headers,
)

__all__ = [
    "BODY_LIMITS",
    "MAX_ANALYZE_BODY_BYTES",
    "MAX_BODY_BYTES",
    "BodySizeLimitMiddleware",
    "RateDecision",
    "RateLimiter",
    "ResultCache",
    "SecurityHeadersMiddleware",
    "cache_key",
    "cached_analysis",
    "cached_triage",
    "internal_error_handler",
    "security_headers",
    "validation_error_handler",
]
