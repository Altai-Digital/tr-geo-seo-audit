"""Zero-dependency SEO, GEO, and AEO technical auditor for Python 3.10+."""

from __future__ import annotations

from .audit import audit_url
from .ssrf import SsrfError, assert_safe_url, normalize_url, safe_fetch

__version__ = "1.0.0"

__all__ = [
    "__version__",
    "SsrfError",
    "assert_safe_url",
    "audit_url",
    "normalize_url",
    "safe_fetch",
]
