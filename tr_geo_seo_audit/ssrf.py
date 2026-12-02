"""URL validation, SSRF protection, and bounded HTTP fetching."""

from __future__ import annotations

import ipaddress
import socket
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Callable, Dict, Iterable, List, Optional, Tuple

DEFAULT_TIMEOUT_SECONDS = 10.0
DEFAULT_MAX_BYTES = 2 * 1024 * 1024  # 2 MiB
DEFAULT_MAX_REDIRECTS = 5
DEFAULT_USER_AGENT = "tr-geo-seo-audit/1.0 (+https://altai.digital/seo-geo-aeo-testi)"

BLOCKED_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata",
        "metadata.google.internal",
    }
)

BLOCKED_SUFFIXES = (
    ".localhost",
    ".local",
    ".internal",
    ".home.arpa",
    ".localdomain",
)

CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
BENCHMARK_NETWORK = ipaddress.ip_network("198.18.0.0/15")


class SsrfError(ValueError):
    """Raised when a URL fails SSRF or scheme validation."""


@dataclass
class FetchResponse:
    url: str
    status: int
    headers: Dict[str, str]
    body: bytes
    redirect_chain: List[Tuple[str, int]]

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")


ResolverFn = Callable[[str], Iterable[str]]
FetcherFn = Callable[[str], FetchResponse]


def normalize_url(raw_url: str) -> str:
    trimmed = raw_url.strip()
    if not trimmed:
        raise SsrfError("URL must not be empty.")

    if "://" not in trimmed:
        trimmed = f"https://{trimmed}"

    parsed = urllib.parse.urlsplit(trimmed)
    if parsed.scheme.lower() not in ("http", "https"):
        raise SsrfError(
            f"Unsupported scheme '{parsed.scheme}'. Only http and https are allowed."
        )
    if parsed.username or parsed.password:
        raise SsrfError("URLs containing embedded credentials are not allowed.")
    if not parsed.hostname:
        raise SsrfError("URL must include a hostname.")

    path = parsed.path or "/"
    return urllib.parse.urlunsplit(
        (parsed.scheme.lower(), parsed.netloc, path, parsed.query, "")
    )


def is_private_or_reserved_ip(raw_ip: str) -> bool:
    clean = raw_ip.strip().strip("[]").split("%")[0]
    try:
        addr = ipaddress.ip_address(clean)
    except ValueError:
        return True

    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped

    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    ):
        return True

    if isinstance(addr, ipaddress.IPv4Address):
        if addr in CGNAT_NETWORK or addr in BENCHMARK_NETWORK:
            return True

    return False


def _default_resolve(hostname: str) -> List[str]:
    infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    ips: List[str] = []
    for info in infos:
        sockaddr = info[4]
        if sockaddr and isinstance(sockaddr[0], str):
            ip_str = sockaddr[0]
            if ip_str not in ips:
                ips.append(ip_str)
    return ips


def assert_safe_url(url: str, resolver: Optional[ResolverFn] = None) -> str:
    normalized = normalize_url(url)
    parsed = urllib.parse.urlsplit(normalized)
    host = (parsed.hostname or "").lower().rstrip(".")

    if host in BLOCKED_HOSTNAMES or any(host.endswith(suf) for suf in BLOCKED_SUFFIXES):
        raise SsrfError(f"Blocked local or internal hostname: {host}")

    try:
        ipaddress.ip_address(host.strip("[]"))
        is_ip_literal = True
    except ValueError:
        is_ip_literal = False

    if is_ip_literal:
        if is_private_or_reserved_ip(host):
            raise SsrfError(f"Blocked private or reserved IP address: {host}")
        return normalized

    resolve_fn = resolver or _default_resolve
    try:
        resolved = list(resolve_fn(host))
    except OSError as exc:
        raise SsrfError(f"DNS resolution failed for '{host}': {exc}") from exc

    if not resolved:
        raise SsrfError(f"No DNS records found for '{host}'.")

    for ip_str in resolved:
        if is_private_or_reserved_ip(ip_str):
            raise SsrfError(
                f"Blocked hostname '{host}' resolving to private or reserved IP ({ip_str})."
            )

    return normalized


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None


def safe_fetch(
    url: str,
    *,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    max_bytes: int = DEFAULT_MAX_BYTES,
    max_redirects: int = DEFAULT_MAX_REDIRECTS,
    user_agent: str = DEFAULT_USER_AGENT,
    resolver: Optional[ResolverFn] = None,
) -> FetchResponse:
    opener = urllib.request.build_opener(_NoRedirectHandler())
    current = normalize_url(url)
    chain: List[Tuple[str, int]] = []

    for hop in range(max_redirects + 1):
        assert_safe_url(current, resolver=resolver)
        req = urllib.request.Request(
            current,
            headers={
                "User-Agent": user_agent,
                "Accept": "text/html,application/xhtml+xml,application/xml,text/plain;q=0.9,*/*;q=0.8",
            },
            method="GET",
        )

        status: int
        headers: Dict[str, str]
        body: bytes
        try:
            with opener.open(req, timeout=timeout) as resp:
                status = getattr(resp, "status", resp.getcode())
                headers = {k.lower(): v for k, v in resp.headers.items()}
                body = resp.read(max_bytes)
        except urllib.error.HTTPError as err:
            status = err.code
            headers = {k.lower(): v for k, v in err.headers.items()} if err.headers else {}
            try:
                body = err.read(max_bytes) if err.fp else b""
            except Exception:
                body = b""

        chain.append((current, status))

        if status in (301, 302, 303, 307, 308) and "location" in headers:
            if hop == max_redirects:
                raise RuntimeError(
                    f"Exceeded maximum redirects ({max_redirects}) for {current}"
                )
            current = urllib.parse.urljoin(current, headers["location"])
            continue

        return FetchResponse(
            url=current,
            status=status,
            headers=headers,
            body=body,
            redirect_chain=chain,
        )

    raise RuntimeError(f"Exceeded maximum redirects ({max_redirects})")
