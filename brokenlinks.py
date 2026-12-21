#!/usr/bin/env python3
"""
brokenlinks.py - Detect broken links in a given URL.

Usage:
    python brokenlinks.py <url> [--depth N] [--timeout SEC]

The checker requests only http and https URLs. By default it refuses
loopback, private, link-local, and cloud-metadata addresses, including
addresses discovered via redirects or DNS. Pass --allow-private to scan
an intentional local or intranet host; other private hosts linked from
the page are still refused, and link-local/metadata targets always are.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import socket
import sys
import time
import urllib.parse
import urllib.robotparser
from collections import deque
from contextlib import contextmanager
from dataclasses import dataclass

try:
    import requests
    from bs4 import BeautifulSoup
except ImportError:
    sys.exit(
        "Required packages are missing. Install them with:\n"
        "  pip install -r requirements.txt"
    )


USER_AGENT = "brokenlinks/1.1"
MAX_URL_LENGTH = 4096
DEFAULT_MAX_PAGES = 200
DEFAULT_BODY_BYTES = 1_000_000
ROBOTS_BODY_BYTES = 512_000
# Ports a private scan may touch, besides the port on the start URL.
_SAFE_PRIVATE_PORTS = frozenset({80, 443})

# Always refuse these, even with --allow-private. They are cloud metadata
# endpoints, not ordinary intranet hosts.
_ALWAYS_BLOCK_NETS = (
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("100.100.100.200/32"),  # Alibaba metadata
    ipaddress.ip_network("fd00:ec2::254/128"),  # AWS IMDS IPv6
)
_METADATA_HOSTS = frozenset(
    {
        "metadata",
        "metadata.google.internal",
        "instance-data",
    }
)
_LOCAL_SUFFIXES = (".localhost", ".local", ".localdomain", ".internal")


class BlockedTarget(Exception):
    """The URL must not be requested."""


class BlockedAddress(OSError):
    """Raised from getaddrinfo so HTTP libraries abort the connection."""


@dataclass
class Link:
    url: str
    nofollow: bool


@dataclass
class Check:
    url: str
    status: int | None
    error: str
    referrer: str
    kind: str  # ok, broken, warn, blocked, skipped


def hostname_key(host: str) -> str:
    host = host.strip().strip("[]").rstrip(".").lower()
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        return host
    return host


def _unwrap(ip: ipaddress.IPv4Address | ipaddress.IPv6Address):
    mapped = getattr(ip, "ipv4_mapped", None)
    return mapped if mapped is not None else ip


def is_always_blocked_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    ip = _unwrap(ip)
    if ip.is_multicast or ip.is_unspecified or ip.is_link_local:
        return True
    return any(ip in net for net in _ALWAYS_BLOCK_NETS)


def is_public_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    ip = _unwrap(ip)
    return bool(ip.is_global) and not is_always_blocked_ip(ip)


def address_allowed(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
    port: int | None,
    *,
    allow_private: bool,
    start_ips: frozenset[ipaddress.IPv4Address | ipaddress.IPv6Address],
    start_port: int,
) -> bool:
    """Return True if a TCP connection to this address is permitted.

    Public addresses are allowed on any port. Private and loopback
    addresses are allowed only with --allow-private, only when they
    belong to the start host, and only on port 80, 443, or the start
    port. Link-local and metadata addresses are never allowed.
    """
    ip = _unwrap(ip)
    if is_always_blocked_ip(ip):
        return False
    if is_public_ip(ip):
        return True
    if not allow_private or ip not in start_ips:
        return False
    if port is None:
        return False
    return port in _SAFE_PRIVATE_PORTS or port == start_port


def host_name_allowed(host: str, *, allow_private: bool, start_host: str) -> bool:
    """Reject metadata names and, unless scanning privately, local names."""
    key = hostname_key(host)
    if not key or key in _METADATA_HOSTS or key.endswith(".google.internal"):
        return False
    if allow_private:
        return True
    if key == "localhost" or key.endswith(_LOCAL_SUFFIXES):
        return False
    return True


def parse_ip_literal(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    text = host.strip().strip("[]")
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        return None


def _ip_from_sockaddr(sockaddr) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    raw = sockaddr[0]
    if isinstance(raw, bytes):
        raw = raw.decode("ascii", "replace")
    return ipaddress.ip_address(str(raw).split("%", 1)[0])


def _port_number(port) -> int | None:
    if port is None or port == "":
        return None
    try:
        value = int(port)
    except (TypeError, ValueError):
        return None
    if 0 < value <= 65535:
        return value
    return None


def resolve_ips(host: str, port: int) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    ips = []
    for info in infos:
        ips.append(_unwrap(_ip_from_sockaddr(info[4])))
    return ips


@contextmanager
def guarded_resolution(
    *,
    allow_private: bool,
    start_ips: frozenset,
    start_port: int,
):
    """Filter DNS results used by the HTTP client.

    Checking inside getaddrinfo means the addresses that are connected
    to are the same addresses that were approved, which closes the gap
    between a pre-check and a later lookup.
    """
    original = socket.getaddrinfo

    def wrapped(host, port, *args, **kwargs):
        infos = original(host, port, *args, **kwargs)
        port_num = _port_number(port)
        kept = []
        for info in infos:
            ip = _ip_from_sockaddr(info[4])
            if address_allowed(
                ip,
                port_num,
                allow_private=allow_private,
                start_ips=start_ips,
                start_port=start_port,
            ):
                kept.append(info)
        if infos and not kept:
            raise BlockedAddress(f"refusing non-public address for {host}")
        return kept

    socket.getaddrinfo = wrapped
    try:
        yield
    finally:
        socket.getaddrinfo = original


def display_url(url: str) -> str:
    """Render a URL for the terminal without credentials or control characters."""
    parts = urllib.parse.urlsplit(url)
    host = parts.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    netloc = host
    try:
        port = parts.port
    except ValueError:
        port = None
    if port:
        netloc = f"{netloc}:{port}"
    cleaned = urllib.parse.urlunsplit((parts.scheme, netloc, parts.path, parts.query, ""))
    banned = {
        "\u202a",
        "\u202b",
        "\u202c",
        "\u202d",
        "\u202e",
        "\u2066",
        "\u2067",
        "\u2068",
        "\u2069",
    }
    return "".join(ch for ch in cleaned if ch.isprintable() and ch not in banned)


def resolve_link(base: str, href: str) -> str | None:
    """Return an absolute http(s) URL, or None if the href should be ignored."""
    if href is None:
        return None
    href = href.strip()
    if not href:
        return None
    lowered = href.lower()
    if lowered.startswith(("#", "mailto:", "javascript:", "tel:", "data:", "blob:")):
        return None
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in href):
        return None
    if "\\" in href:
        return None
    try:
        absolute = urllib.parse.urljoin(base, href)
    except ValueError:
        return None
    absolute = urllib.parse.urldefrag(absolute)[0]
    if len(absolute) > MAX_URL_LENGTH:
        return None
    parts = urllib.parse.urlsplit(absolute)
    if parts.scheme not in ("http", "https"):
        return None
    if not parts.hostname or "\\" in parts.netloc:
        return None
    try:
        _ = parts.port
    except ValueError:
        return None
    # Drop userinfo so embedded credentials are never sent.
    return display_url(absolute)


def same_site(left: str, right: str) -> bool:
    a = urllib.parse.urlsplit(left).hostname
    b = urllib.parse.urlsplit(right).hostname
    if not a or not b:
        return False
    return hostname_key(a) == hostname_key(b)


def kind_for(status: int | None) -> str:
    if status is None:
        return "broken"
    if 200 <= status < 400:
        return "ok"
    if status in (401, 403, 429):
        return "warn"
    return "broken"


def effective_port(url: str) -> int:
    parts = urllib.parse.urlsplit(url)
    if parts.port:
        return parts.port
    return 443 if parts.scheme == "https" else 80


def normalize_start(url: str) -> str:
    url = url.strip()
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in url):
        raise BlockedTarget("URL contains control characters")
    parts = urllib.parse.urlsplit(url)
    if not parts.scheme or (
        parts.scheme not in ("http", "https")
        and not parts.netloc
        and parts.path.split("/", 1)[0].isdigit()
    ):
        url = "https://" + url
        parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https"):
        raise BlockedTarget(f"unsupported URL scheme: {parts.scheme}")
    if not parts.hostname:
        raise BlockedTarget("URL has no host")
    try:
        _ = parts.port
    except ValueError:
        raise BlockedTarget("URL has an invalid port") from None
    normalized = display_url(urllib.parse.urldefrag(url)[0])
    if not normalized:
        raise BlockedTarget("URL is empty after normalization")
    return normalized


def _read_limited(response: requests.Response, limit: int) -> tuple[bytes, bool]:
    data = bytearray()
    for chunk in response.iter_content(chunk_size=8192):
        if not chunk:
            continue
        data.extend(chunk)
        if len(data) > limit:
            return bytes(data[:limit]), True
    return bytes(data), False


def _exception_chain(exc: BaseException):
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        yield current
        current = current.__cause__ or current.__context__


def _is_blocked_error(exc: BaseException) -> bool:
    for item in _exception_chain(exc):
        if isinstance(item, BlockedAddress):
            return True
        if "refusing non-public address" in str(item):
            return True
    return False


def _response_error(exc: Exception) -> tuple[str, str]:
    """Map a requests exception to (error message, kind)."""
    if _is_blocked_error(exc):
        return "non-public or disallowed address", "blocked"
    if isinstance(exc, requests.exceptions.Timeout):
        return "timeout", "broken"
    if isinstance(exc, requests.exceptions.TooManyRedirects):
        return "too many redirects", "broken"
    if isinstance(exc, requests.exceptions.ConnectionError):
        return "connection error", "broken"
    return "request failed", "broken"


def validate_target(url: str, *, allow_private: bool, start_host: str) -> None:
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https"):
        raise BlockedTarget("unsupported URL scheme")
    host = parts.hostname or ""
    if not host_name_allowed(host, allow_private=allow_private, start_host=start_host):
        raise BlockedTarget("disallowed host name")
    literal = parse_ip_literal(host)
    if literal is not None and is_always_blocked_ip(literal):
        raise BlockedTarget("disallowed address")


def fetch(
    session: requests.Session,
    url: str,
    timeout: float,
    *,
    read_body: bool,
    body_limit: int,
    allow_private: bool,
    start_host: str,
    html_only: bool = True,
) -> tuple[int | None, bytes, str, str, bool]:
    """Return (status, body, error, kind, truncated).

    Redirects are followed one hop at a time so each target is normalized
    and checked before a connection is opened. kind is empty when the
    caller should classify from the status code.
    """
    current = url
    timeout_pair = (min(5.0, timeout), timeout)
    for _hop in range(6):
        try:
            validate_target(current, allow_private=allow_private, start_host=start_host)
        except BlockedTarget as exc:
            return None, b"", str(exc), "blocked", False
        try:
            response = session.get(
                current,
                timeout=timeout_pair,
                allow_redirects=False,
                stream=True,
            )
        except requests.exceptions.RequestException as exc:
            message, kind = _response_error(exc)
            return None, b"", message, kind, False
        except BlockedAddress:
            return None, b"", "non-public or disallowed address", "blocked", False
        except OSError as exc:
            message, kind = _response_error(exc)
            return None, b"", message, kind, False

        try:
            if response.is_redirect or (
                response.status_code in (301, 302, 303, 307, 308)
                and response.headers.get("Location")
            ):
                location = response.headers.get("Location", "")
                nxt = resolve_link(current, location)
                if not nxt:
                    return None, b"", "redirect to an unsupported URL", "blocked", False
                current = nxt
                continue
            status = response.status_code
            body = b""
            truncated = False
            if read_body and status < 400:
                ctype = response.headers.get("Content-Type", "").lower()
                if not html_only or "html" in ctype or "xhtml" in ctype:
                    try:
                        body, truncated = _read_limited(response, body_limit)
                    except (requests.exceptions.RequestException, OSError) as exc:
                        message, kind = _response_error(exc)
                        return None, b"", message, kind, False
            return status, body, "", "", truncated
        finally:
            response.close()
    return None, b"", "too many redirects", "broken", False


def extract_links(page_url: str, html: bytes) -> list[Link]:
    soup = BeautifulSoup(html, "html.parser")
    base = page_url
    base_tag = soup.find("base", href=True)
    if base_tag is not None:
        resolved = resolve_link(page_url, base_tag.get("href", ""))
        if resolved:
            base = resolved
    links: list[Link] = []
    by_url: dict[str, Link] = {}
    for tag in soup.find_all(["a", "area"]):
        href = tag.get("href")
        url = resolve_link(base, href)
        if not url:
            continue
        rel = tag.get("rel") or []
        if isinstance(rel, str):
            rel = rel.split()
        nofollow = any(part.lower() == "nofollow" for part in rel)
        if url in by_url:
            by_url[url].nofollow = by_url[url].nofollow and nofollow
            continue
        link = Link(url, nofollow)
        by_url[url] = link
        links.append(link)
    return links


def _robots_allowed(
    session: requests.Session,
    url: str,
    timeout: float,
    cache: dict[str, urllib.robotparser.RobotFileParser | None],
    *,
    ignore: bool,
    allow_private: bool,
    start_host: str,
) -> bool:
    if ignore:
        return True
    parts = urllib.parse.urlsplit(url)
    origin = f"{parts.scheme}://{parts.netloc}"
    if origin not in cache:
        cache[origin] = _load_robots(
            session,
            origin + "/robots.txt",
            timeout,
            allow_private=allow_private,
            start_host=start_host,
        )
    parser = cache[origin]
    if parser is None:
        return True
    return parser.can_fetch(USER_AGENT, url)


def _load_robots(
    session: requests.Session,
    robots_url: str,
    timeout: float,
    *,
    allow_private: bool,
    start_host: str,
) -> urllib.robotparser.RobotFileParser | None:
    status, body, _error, kind, _truncated = fetch(
        session,
        robots_url,
        timeout,
        read_body=True,
        body_limit=ROBOTS_BODY_BYTES,
        allow_private=allow_private,
        start_host=start_host,
        html_only=False,
    )
    if kind == "blocked" or status is None or status >= 400:
        return None
    parser = urllib.robotparser.RobotFileParser()
    if _truncated:
        parser.parse(["User-agent: *", "Disallow: /"])
        return parser
    parser.parse(body.decode("utf-8", "replace").splitlines())
    return parser


def _prepare_start(start_url: str, allow_private: bool) -> tuple[str, frozenset, int]:
    parts = urllib.parse.urlsplit(start_url)
    host = parts.hostname or ""
    start_host = hostname_key(host)
    port = effective_port(start_url)
    if not host_name_allowed(host, allow_private=allow_private, start_host=start_host):
        raise BlockedTarget(
            "host looks local or is a metadata name; "
            "pass --allow-private only for a specific intranet host"
        )
    literal = parse_ip_literal(host)
    if literal is not None and is_always_blocked_ip(literal):
        raise BlockedTarget("refusing link-local or metadata address")
    try:
        ips = resolve_ips(host, port)
    except socket.gaierror as exc:
        raise BlockedTarget(f"could not resolve host: {exc.strerror or exc}") from exc
    start_ips = frozenset(_unwrap(ip) for ip in ips)
    if any(is_always_blocked_ip(ip) for ip in start_ips):
        raise BlockedTarget("refusing link-local or metadata address")
    if not allow_private and not any(is_public_ip(ip) for ip in start_ips):
        raise BlockedTarget(
            "host does not resolve to a public address; "
            "pass --allow-private to scan this host"
        )
    return start_host, start_ips, port


def crawl(
    start_url: str,
    max_depth: int,
    timeout: float,
    same_domain: bool,
    *,
    allow_private: bool = False,
    max_pages: int = DEFAULT_MAX_PAGES,
    delay: float = 0.0,
    ignore_robots: bool = False,
    body_limit: int = DEFAULT_BODY_BYTES,
    trust_env: bool = False,
    output=None,
) -> dict[str, Check]:
    """BFS from start_url.

    Pages within max_depth on the same site are fetched and their links
    are extracted. Other links are checked and not followed. Depth 0
    checks the links on the start page and does not follow them.
    """
    if output is None:
        output = sys.stdout
    start_url = normalize_start(start_url)
    start_host, start_ips, start_port = _prepare_start(start_url, allow_private)

    session = requests.Session()
    session.trust_env = trust_env
    session.max_redirects = 5
    session.headers.update(
        {
            "User-Agent": USER_AGENT,
            "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8",
        }
    )

    results: dict[str, Check] = {}
    # Pending jobs keyed by URL so a later same-site link can upgrade a
    # check-only job into a page we extract links from.
    pending: dict[str, tuple[str, int, str, bool]] = {
        start_url: (start_url, 0, "", True)
    }
    queue: deque[str] = deque([start_url])
    robots: dict[str, urllib.robotparser.RobotFileParser | None] = {}
    requests_made = 0

    def enqueue(url: str, depth: int, referrer: str, extract: bool) -> None:
        if url in results:
            return
        current = pending.get(url)
        if current is not None:
            if extract and not current[3]:
                pending[url] = (url, min(current[1], depth), current[2] or referrer, True)
            return
        if len(results) + len(queue) >= max_pages:
            return
        pending[url] = (url, depth, referrer, extract)
        queue.append(url)

    def emit(check: Check) -> None:
        label = {
            "ok": "OK",
            "broken": "BROKEN",
            "warn": "WARN",
            "blocked": "SKIP",
            "skipped": "SKIP",
        }[check.kind]
        status = check.status if check.status is not None else "ERR"
        line = f"{label:6}  [{status}]  {display_url(check.url)}"
        if check.error:
            line += f"  ({check.error})"
        if check.referrer:
            line += f"  (found on: {display_url(check.referrer)})"
        print(line, file=output, flush=True)

    with guarded_resolution(
        allow_private=allow_private,
        start_ips=start_ips,
        start_port=start_port,
    ):
        while queue:
            url = queue.popleft()
            _url, depth, referrer, extract = pending.pop(url)
            if url in results:
                continue
            if len(results) >= max_pages:
                print(
                    f"Stopped after {max_pages} URLs (--max-pages).",
                    file=output,
                    flush=True,
                )
                break

            if not _robots_allowed(
                session,
                url,
                timeout,
                robots,
                ignore=ignore_robots,
                allow_private=allow_private,
                start_host=start_host,
            ):
                check = Check(url, None, "disallowed by robots.txt", referrer, "skipped")
                results[url] = check
                emit(check)
                continue

            if requests_made and delay:
                time.sleep(delay)
            requests_made += 1
            status, body, error, forced_kind, truncated = fetch(
                session,
                url,
                timeout,
                read_body=extract,
                body_limit=body_limit,
                allow_private=allow_private,
                start_host=start_host,
            )
            kind = forced_kind or kind_for(status)
            if truncated:
                error = "page exceeded the body limit; links were not extracted"
                body = b""
            check = Check(url, status, error, referrer, kind)
            results[url] = check
            emit(check)

            if not extract or not body or kind != "ok":
                continue
            if depth > max_depth:
                continue
            for link in extract_links(url, body):
                follow = (
                    not link.nofollow
                    and depth < max_depth
                    and (not same_domain or same_site(start_url, link.url))
                )
                enqueue(link.url, depth + 1, url, follow)

    return results


def _print_summary(results: dict[str, Check], output) -> int:
    broken = [item for item in results.values() if item.kind == "broken"]
    warned = [item for item in results.values() if item.kind == "warn"]
    skipped = [item for item in results.values() if item.kind in ("blocked", "skipped")]
    print(f"\n{'=' * 60}", file=output)
    print(f"Total links checked : {len(results)}", file=output)
    print(f"Broken links found  : {len(broken)}", file=output)
    if warned:
        print(f"Warnings            : {len(warned)}", file=output)
    if skipped:
        print(f"Skipped             : {len(skipped)}", file=output)
    if broken:
        print("\nBroken links summary:", file=output)
        for item in broken:
            status = str(item.status) if item.status is not None else "ERR"
            ref = f"  (found on: {display_url(item.referrer)})" if item.referrer else ""
            extra = f"  ({item.error})" if item.error else ""
            print(f"  [{status}] {display_url(item.url)}{extra}{ref}", file=output)
    return 1 if broken else 0


def _print_json(start_url: str, results: dict[str, Check]) -> None:
    payload = {
        "start_url": display_url(start_url),
        "checked": len(results),
        "broken": sum(1 for item in results.values() if item.kind == "broken"),
        "results": [
            {
                "url": display_url(item.url),
                "status": item.status,
                "error": item.error,
                "referrer": display_url(item.referrer) if item.referrer else "",
                "kind": item.kind,
            }
            for item in results.values()
        ],
    }
    json.dump(payload, sys.stdout, indent=2)
    sys.stdout.write("\n")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Detect broken links in a given URL.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("url", help="Starting URL to check")
    parser.add_argument(
        "--depth",
        type=int,
        default=2,
        metavar="N",
        help="How many levels of same-site pages to follow (default: 2; 0 = links on the start page only)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=10,
        metavar="SEC",
        help="Request timeout in seconds (default: 10)",
    )
    parser.add_argument(
        "--no-same-domain",
        action="store_true",
        help="Also follow links to other sites, up to --depth",
    )
    parser.add_argument(
        "--allow-private",
        action="store_true",
        help="Allow the start host if it is loopback or private. Other private hosts are still blocked",
    )
    parser.add_argument(
        "--max-pages",
        type=int,
        default=DEFAULT_MAX_PAGES,
        metavar="N",
        help=f"Maximum URLs to check (default: {DEFAULT_MAX_PAGES})",
    )
    parser.add_argument(
        "--delay",
        type=float,
        default=0.0,
        metavar="SEC",
        help="Pause between requests (default: 0)",
    )
    parser.add_argument(
        "--ignore-robots",
        action="store_true",
        help="Fetch URLs even when robots.txt disallows them",
    )
    parser.add_argument(
        "--trust-env",
        action="store_true",
        help="Honor HTTP(S)_PROXY and netrc. A proxy can bypass address checks",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print a JSON report to stdout",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.depth < 0:
        parser.error("--depth must be >= 0")
    if args.timeout <= 0:
        parser.error("--timeout must be > 0")
    if args.max_pages < 1:
        parser.error("--max-pages must be >= 1")
    if args.delay < 0:
        parser.error("--delay must be >= 0")

    try:
        start_url = normalize_start(args.url)
        _prepare_start(start_url, args.allow_private)
    except BlockedTarget as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    log = sys.stderr if args.json else sys.stdout
    print(f"Checking links starting at: {display_url(start_url)}", file=log)
    print(
        f"Max depth: {args.depth}  |  Timeout: {args.timeout:g}s  |  "
        f"Max pages: {args.max_pages}",
        file=log,
    )
    print(file=log)

    try:
        results = crawl(
            start_url=start_url,
            max_depth=args.depth,
            timeout=args.timeout,
            same_domain=not args.no_same_domain,
            allow_private=args.allow_private,
            max_pages=args.max_pages,
            delay=args.delay,
            ignore_robots=args.ignore_robots,
            trust_env=args.trust_env,
            output=log,
        )
    except BlockedTarget as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("\nStopped.", file=sys.stderr)
        return 130

    if args.json:
        _print_json(start_url, results)
    return _print_summary(results, log)


if __name__ == "__main__":
    sys.exit(main())
