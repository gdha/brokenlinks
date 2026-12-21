#!/usr/bin/env python3
"""Tests for link normalization and request safety. No public network."""

from __future__ import annotations

import http.server
import ipaddress
import socket
import threading
import unittest

import brokenlinks


class ResolveLinkTests(unittest.TestCase):
    def test_ignores_non_http_and_control_characters(self):
        base = "https://example.com/docs/page"
        self.assertIsNone(brokenlinks.resolve_link(base, "#section"))
        self.assertIsNone(brokenlinks.resolve_link(base, "mailto:a@b.c"))
        self.assertIsNone(brokenlinks.resolve_link(base, "JavaScript:alert(1)"))
        self.assertIsNone(brokenlinks.resolve_link(base, "tel:+123"))
        self.assertIsNone(brokenlinks.resolve_link(base, "data:text/html,hi"))
        self.assertIsNone(brokenlinks.resolve_link(base, "http://example.com/\nSet-Cookie"))
        self.assertIsNone(brokenlinks.resolve_link(base, "http://evil.com\\@example.com/"))

    def test_strips_credentials_and_fragment(self):
        got = brokenlinks.resolve_link(
            "https://example.com/a",
            "https://user:secret@example.com/b#frag",
        )
        self.assertEqual(got, "https://example.com/b")

    def test_honors_base_and_relative_links(self):
        html = b"""
        <html><head><base href="/root/"></head>
        <body>
          <a href="next">n</a>
          <area href="mailto:x@y.z">
          <a href="https://other.example/x" rel="nofollow">e</a>
        </body></html>
        """
        links = brokenlinks.extract_links("https://example.com/ignored/page", html)
        self.assertEqual(
            links,
            [
                brokenlinks.Link("https://example.com/root/next", False),
                brokenlinks.Link("https://other.example/x", True),
            ],
        )

    def test_display_strips_terminal_escapes(self):
        shown = brokenlinks.display_url("https://example.com/\u001b[2J\u202e/secret")
        self.assertNotIn("\u001b", shown)
        self.assertNotIn("\u202e", shown)
        self.assertTrue(shown.startswith("https://example.com/"))


class AddressPolicyTests(unittest.TestCase):
    def test_public_and_special_ranges(self):
        public = ipaddress.ip_address("1.1.1.1")
        self.assertTrue(brokenlinks.is_public_ip(public))
        self.assertFalse(brokenlinks.is_always_blocked_ip(public))
        for raw in ("127.0.0.1", "10.1.2.3", "192.168.0.5", "169.254.169.254", "100.64.0.1", "::1"):
            ip = ipaddress.ip_address(raw)
            self.assertFalse(brokenlinks.is_public_ip(ip), raw)
        self.assertTrue(brokenlinks.is_always_blocked_ip(ipaddress.ip_address("169.254.169.254")))
        self.assertTrue(
            brokenlinks.is_always_blocked_ip(ipaddress.ip_address("::ffff:169.254.169.254"))
        )
        self.assertTrue(brokenlinks.is_always_blocked_ip(ipaddress.ip_address("224.0.0.1")))

    def test_private_scan_stays_on_the_start_host(self):
        start = frozenset({ipaddress.ip_address("192.168.1.10")})
        local = ipaddress.ip_address("192.168.1.10")
        other = ipaddress.ip_address("192.168.1.11")
        meta = ipaddress.ip_address("169.254.169.254")
        self.assertTrue(
            brokenlinks.address_allowed(
                local, 8080, allow_private=True, start_ips=start, start_port=8080
            )
        )
        self.assertFalse(
            brokenlinks.address_allowed(
                local, 6379, allow_private=True, start_ips=start, start_port=8080
            )
        )
        self.assertFalse(
            brokenlinks.address_allowed(
                other, 80, allow_private=True, start_ips=start, start_port=8080
            )
        )
        self.assertFalse(
            brokenlinks.address_allowed(
                meta, 80, allow_private=True, start_ips=start, start_port=8080
            )
        )
        self.assertFalse(
            brokenlinks.address_allowed(
                local, 80, allow_private=False, start_ips=start, start_port=8080
            )
        )

    def test_getaddrinfo_blocks_obscure_loopback_literals(self):
        start = frozenset({ipaddress.ip_address("1.1.1.1")})
        with brokenlinks.guarded_resolution(
            allow_private=True, start_ips=start, start_port=80
        ):
            with self.assertRaises(brokenlinks.BlockedAddress):
                socket.getaddrinfo("0177.0.0.1", 80, type=socket.SOCK_STREAM)
            with self.assertRaises(brokenlinks.BlockedAddress):
                socket.getaddrinfo("2130706433", 80, type=socket.SOCK_STREAM)
            infos = socket.getaddrinfo("1.1.1.1", 443, type=socket.SOCK_STREAM)
            self.assertTrue(infos)
        # The real resolver is restored.
        self.assertTrue(socket.getaddrinfo("127.0.0.1", 80, type=socket.SOCK_STREAM))

    def test_metadata_names_are_rejected(self):
        self.assertFalse(
            brokenlinks.host_name_allowed(
                "metadata.google.internal",
                allow_private=True,
                start_host="metadata.google.internal",
            )
        )
        self.assertFalse(
            brokenlinks.host_name_allowed(
                "localhost", allow_private=False, start_host="example.com"
            )
        )


class LocalCrawlTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        cls.port = cls.httpd.server_address[1]
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.thread.join(timeout=5)
        cls.httpd.server_close()

    def url(self, path: str) -> str:
        return f"http://127.0.0.1:{self.port}{path}"

    def test_depth_zero_checks_links_and_blocks_metadata(self):
        results = brokenlinks.crawl(
            self.url("/"),
            max_depth=0,
            timeout=3,
            same_domain=True,
            allow_private=True,
            ignore_robots=True,
            output=_Null(),
        )
        kinds = {item.url: item.kind for item in results.values()}
        self.assertEqual(kinds[self.url("/")], "ok")
        self.assertEqual(kinds[self.url("/ok")], "ok")
        self.assertEqual(kinds[self.url("/missing")], "broken")
        self.assertNotIn(self.url("/only-deep"), kinds)
        blocked = [item for item in results.values() if item.kind == "blocked"]
        blocked_urls = {item.url for item in blocked}
        self.assertIn("http://169.254.169.254/latest/meta-data/", blocked_urls)
        self.assertIn("http://10.255.255.1/secret", blocked_urls)
        self.assertTrue(all(item.status is None for item in blocked))

    def test_depth_one_follows_same_host_only(self):
        results = brokenlinks.crawl(
            self.url("/"),
            max_depth=1,
            timeout=3,
            same_domain=True,
            allow_private=True,
            ignore_robots=True,
            output=_Null(),
        )
        self.assertEqual(results[self.url("/only-deep")].kind, "broken")
        self.assertEqual(results[self.url("/only-deep")].status, 404)

    def test_redirect_to_metadata_is_blocked(self):
        results = brokenlinks.crawl(
            self.url("/redir"),
            max_depth=0,
            timeout=3,
            same_domain=True,
            allow_private=True,
            ignore_robots=True,
            output=_Null(),
        )
        check = results[self.url("/redir")]
        self.assertEqual(check.kind, "blocked")
        self.assertIn("address", check.error)

    def test_robots_txt_is_honored(self):
        results = brokenlinks.crawl(
            self.url("/robots-page"),
            max_depth=0,
            timeout=3,
            same_domain=True,
            allow_private=True,
            ignore_robots=False,
            output=_Null(),
        )
        self.assertEqual(results[self.url("/visible")].kind, "ok")
        self.assertEqual(results[self.url("/hidden")].kind, "skipped")
        self.assertNotIn(self.url("/hidden-child"), results)

    def test_public_mode_refuses_loopback(self):
        with self.assertRaises(brokenlinks.BlockedTarget):
            brokenlinks.crawl(
                self.url("/"),
                max_depth=0,
                timeout=3,
                same_domain=True,
                allow_private=False,
                output=_Null(),
            )


class _Null:
    def write(self, _text):
        return 0

    def flush(self):
        return None


class _Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/robots.txt":
            data = b"User-agent: *\nDisallow: /hidden\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        if self.path == "/redir":
            self.send_response(302)
            self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
            self.end_headers()
            return
        routes = {
            "/": (
                200,
                """<html><head><base href="/"></head><body>
                <a href="/ok">ok</a>
                <a href="/missing">missing</a>
                <a href="mailto:a@b.c">mail</a>
                <a href="javascript:alert(1)">js</a>
                <a href="http://169.254.169.254/latest/meta-data/">meta</a>
                <a href="http://10.255.255.1/secret">other-private</a>
                </body></html>""",
            ),
            "/ok": (200, '<html><a href="/only-deep">deep</a></html>'),
            "/only-deep": (404, "nope"),
            "/robots-page": (
                200,
                '<html><a href="/visible">v</a><a href="/hidden">h</a></html>',
            ),
            "/visible": (200, "<html>visible</html>"),
            "/hidden": (200, '<html><a href="/hidden-child">c</a></html>'),
        }
        status, body = routes.get(self.path, (404, "missing"))
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, _format, *_args):
        return


if __name__ == "__main__":
    unittest.main()
