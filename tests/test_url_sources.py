import contextlib
import http.client
import importlib
import io
import socket
import ssl
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import zstandard as zstd

from tests.fixtures import demo, message, voice
from cs2_demo_sanitizer.demo import run
from cs2_demo_sanitizer.sources import SourceError, open_restricted_url, open_url

cli = importlib.import_module("cs2-demo-sanitizer")


SECRET = "fake-secret-signature"
URL = "https://example.test:8443/a%2Fb+name?x=1&x=2&signature=" + SECRET


class Socket:
    def __init__(self, response):
        self.response = response

    def makefile(self, *args, **kwargs):
        return io.BytesIO(self.response)


class Connection:
    def __init__(self, wire):
        self.wire = wire
        self.requests = []
        self.closed = False
        self.response = None

    def request(self, method, target, *args, **kwargs):
        self.requests.append((method, target, kwargs))

    def getresponse(self):
        self.response = http.client.HTTPResponse(Socket(self.wire))
        self.response.begin()
        return self.response

    def close(self):
        self.closed = True


def response(body, headers=b"", status=b"200 OK"):
    return b"HTTP/1.1 " + status + b"\r\n" + headers + b"\r\n" + body


class SourceTests(unittest.TestCase):
    def connection(self, wire):
        connection = Connection(wire)
        patcher = patch("http.client.HTTPSConnection", return_value=connection)
        self.addCleanup(patcher.stop)
        constructor = patcher.start()
        return connection, constructor

    def test_exact_target_single_get_and_close(self):
        conn, constructor = self.connection(response(b"abcdef", b"Content-Length: 6\r\n"))
        with open_url(URL) as stream:
            self.assertEqual(stream.read(2), b"ab")
            self.assertEqual(stream.read(), b"cdef")
        self.assertEqual(len(conn.requests), 1)
        method, target, kwargs = conn.requests[0]
        self.assertEqual((method, target), ("GET", "/a%2Fb+name?x=1&x=2&signature=" + SECRET))
        self.assertEqual(kwargs.get("headers", {}).get("Accept-Encoding"), "identity")
        self.assertTrue(conn.closed)
        self.assertTrue(conn.response.isclosed())
        constructor.assert_called_once()

    def test_chunked_response(self):
        self.connection(response(b"2\r\nab\r\n3\r\ncde\r\n0\r\n\r\n", b"Transfer-Encoding: chunked\r\n"))
        with open_url(URL) as stream:
            self.assertEqual(stream.read(), b"abcde")

    def test_truncated_transport_is_rejected(self):
        cases = [response(b"abc", b"Content-Length: 10\r\n"),
                 response(b"3\r\nabc\r\n", b"Transfer-Encoding: chunked\r\n")]
        for wire in cases:
            with self.subTest(wire=wire):
                conn = Connection(wire)
                with patch("http.client.HTTPSConnection", return_value=conn):
                    with self.assertRaises((ValueError, OSError)) as caught:
                        with open_url(URL) as stream:
                            while stream.read(2):
                                pass
                self.assertNotIn(SECRET, str(caught.exception))
                self.assertTrue(conn.closed)

    def test_http_errors_do_not_expose_response_or_url(self):
        for status in (b"403 Forbidden", b"404 Not Found", b"302 Found", b"206 Partial Content"):
            with self.subTest(status=status):
                conn = Connection(response(SECRET.encode(), b"", status))
                with patch("http.client.HTTPSConnection", return_value=conn):
                    with self.assertRaises((ValueError, OSError)) as caught:
                        with open_url(URL):
                            pass
                self.assertNotIn(SECRET, str(caught.exception))
                self.assertTrue(conn.closed)
                self.assertEqual(len(conn.requests), 1)

    def test_timeout_is_sanitized(self):
        conn = Connection(b"")
        with patch.object(conn, "getresponse", side_effect=TimeoutError(SECRET)):
            with patch("http.client.HTTPSConnection", return_value=conn):
                with self.assertRaises((ValueError, OSError)) as caught:
                    with open_url(URL):
                        pass
        self.assertNotIn(SECRET, str(caught.exception))
        self.assertTrue(conn.closed)

    def test_tls_failure_is_sanitized(self):
        with patch("http.client.HTTPSConnection", side_effect=ssl.SSLError(SECRET)):
            with self.assertRaises((ValueError, OSError)) as caught:
                with open_url(URL):
                    pass
        self.assertNotIn(SECRET, str(caught.exception))

    def test_reject_unsafe_urls(self):
        for url in ("http://example.test/a", "https://user:pass@example.test/a",
                    "https://example.test/a#fragment", "https://example.test/a\nheader"):
            with self.subTest(url=url), patch("http.client.HTTPSConnection") as constructor:
                with self.assertRaises((ValueError, OSError)):
                    with open_url(url):
                        pass
                constructor.assert_not_called()


HOST = "bucket.example"
RESTRICTED_URL = "https://bucket.example/a%2Fb+name?x=1&x=2&sig=secret"
PUBLIC = (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 443))
PRIVATE = (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))


class RestrictedSourcesTests(unittest.TestCase):
    def run_source(self, wire, url=RESTRICTED_URL):
        conn = Connection(wire)
        with patch("cs2_demo_sanitizer.sources.socket.getaddrinfo", return_value=[PUBLIC]) as dns:
            with patch("cs2_demo_sanitizer.sources._PinnedHTTPSConnection", return_value=conn) as factory:
                with open_restricted_url(url) as stream:
                    self.assertTrue(stream.peek(1))
                    data = stream.read()
        dns.assert_called_once()
        factory.assert_called_once_with(HOST, PUBLIC)
        return conn, data

    def test_exact_signed_target_and_single_request(self):
        conn, data = self.run_source(response(b"hello", b"Content-Length: 5\r\n"))
        self.assertEqual(data, b"hello")
        self.assertEqual(conn.requests, [("GET", "/a%2Fb+name?x=1&x=2&sig=secret", {"headers": {"Host": HOST, "Accept-Encoding": "identity"}})])
        self.assertTrue(conn.closed)

    def test_rejects_invalid_and_disallowed_before_dns(self):
        for url in ("http://bucket.example/a", "https://user@bucket.example/a", "https://bucket.example/a#x", "https://bucket.example:8443/a"):
            with self.subTest(url=url), patch("cs2_demo_sanitizer.sources.socket.getaddrinfo") as dns:
                with self.assertRaises(SourceError) as exc:
                    with open_restricted_url(url):
                        pass
                self.assertEqual(exc.exception.status, 400)
                dns.assert_not_called()

    def test_all_dns_answers_must_be_public(self):
        with patch("cs2_demo_sanitizer.sources.socket.getaddrinfo", return_value=[PUBLIC, PRIVATE]):
            with patch("cs2_demo_sanitizer.sources._PinnedHTTPSConnection") as factory:
                with self.assertRaises(SourceError) as exc:
                    with open_restricted_url(RESTRICTED_URL):
                        pass
                self.assertEqual(exc.exception.status, 400)
                factory.assert_not_called()

    def test_status_and_framing_errors(self):
        for wire, status in ((response(b"secret", status=b"403 Forbidden"), 403),
                             (response(b"secret", status=b"404 Not Found"), 404),
                             (response(b"", status=b"302 Found"), 502),
                             (response(b"x", b"Content-Length: 4\r\n"), 502)):
            with self.subTest(status=status), patch("cs2_demo_sanitizer.sources.socket.getaddrinfo", return_value=[PUBLIC]):
                conn = Connection(wire)
                with patch("cs2_demo_sanitizer.sources._PinnedHTTPSConnection", return_value=conn):
                    with self.assertRaises(SourceError) as exc:
                        with open_restricted_url(RESTRICTED_URL) as stream:
                            stream.read()
                    self.assertEqual(exc.exception.status, status)
                    self.assertNotIn("secret", str(exc.exception))
                    self.assertTrue(conn.closed)

    def test_size_limit_with_and_without_length(self):
        for headers in (b"Content-Length: 4\r\n", b""):
            with self.subTest(headers=headers), patch("cs2_demo_sanitizer.sources._MAX_SOURCE_BYTES", 3):
                with patch("cs2_demo_sanitizer.sources.socket.getaddrinfo", return_value=[PUBLIC]):
                    with patch("cs2_demo_sanitizer.sources._PinnedHTTPSConnection", return_value=Connection(response(b"abcd", headers))):
                        with self.assertRaises(SourceError) as exc:
                            with open_restricted_url(RESTRICTED_URL) as stream:
                                stream.read()
                        self.assertEqual(exc.exception.status, 413)

    def test_peek_accumulates_short_chunks(self):
        wire = response(b"1\r\na\r\n1\r\nb\r\n1\r\nc\r\n1\r\nd\r\n0\r\n\r\n", b"Transfer-Encoding: chunked\r\n")
        with patch("cs2_demo_sanitizer.sources.socket.getaddrinfo", return_value=[PUBLIC]):
            with patch("cs2_demo_sanitizer.sources._PinnedHTTPSConnection", return_value=Connection(wire)):
                with open_restricted_url(RESTRICTED_URL) as stream:
                    self.assertTrue(stream.peek(4).startswith(b"abcd"))
                    self.assertEqual(stream.read(), b"abcd")

    def test_nonpublic_special_addresses_rejected(self):
        for address in ("224.0.0.1", "127.0.0.1", "192.168.1.1", "169.254.169.254", "::ffff:8.8.8.8"):
            family = socket.AF_INET6 if ":" in address else socket.AF_INET
            answer = (family, socket.SOCK_STREAM, 6, "", (address, 443))
            with self.subTest(address=address), patch("cs2_demo_sanitizer.sources.socket.getaddrinfo", return_value=[answer]):
                with self.assertRaises(SourceError) as exc:
                    with open_restricted_url(RESTRICTED_URL):
                        pass
                self.assertEqual(exc.exception.status, 400)

    def test_caller_exception_passes_through(self):
        with patch("cs2_demo_sanitizer.sources.socket.getaddrinfo", return_value=[PUBLIC]):
            with patch("cs2_demo_sanitizer.sources._PinnedHTTPSConnection", return_value=Connection(response(b"ok"))):
                with self.assertRaisesRegex(ValueError, "caller"):
                    with open_restricted_url(RESTRICTED_URL):
                        raise ValueError("caller")


class URLTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)
        self.keep = message(55, b"entity data")
        self.original = demo([voice(), self.keep])
        self.clean = demo([voice(silent=True), self.keep])

    def request(self, data):
        conn = Connection(response(data, f"Content-Length: {len(data)}\r\n".encode()))
        return conn, patch("http.client.HTTPSConnection", return_value=conn)

    def test_streams_compressed_with_one_get(self):
        data = zstd.ZstdCompressor(write_checksum=True).compress(self.original)
        target = self.directory / "clean.dem.zst"
        conn, transport = self.request(data)
        with transport, patch("tempfile.NamedTemporaryFile", wraps=tempfile.NamedTemporaryFile) as staging:
            result = run(URL, target)
        self.assertEqual(staging.call_count, 1)
        self.assertEqual((result.messages, result.affected), (3, 3))
        self.assertEqual(zstd.ZstdDecompressor().decompress(target.read_bytes()), self.clean)
        self.assertEqual(len(conn.requests), 1)
        self.assertEqual(set(self.directory.iterdir()), {target})

    def test_plain_url_input_is_rejected_without_publishing(self):
        target = self.directory / "clean.dem.zst"
        conn, transport = self.request(self.original)
        with transport, self.assertRaises(ValueError):
            run(URL, target)
        self.assertEqual(len(conn.requests), 1)
        self.assertEqual(list(self.directory.iterdir()), [])

    def test_dry_runs_create_no_files(self):
        data = zstd.ZstdCompressor().compress(self.original)
        conn, transport = self.request(data)
        with transport, patch("tempfile.NamedTemporaryFile", side_effect=AssertionError("unexpected staging")):
            self.assertEqual(run(URL).messages, 3)
        self.assertEqual(len(conn.requests), 1)
        self.assertEqual(list(self.directory.iterdir()), [])

    def test_invalid_or_truncated_input_never_published(self):
        target = self.directory / "clean.dem.zst"
        archive = zstd.ZstdCompressor().compress(self.original)
        invalid_demo = zstd.ZstdCompressor().compress(b"not a demo")
        for data, declared in ((invalid_demo, len(invalid_demo)), (archive[:-1], len(archive)),
                               (archive[:-1], len(archive) - 1)):
            conn = Connection(response(data, f"Content-Length: {declared}\r\n".encode()))
            with patch("http.client.HTTPSConnection", return_value=conn):
                with self.assertRaises((ValueError, OSError)):
                    run(URL, target)
            self.assertEqual(list(self.directory.iterdir()), [])

    def test_existing_destination_checked_before_request(self):
        target = self.directory / "clean.dem.zst"
        target.write_bytes(b"existing")
        with patch("http.client.HTTPSConnection") as constructor:
            with self.assertRaises(FileExistsError):
                run(URL, target)
        constructor.assert_not_called()
        self.assertEqual(target.read_bytes(), b"existing")

    def test_url_stdin_and_http_error_hide_secret(self):
        conn = Connection(response(SECRET.encode(), b"", b"403 Forbidden"))
        stderr = io.StringIO()
        with patch("http.client.HTTPSConnection", return_value=conn), patch.object(sys, "argv", ["cs2-demo-sanitizer.py", "--url-stdin", "--dry-run"]), patch("sys.stdin", io.StringIO(URL + "\n")), contextlib.redirect_stderr(stderr):
            with self.assertRaises(SystemExit):
                cli.main()
        self.assertNotIn(SECRET, stderr.getvalue())
        self.assertIn("403", stderr.getvalue())
        self.assertEqual(len(conn.requests), 1)

    def test_positional_url_accepts_surrounding_whitespace(self):
        conn, transport = self.request(zstd.ZstdCompressor().compress(self.original))
        with transport, patch.object(sys, "argv", ["cs2-demo-sanitizer.py", " \n" + URL + "\r\n ", "--dry-run"]), contextlib.redirect_stdout(io.StringIO()):
            cli.main()
        self.assertEqual(len(conn.requests), 1)
        self.assertEqual(conn.requests[0][1], "/a%2Fb+name?x=1&x=2&signature=" + SECRET)

    def test_positional_local_path_whitespace_is_preserved(self):
        source = " local demo.dem "
        with patch.object(sys, "argv", ["cs2-demo-sanitizer.py", source, "--dry-run"]), patch.object(cli, "run", side_effect=ValueError("test")) as run_mock, contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                cli.main()
        run_mock.assert_called_once_with(source, None)

    def test_cli_rejects_obsolete_mode(self):
        with patch.object(sys, "argv", ["cs2-demo-sanitizer.py", "input.dem", "--dry-run", "--mode", "remove"]), patch.object(cli, "run") as run_mock, contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                cli.main()
        run_mock.assert_not_called()

    def test_positional_url_rejects_embedded_control_characters(self):
        with patch.object(sys, "argv", ["cs2-demo-sanitizer.py", " " + URL.replace("a%2F", "a\n%2F") + "\n", "--dry-run"]), patch("http.client.HTTPSConnection") as constructor, contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                cli.main()
        constructor.assert_not_called()
