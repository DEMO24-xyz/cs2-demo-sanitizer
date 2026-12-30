"""Forward-only, certificate-verified HTTPS sources."""

from contextlib import contextmanager
import http.client
import io
import re
import socket
import ssl
from urllib.parse import urlsplit


class _FramingError(OSError):
    pass


class _ResponseBody(io.RawIOBase):
    def __init__(self, response, length, chunked):
        self.response = response
        self.remaining = length
        self.chunked = chunked
        self.chunk_remaining = 0
        self.done = False

    def readable(self):
        return True

    def _line(self):
        line = self.response.fp.readline(65537)
        if len(line) > 65536 or not line.endswith(b"\r\n"):
            raise _FramingError("Incomplete or invalid HTTP response framing")
        return line[:-2]

    def readinto(self, buffer):
        try:
            total = 0
            while total < min(len(buffer), 4):
                count = self._readinto(memoryview(buffer)[total:])
                if not count:
                    break
                total += count
            return total
        except socket.timeout:
            raise OSError("HTTPS download timed out") from None
        except (OSError, ValueError, http.client.HTTPException, EOFError):
            raise OSError("HTTPS response was interrupted or malformed") from None

    def _readinto(self, buffer):
        if self.done or not buffer:
            return 0
        if self.chunked and not self.chunk_remaining:
            line = self._line()
            size = line.split(b";", 1)[0]
            if not re.fullmatch(rb"[0-9A-Fa-f]+", size):
                raise _FramingError("Invalid chunk size")
            self.chunk_remaining = int(size, 16)
            if not self.chunk_remaining:
                # Read and validate the trailer terminator as well as the last chunk.
                while True:
                    trailer = self._line()
                    if not trailer:
                        self.done = True
                        return 0
                    if b":" not in trailer or trailer[:1] in b" \t":
                        raise _FramingError("Invalid HTTP trailer")
        count = len(buffer)
        if self.chunked:
            count = min(count, self.chunk_remaining)
        elif self.remaining is not None:
            if self.remaining == 0:
                self.done = True
                return 0
            count = min(count, self.remaining)
        data = self.response.fp.read1(count)
        if not data:
            if self.chunked or self.remaining is not None:
                raise _FramingError("Incomplete HTTP response")
            self.done = True
            return 0
        buffer[: len(data)] = data
        if self.chunked:
            self.chunk_remaining -= len(data)
            if not self.chunk_remaining and self.response.fp.read(2) != b"\r\n":
                raise _FramingError("Incomplete HTTP chunk")
        elif self.remaining is not None:
            self.remaining -= len(data)
        return len(data)


def _target(url):
    if not isinstance(url, str) or any(ord(c) < 32 or ord(c) == 127 for c in url):
        raise ValueError("Invalid HTTPS URL")
    try:
        parts = urlsplit(url)
        if (
            parts.scheme.lower() != "https"
            or not parts.netloc
            or not parts.hostname
            or parts.username is not None
            or parts.password is not None
            or "#" in url
            or "\\" in parts.netloc
        ):
            raise ValueError
        port = parts.port
        # Derive the request target from the original string, preserving even a
        # trailing empty query and every escape in signed URLs.
        authority_start = url.index("//") + 2
        authority_end = authority_start + len(parts.netloc)
        target = url[authority_end:]
        if not target or target.startswith("?"):
            target = "/" + target
        if not target.startswith("/"):
            raise ValueError
        return parts.hostname, port, target
    except (ValueError, UnicodeError):
        raise ValueError("Invalid HTTPS URL") from None


@contextmanager
def open_url(url: str):
    """Yield a buffered binary HTTPS body. Consume to EOF before publishing output."""
    host, port, target = _target(url)
    connection = None
    response = None
    stream = None
    try:
        try:
            connection = http.client.HTTPSConnection(
                host, port=port, timeout=30, context=ssl.create_default_context()
            )
            try:
                connection.request("GET", target, headers={"Accept-Encoding": "identity"})
                response = connection.getresponse()
            except (ValueError, UnicodeError):
                raise OSError("Invalid HTTPS request or response") from None
            if response.status != 200:
                message = f"HTTPS request failed with status {response.status}"
                if response.status == 403:
                    message += ". Check URL expiry and permissions"
                raise ValueError(message)
            encodings = response.headers.get_all("Content-Encoding", [])
            if any(value.strip().lower() != "identity" for value in encodings):
                raise ValueError("Unsupported HTTP content encoding")
            lengths = response.headers.get_all("Content-Length", [])
            transfers = response.headers.get_all("Transfer-Encoding", [])
            if transfers and (
                lengths or len(transfers) != 1 or transfers[0].strip().lower() != "chunked"
            ):
                raise ValueError("Unsupported HTTP response framing")
            if len(lengths) > 1 or (lengths and not re.fullmatch(r"[0-9]+", lengths[0].strip())):
                raise ValueError("Invalid HTTP content length")
            if lengths and len(lengths[0].strip()) > 20:
                raise ValueError("Invalid HTTP content length")
            length = int(lengths[0].strip()) if lengths else None
            stream = io.BufferedReader(_ResponseBody(response, length, bool(transfers)))
        except ValueError:
            raise
        except socket.timeout:
            raise OSError("HTTPS request timed out") from None
        except ssl.SSLError:
            raise OSError("TLS connection or certificate verification failed") from None
        except (OSError, http.client.HTTPException):
            raise OSError("HTTPS connection failed or response was invalid") from None
        yield stream
    finally:
        if stream is not None:
            stream.close()
        if response is not None:
            response.close()
        if connection is not None:
            connection.close()


class SourceError(Exception):
    """A sanitized failure opening or consuming an API source."""

    def __init__(self, status, code):
        super().__init__(code)
        self.status = status
        self.code = code


_MAX_SOURCE_BYTES = 4 * 1024**3


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host, address):
        super().__init__(host, port=443, timeout=30, context=ssl.create_default_context())
        self._address = address

    def connect(self):
        family, socktype, proto, _, sockaddr = self._address
        sock = None
        try:
            try:
                sock = socket.socket(family, socktype, proto)
                sock.settimeout(self.timeout)
                sock.connect(sockaddr)
            except socket.timeout:
                raise SourceError(504, "upstream_timeout") from None
            except OSError:
                raise SourceError(502, "upstream_connect_error") from None
            try:
                self.sock = self._context.wrap_socket(sock, server_hostname=self.host)
            except socket.timeout:
                raise SourceError(504, "upstream_timeout") from None
            except OSError:
                raise SourceError(502, "upstream_tls_error") from None
        except BaseException:
            if sock is not None:
                sock.close()
            raise


class _RestrictedBody(_ResponseBody):
    def __init__(self, response, length, chunked):
        super().__init__(response, length, chunked)
        self.total = 0

    def readinto(self, buffer):
        try:
            # Read one byte beyond the budget to distinguish an exact-size body
            # from a larger body when no trustworthy Content-Length is present.
            total = 0
            while total < min(len(buffer), 4):
                allowed = min(len(buffer) - total, _MAX_SOURCE_BYTES - self.total + 1)
                count = self._readinto(memoryview(buffer)[total : total + allowed])
                self.total += count
                if self.total > _MAX_SOURCE_BYTES:
                    raise SourceError(413, "source_too_large")
                if not count:
                    break
                total += count
            return total
        except SourceError:
            raise
        except socket.timeout:
            raise SourceError(504, "upstream_timeout") from None
        except (_FramingError, http.client.IncompleteRead):
            raise SourceError(502, "upstream_framing_error") from None
        except (OSError, ValueError, http.client.HTTPException, EOFError):
            raise SourceError(502, "upstream_read_error") from None


def _restricted_address(host):
    import ipaddress

    try:
        addresses = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
        if not addresses:
            raise SourceError(502, "upstream_dns_error")
        for family, _, _, _, sockaddr in addresses:
            if family not in (socket.AF_INET, socket.AF_INET6):
                raise SourceError(400, "disallowed_destination")
            address = ipaddress.ip_address(sockaddr[0])
            if (
                not address.is_global
                or address.is_multicast
                or address.is_reserved
                or address.is_unspecified
                or address.is_loopback
                or address.is_link_local
                or getattr(address, "ipv4_mapped", None) is not None
            ):
                raise SourceError(400, "disallowed_destination")
        return addresses[0]
    except SourceError:
        raise
    except socket.timeout:
        raise SourceError(504, "upstream_timeout") from None
    except (OSError, ValueError):
        raise SourceError(502, "upstream_dns_error") from None


@contextmanager
def open_restricted_url(url):
    """Open one public HTTPS GET, pinning DNS and limiting source bytes."""
    try:
        host, port, target = _target(url)
        parts = urlsplit(url)
        if (
            port not in (None, 443)
            or not host.isascii()
            or not re.fullmatch(r"[A-Za-z0-9.-]+", host)
            or not parts.netloc.isascii()
        ):
            raise SourceError(400, "disallowed_destination")
    except ValueError:
        raise SourceError(400, "invalid_url") from None

    address = _restricted_address(host)
    connection = response = stream = None
    try:
        try:
            connection = _PinnedHTTPSConnection(host, address)
            connection.request(
                "GET", target, headers={"Host": parts.netloc, "Accept-Encoding": "identity"}
            )
            response = connection.getresponse()
            if response.status != 200:
                if response.status == 403:
                    raise SourceError(403, "upstream_forbidden")
                if response.status == 404:
                    raise SourceError(404, "upstream_not_found")
                raise SourceError(502, f"upstream_http_{response.status}")
            encodings = response.headers.get_all("Content-Encoding", [])
            lengths = response.headers.get_all("Content-Length", [])
            transfers = response.headers.get_all("Transfer-Encoding", [])
            if any(value.strip().lower() != "identity" for value in encodings):
                raise SourceError(502, "upstream_encoding_error")
            if (
                (
                    transfers
                    and (
                        lengths or len(transfers) != 1 or transfers[0].strip().lower() != "chunked"
                    )
                )
                or len(lengths) > 1
                or (
                    lengths
                    and (
                        not re.fullmatch(r"[0-9]+", lengths[0].strip())
                        or len(lengths[0].strip()) > 20
                    )
                )
            ):
                raise SourceError(502, "upstream_framing_error")
            length = int(lengths[0].strip()) if lengths else None
            if length is not None and length > _MAX_SOURCE_BYTES:
                raise SourceError(413, "source_too_large")
            stream = io.BufferedReader(_RestrictedBody(response, length, bool(transfers)))
        except SourceError:
            raise
        except socket.timeout:
            raise SourceError(504, "upstream_timeout") from None
        except (ValueError, UnicodeError, http.client.HTTPException):
            raise SourceError(502, "upstream_protocol_error") from None
        except OSError:
            raise SourceError(502, "upstream_read_error") from None
        yield stream
    finally:
        if stream is not None:
            stream.close()
        if response is not None:
            response.close()
        if connection is not None:
            connection.close()
