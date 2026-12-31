"""Bounded download endpoints for scrubbed demos."""

from datetime import datetime, timezone
import logging
import os
import re
import time
from pathlib import Path
from urllib.parse import parse_qsl, quote, unquote_to_bytes, urlsplit
import unicodedata
from uuid import uuid4

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response
from starlette.exceptions import HTTPException

from .api_worker import JobError, stream_job
from .api_lifecycle import DisconnectGuard

MAX_QUERY_LENGTH = 64 * 1024
WEB_DIRECTORY = Path(__file__).resolve().parent / "web"
_DOWNLOAD_ERROR_CODES = frozenset(
    {
        "disallowed_destination",
        "internal_error",
        "invalid_demo",
        "invalid_url",
        "output_too_large",
        "processing_timeout",
        "source_too_large",
        "upstream_dns_error",
        "upstream_connect_error",
        "upstream_tls_error",
        "upstream_protocol_error",
        "upstream_read_error",
        "upstream_encoding_error",
        "upstream_framing_error",
        "upstream_error",
        "upstream_forbidden",
        "upstream_not_found",
        "upstream_timeout",
    }
)
WEB_CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; "
    "connect-src 'self'; frame-src 'self'; base-uri 'none'; form-action 'self'; "
    "frame-ancestors 'self'; object-src 'none'"
)


def _error(status, code, request_id, headers=None):
    return JSONResponse(
        {"error": code, "requestId": request_id}, status_code=status, headers=headers or {}
    )


def _validate_url(url, raw=False):
    if (
        not isinstance(url, str)
        or not url
        or not url.isascii()
        or any(ord(c) <= 32 or ord(c) == 127 for c in url)
        or re.search(r"%(?![0-9a-fA-F]{2})", url)
    ):
        raise ValueError
    try:
        parts = urlsplit(url)
        if (
            parts.scheme.lower() != "https"
            or not parts.hostname
            or parts.username is not None
            or parts.password is not None
            or "#" in url
            or "\\" in parts.netloc
            or parts.port not in (None, 443)
        ):
            raise ValueError
        name = unquote_to_bytes(parts.path.rsplit("/", 1)[-1]).decode("utf-8", "strict")
        if (
            not name
            or name in (".", "..")
            or "/" in name
            or "\\" in name
            or any(unicodedata.category(c) == "Cc" for c in name)
        ):
            raise ValueError
        if raw:
            if name.lower().endswith(".zst"):
                name = name[:-4]
            return name if name.lower().endswith(".dem") else name + ".dem"
        return name if name.lower().endswith(".zst") else name + ".zst"
    except (ValueError, UnicodeError):
        raise ValueError("invalid URL") from None


def _disposition(name):
    # The fallback is always ASCII and quoted; the extended parameter retains UTF-8.
    fallback = "".join(c if 32 <= ord(c) < 127 else "_" for c in name)
    fallback = fallback.replace("\\", "\\\\").replace('"', '\\"')
    value = 'attachment; filename="' + fallback + '"'
    if not name.isascii():
        value += "; filename*=UTF-8''" + quote(name, safe="!#$&+-.^_`|~")
    return value


class _DownloadResponse(Response):
    def __init__(self, url, filename, cleanup, request_id, raw=False, replace=False, no_id=False):
        super().__init__(content=b"")
        self.url, self.filename = url, filename
        self.cleanup, self.request_id = cleanup, request_id
        self.raw = raw
        self.replace = replace
        self.no_id = no_id

    async def __call__(self, scope, receive, send):
        started = False
        bytes_sent = 0
        start_time = time.monotonic()
        initial = bytearray()

        async def write(chunk):
            nonlocal started, bytes_sent
            if not started:
                magic = b"PBDEMS2\0" if self.raw else b"\x28\xb5\x2f\xfd"
                if initial or len(chunk) < len(magic):
                    initial.extend(chunk)
                    if len(initial) < len(magic):
                        return
                    chunk = bytes(initial)
                    initial.clear()
                if not chunk.startswith(magic):
                    raise JobError(422, "invalid_demo")
                headers = [
                    (
                        b"content-type",
                        b"application/octet-stream" if self.raw else b"application/zstd",
                    ),
                    (b"content-disposition", _disposition(self.filename).encode("ascii")),
                    (b"x-accel-buffering", b"no"),
                ]
                await send({"type": "http.response.start", "status": 200, "headers": headers})
                started = True
            await send({"type": "http.response.body", "body": chunk, "more_body": True})
            bytes_sent += len(chunk)

        try:
            if self.no_id:
                stats = await stream_job(
                    self.url, write, raw=self.raw, replace=self.replace, no_id=True
                )
            elif self.replace:
                stats = await stream_job(self.url, write, raw=self.raw, replace=True)
            else:
                stats = (
                    await stream_job(self.url, write, raw=True)
                    if self.raw
                    else await stream_job(self.url, write)
                )
            if not started:
                raise RuntimeError("worker produced no output")
            await send({"type": "http.response.body", "body": b"", "more_body": False})
            if stats is None:
                logging.getLogger("uvicorn.error").info(
                    "download completed request_id=%s elapsed_ms=%d bytes_sent=%d",
                    self.request_id,
                    int((time.monotonic() - start_time) * 1000),
                    bytes_sent,
                )
            else:
                logging.getLogger("uvicorn.error").info(
                    "download completed request_id=%s elapsed_ms=%d bytes_sent=%d "
                    "worker_cpu_ms=%d worker_read_ms=%d worker_write_ms=%d",
                    self.request_id,
                    int((time.monotonic() - start_time) * 1000),
                    bytes_sent,
                    stats["cpu_ms"],
                    stats["read_ms"],
                    stats["write_ms"],
                )
                if self.replace:
                    logging.getLogger("uvicorn.error").info(
                        "voice replacement request_id=%s replaced=%d silenced=%d",
                        self.request_id,
                        stats["replaced"],
                        stats["silenced"],
                    )
        except Exception as exc:
            code = (
                exc.code
                if isinstance(exc, JobError)
                and isinstance(exc.code, str)
                and (
                    exc.code in _DOWNLOAD_ERROR_CODES
                    or re.fullmatch(r"upstream_http_[1-9][0-9]{2}", exc.code)
                )
                else "internal_error"
            )
            logging.getLogger("uvicorn.error").warning(
                "download failed request_id=%s started=%s code=%s elapsed_ms=%d bytes_sent=%d "
                "replace=%s no_id=%s location=%s",
                self.request_id,
                started,
                code,
                int((time.monotonic() - start_time) * 1000),
                bytes_sent,
                self.replace,
                self.no_id,
                exc.location if isinstance(exc, JobError) else None,
            )
            if started:
                raise RuntimeError("download failed") from None
            if isinstance(exc, JobError):
                public_code = (
                    "upstream_error"
                    if code.startswith("upstream_")
                    and code not in {"upstream_forbidden", "upstream_not_found", "upstream_timeout"}
                    else exc.code
                )
                response = _error(exc.status, public_code, self.request_id)
            else:
                response = _error(500, "internal_error", self.request_id)
            await response(scope, receive, send)
        finally:
            self.cleanup()


class _Headers:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        request_id = uuid4().hex
        scope.setdefault("state", {})["request_id"] = request_id

        async def write(message):
            if message["type"] == "http.response.start":
                message.setdefault("headers", []).extend(
                    [
                        (b"cache-control", b"private, no-store"),
                        (b"referrer-policy", b"no-referrer"),
                        (b"x-request-id", request_id.encode("ascii")),
                    ]
                )
            await send(message)

        await self.app(scope, receive, write)


def create_app():
    try:
        from .forward import stream
        from .identity_stream import IdentityStream
    except (ImportError, OSError) as exc:
        raise RuntimeError(
            "Browser downloads require the native streaming engine and its codec libraries; "
            "build the native extensions before starting the API"
        ) from exc
    configured_capacity = os.environ.get("MAX_CONCURRENT_DOWNLOADS", "8")
    if not re.fullmatch(r"[0-9]+", configured_capacity) or int(configured_capacity) < 1:
        raise ValueError("MAX_CONCURRENT_DOWNLOADS must be a positive integer")
    capacity = int(configured_capacity)
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    active_downloads = 0

    app.add_middleware(DisconnectGuard)
    app.add_middleware(_Headers)

    @app.exception_handler(HTTPException)
    async def http_error(request, exc):
        return _error(
            exc.status_code,
            "method_not_allowed" if exc.status_code == 405 else "not_found",
            request.state.request_id,
            exc.headers,
        )

    def web_asset(name, media_type):
        return Response(
            (WEB_DIRECTORY / name).read_bytes(),
            media_type=media_type,
            headers={"Content-Security-Policy": WEB_CSP, "X-Content-Type-Options": "nosniff"},
        )

    @app.get("/")
    async def index():
        source_dir = WEB_DIRECTORY.parent
        sources = (
            *source_dir.glob("*.py"),
            *source_dir.glob("*.pyx"),
            *source_dir.glob("*.pxd"),
            *WEB_DIRECTORY.glob("*.html"),
            *WEB_DIRECTORY.glob("*.css"),
            *WEB_DIRECTORY.glob("*.js"),
        )
        root = source_dir.parent
        sources += tuple(
            path
            for path in (
                root / "cs2-demo-sanitizer.py",
                root / "Dockerfile",
                root / "build_native.py",
                root / "build_codecs.py",
                source_dir / "assets" / "default_replacement_sound.opus",
            )
            if path.is_file()
        )
        updated = datetime.fromtimestamp(
            max(path.stat().st_mtime for path in sources), timezone.utc
        )
        stamp = updated.strftime("%Y-%m-%d %H:%M:%S UTC")
        html = (WEB_DIRECTORY / "index.html").read_text(encoding="utf-8")
        return Response(
            html.replace("{{LAST_UPDATED}}", stamp),
            media_type="text/html",
            headers={
                "Content-Security-Policy": WEB_CSP,
                "X-Content-Type-Options": "nosniff",
                "Cache-Control": "no-store",
            },
        )

    @app.get("/style.css")
    async def stylesheet():
        return web_asset("style.css", "text/css")

    @app.get("/app.js")
    async def javascript():
        return web_asset("app.js", "application/javascript")

    @app.get("/download")
    async def download(request: Request):
        request_id = request.state.request_id
        if "range" in request.headers:
            return _error(416, "range_not_supported", request_id)
        query = request.scope["query_string"]
        if len(query) > MAX_QUERY_LENGTH:
            return _error(413, "request_too_large", request_id)
        try:
            encoded = query.decode("ascii")
            if re.search(r"%(?![0-9a-fA-F]{2})", encoded):
                raise ValueError
            pairs = parse_qsl(
                encoded,
                keep_blank_values=True,
                strict_parsing=True,
                encoding="utf-8",
                errors="strict",
                max_num_fields=4,
            )
            params = dict(pairs)
            if (
                len(params) != len(pairs)
                or "signedUrl" not in params
                or set(params) - {"signedUrl", "format", "replace", "noId"}
                or params.get("format", "zst") not in {"zst", "dem"}
                or ("replace" in params and params["replace"] != "1")
                or ("noId" in params and params["noId"] != "1")
            ):
                raise ValueError
            url = params["signedUrl"]
            raw = params.get("format") == "dem"
            filename = _validate_url(url, raw)
        except ValueError:
            return _error(400, "invalid_request", request_id)
        return prepare_download(
            url, filename, request_id, raw, params.get("replace") == "1", params.get("noId") == "1"
        )

    def prepare_download(url, filename, request_id, raw=False, replace=False, no_id=False):
        nonlocal active_downloads
        if active_downloads >= capacity:
            return _error(503, "capacity_unavailable", request_id, {"Retry-After": "1"})

        def cleanup():
            nonlocal active_downloads
            active_downloads -= 1

        response = _DownloadResponse(url, filename, cleanup, request_id, raw, replace, no_id)
        active_downloads += 1
        return response

    return app


app = create_app()
