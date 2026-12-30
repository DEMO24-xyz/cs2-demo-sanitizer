"""Isolated, deadline-bound processing for API downloads."""

import asyncio
import json
import re
import socket
import sys
import struct
import time

from cramjam import DecompressionError

from . import sources

MAX_BYTES = 4 * 1024**3
DEADLINE = 600
SOCKET_BUFFER_SIZE = 256 * 1024


class JobError(Exception):
    def __init__(self, status, code, location=None):
        self.status = status
        self.code = code
        self.location = location
        super().__init__(code)


class _LimitedInput:
    def __init__(self, stream):
        self.stream = stream
        self.count = 0
        self.read_ns = 0

    def read(self, size=-1):
        return self._read(self.stream.read, size)

    def read1(self, size=-1):
        reader = getattr(self.stream, "read1", None)
        if reader is None:
            reader = self.stream.read
            if size < 0 or size > 1024:
                size = 1024
        return self._read(reader, size)

    def _read(self, reader, size):
        remaining = MAX_BYTES - self.count
        if size < 0 or size > remaining + 1:
            size = remaining + 1
        start = time.monotonic_ns()
        try:
            data = reader(size)
        finally:
            self.read_ns += time.monotonic_ns() - start
        self.count += len(data)
        if self.count > MAX_BYTES:
            raise JobError(413, "source_too_large")
        return data


class _StreamOutput:
    def __init__(self, stream):
        self.stream = stream
        self.count = 0
        self.write_ns = 0

    def write(self, data):
        if self.count + len(data) > MAX_BYTES:
            raise JobError(413, "output_too_large")
        if not data:
            return 0
        self.count += len(data)
        start = time.monotonic_ns()
        try:
            if self.stream.write(data) != len(data):
                raise OSError("short write to output")
            self.stream.flush()
        finally:
            self.write_ns += time.monotonic_ns() - start
        return len(data)


class _BufferStreamOutput(_StreamOutput):
    """Worker stdout consumes each view before the native buffer is reused."""

    write_buffer = _StreamOutput.write


def _process_stream(
    url, output, raw=False, *, borrowed_buffer=False, replacement_stats=None, no_id=False
):
    try:
        if replacement_stats is not None:
            from ._replacement_stream_native import stream
        else:
            from .forward import stream
        with sources.open_restricted_url(url) as source:
            limited = _LimitedInput(source)
            sink = (_BufferStreamOutput if borrowed_buffer else _StreamOutput)(output)
            if no_id:
                counts = stream(limited, sink, raw=raw, no_id=True)
            elif raw:
                counts = stream(limited, sink, raw=True)
            else:
                counts = stream(limited, sink)
            if replacement_stats is not None:
                replacement_stats.update(counts)
            return limited.read_ns, sink.write_ns
    except JobError:
        raise
    except sources.SourceError as error:
        raise JobError(error.status, error.code) from None
    except OSError:
        raise JobError(502, "upstream_error") from None
    except (ValueError, EOFError, struct.error, DecompressionError) as error:
        location = None
        seen = set()
        cause = error
        while cause is not None and id(cause) not in seen and len(seen) < 32:
            seen.add(id(cause))
            tb = cause.__traceback__
            while tb is not None:
                module = tb.tb_frame.f_globals.get("__name__", "")
                filename = tb.tb_frame.f_code.co_filename.rsplit("/", 1)[-1]
                if (
                    isinstance(module, str)
                    and module.startswith("cs2_demo_sanitizer.")
                    and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}\.(?:py|pyx)", filename)
                    and 1 <= tb.tb_lineno <= 1_000_000
                ):
                    location = f"{filename}:{tb.tb_lineno}"
                tb = tb.tb_next
            cause = cause.__cause__
        raise JobError(422, "invalid_demo", location) from None
    except Exception:
        raise JobError(500, "internal_error") from None


def _main():
    try:
        request = json.load(sys.stdin)
        replacement_stats = {} if request.get("replace") is True else None
        read_ns, write_ns = _process_stream(
            request["url"],
            sys.stdout.buffer,
            request.get("raw") is True,
            borrowed_buffer=True,
            replacement_stats=replacement_stats,
            no_id=request.get("no_id") is True,
        )
        response = {"ok": True}
        # Older servers require the exact {"ok": true} response.
        if request.get("stats") is True:
            response["stats"] = {
                "cpu_ms": time.process_time_ns() // 1_000_000,
                "read_ms": read_ns // 1_000_000,
                "write_ms": write_ns // 1_000_000,
            }
            if replacement_stats is not None:
                response["stats"].update(replacement_stats)
    except JobError as error:
        response = {"status": error.status, "code": error.code}
        if request.get("error_location") is True and error.location is not None:
            response["location"] = error.location
    except Exception:
        response = {"status": 500, "code": "internal_error"}
    sys.stdout.buffer.flush()
    json.dump(response, sys.stderr, separators=(",", ":"))
    sys.stderr.flush()


async def stream_job(url, on_chunk, raw=False, replace=False, no_id=False):
    """Stream worker output with bounded buffering and reap the child on every exit."""
    loop = asyncio.get_running_loop()
    reader, writer = socket.socketpair()
    try:
        with writer:
            reader.setblocking(False)
            reader.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, SOCKET_BUFFER_SIZE)
            writer.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, SOCKET_BUFFER_SIZE)
            process = await asyncio.create_subprocess_exec(
                sys.executable,
                "-m",
                "cs2_demo_sanitizer.api_worker",
                stdin=asyncio.subprocess.PIPE,
                stdout=writer,
                stderr=asyncio.subprocess.PIPE,
            )
    except BaseException:
        reader.close()
        raise
    try:

        async def exchange():
            payload = {"url": url, "stats": True, "raw": raw, "error_location": True}
            if replace:
                payload["replace"] = True
            if no_id:
                payload["no_id"] = True
            process.stdin.write(json.dumps(payload).encode())
            await process.stdin.drain()
            process.stdin.close()
            # Read only after the previous HTTP send. A slow client fills the
            # socket and blocks the worker without a separate read-ahead queue.
            while chunk := await loop.sock_recv(reader, SOCKET_BUFFER_SIZE):
                await on_chunk(chunk)
            try:
                await process.stderr.readexactly(4097)
            except asyncio.IncompleteReadError as error:
                control = error.partial
            else:
                raise JobError(500, "internal_error")
            await process.wait()
            if process.returncode != 0:
                raise JobError(500, "internal_error")
            try:
                result = json.loads(control)
                if isinstance(result, dict) and result.keys() == {"ok"} and result["ok"] is True:
                    return
                if (
                    isinstance(result, dict)
                    and result.keys() == {"ok", "stats"}
                    and result["ok"] is True
                ):
                    stats = result["stats"]
                    timings = {"cpu_ms", "read_ms", "write_ms"}
                    expected = timings | {"replaced", "silenced"} if replace else timings
                    if not isinstance(stats, dict) or stats.keys() != expected:
                        raise ValueError
                    for key, value in stats.items():
                        limit = 24 * 60 * 60 * 1000 if key in timings else 2**32
                        if type(value) is not int or not 0 <= value <= limit:
                            raise ValueError
                    return stats
                status, code = result["status"], result["code"]
                if type(status) is not int or not isinstance(code, str):
                    raise ValueError
                location = result.get("location")
                if location is not None and (
                    code != "invalid_demo"
                    or not isinstance(location, str)
                    or not re.fullmatch(
                        r"[A-Za-z_][A-Za-z0-9_]{0,63}\.(?:py|pyx):[1-9][0-9]{0,5}|"
                        r"[A-Za-z_][A-Za-z0-9_]{0,63}\.(?:py|pyx):1000000",
                        location,
                    )
                ):
                    raise ValueError
                raise JobError(status, code, location)
            except (ValueError, KeyError, TypeError, AttributeError):
                raise JobError(500, "internal_error") from None

        try:
            return await asyncio.wait_for(exchange(), DEADLINE)
        except asyncio.TimeoutError:
            raise JobError(504, "processing_timeout") from None
    finally:
        reader.close()
        if process.returncode is None:
            try:
                process.kill()
            except ProcessLookupError:
                pass
            while await process.stderr.read(64 * 1024):
                pass
            await process.wait()


if __name__ == "__main__":
    _main()
