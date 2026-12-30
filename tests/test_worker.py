import asyncio
import io
import json
import sys
import unittest
from contextlib import contextmanager
from unittest import mock

import zstandard as zstd

from tests.fixtures import demo, message, voice
from cs2_demo_sanitizer import api_worker, demo as demo_module, forward


class RecordingOutput:
    def __init__(self):
        self.chunks = []
        self.flushes = 0

    def write(self, data):
        self.chunks.append(bytes(data))
        return len(data)

    def flush(self):
        self.flushes += 1


class WorkerTests(unittest.TestCase):
    def test_single_pass_raw_and_archive(self):
        original = demo([voice(), message(55, b'keep')])
        for raw in (True, False):
            data = zstd.ZstdCompressor().compress(original)
            @contextmanager
            def source(url):
                yield io.BytesIO(data)
            output = RecordingOutput()
            with self.subTest(raw=raw), mock.patch.object(api_worker.sources, 'open_restricted_url', source):
                timings = api_worker._process_stream('synthetic', output, raw=raw)
                self.assertEqual(len(timings), 2)
                self.assertTrue(all(isinstance(t, int) and t >= 0 for t in timings))
                result = b''.join(output.chunks)
                if not raw:
                    with zstd.ZstdDecompressor().stream_reader(io.BytesIO(result)) as reader:
                        result = reader.read()
                self.assertEqual(demo_module.transform(io.BytesIO(result))[0].messages, 0)
                frames = list(demo_module.frames(io.BytesIO(result[16:])))
                expected = list(demo_module.frames(io.BytesIO(demo([voice(silent=True), message(55, b'keep')])[16:])))
                self.assertEqual([demo_module.unpack(f[4], f[1] & 64) for f in frames],
                                 [demo_module.unpack(f[4], f[1] & 64) for f in expected])
                self.assertEqual(output.flushes, len(output.chunks))

    def test_limits(self):
        with mock.patch.object(api_worker, 'MAX_BYTES', 3):
            source = api_worker._LimitedInput(io.BytesIO(b'abcd'))
            self.assertEqual(source.read(2), b'ab')
            with self.assertRaises(api_worker.JobError) as failure:
                source.read(2)
            self.assertEqual((failure.exception.status, failure.exception.code), (413, 'source_too_large'))
            output = RecordingOutput()
            sink = api_worker._StreamOutput(output)
            sink.write(b'abc')
            with self.assertRaises(api_worker.JobError) as failure:
                sink.write(b'd')
            self.assertEqual(failure.exception.code, 'output_too_large')
            self.assertEqual(output.chunks, [b'abc'])

    def test_short_write_and_disconnect(self):
        class BadOutput(RecordingOutput):
            def __init__(self, disconnect):
                super().__init__()
                self.disconnect = disconnect
            def write(self, data):
                if self.disconnect:
                    raise BrokenPipeError()
                return len(data) - 1
        for disconnect in (False, True):
            with self.subTest(disconnect=disconnect), self.assertRaises(OSError):
                api_worker._StreamOutput(BadOutput(disconnect)).write(b'data')

    def test_stream_failure_is_sanitized(self):
        @contextmanager
        def source(url):
            yield io.BytesIO(b'plain')
        def fail(source, sink):
            sink.write(b'first')
            raise ValueError('sensitive details')
        output = RecordingOutput()
        with mock.patch.object(api_worker.sources, 'open_restricted_url', source), mock.patch.object(forward, 'stream', fail):
            with self.assertRaises(api_worker.JobError) as failure:
                api_worker._process_stream('synthetic', output)
        self.assertEqual((failure.exception.status, failure.exception.code), (422, 'invalid_demo'))
        self.assertNotIn('sensitive details', str(failure.exception))
        self.assertEqual(output.chunks, [b'first'])

    def test_main_reports_control_separately(self):
        stdout = mock.Mock()
        stdout.buffer = io.BytesIO()
        with mock.patch.object(api_worker.sys, 'stdin', io.StringIO(json.dumps({'url': 'synthetic', 'raw': True, 'stats': True}))), \
             mock.patch.object(api_worker.sys, 'stdout', stdout), \
             mock.patch.object(api_worker.sys, 'stderr', new_callable=io.StringIO) as stderr, \
             mock.patch.object(api_worker, '_process_stream', return_value=(1_000_000, 2_000_000)) as process:
            api_worker._main()
        process.assert_called_once_with('synthetic', stdout.buffer, True, borrowed_buffer=True, replacement_stats=None, no_id=False)
        result = json.loads(stderr.getvalue())
        self.assertTrue(result['ok'])
        self.assertEqual(result['stats']['read_ms'], 1)
        self.assertEqual(result['stats']['write_ms'], 2)
        self.assertGreaterEqual(result['stats']['cpu_ms'], 0)

    def test_deadline(self):
        async def run():
            with mock.patch.object(api_worker, 'DEADLINE', 0):
                with self.assertRaises(api_worker.JobError) as failure:
                    await api_worker.stream_job('unused', lambda chunk: None)
            self.assertEqual((failure.exception.status, failure.exception.code), (504, 'processing_timeout'))
        asyncio.run(run())

    def test_invalid_url_subprocess_error_is_sanitized(self):
        async def run():
            async def consume(chunk):
                self.fail("invalid URL produced output")
            url = "not a url with sensitive details"
            with self.assertRaises(api_worker.JobError) as failure:
                await api_worker.stream_job(url, consume)
            self.assertEqual((failure.exception.status, failure.exception.code), (400, "invalid_url"))
            self.assertNotIn(url, str(failure.exception))
        asyncio.run(run())

    def test_cancellation_reaps_child(self):
        async def run():
            launched = asyncio.Event()
            real_spawn = asyncio.create_subprocess_exec
            process = None

            async def spawn(*args, **kwargs):
                nonlocal process
                process = await real_spawn(
                    sys.executable, '-c', 'import time; time.sleep(30)',
                    stdin=kwargs['stdin'], stdout=kwargs['stdout'], stderr=kwargs['stderr'])
                launched.set()
                return process

            async def consume(chunk):
                self.fail("sleeping child produced output")

            with mock.patch.object(api_worker.asyncio, 'create_subprocess_exec', spawn):
                task = asyncio.create_task(api_worker.stream_job('synthetic', consume))
                try:
                    await asyncio.wait_for(launched.wait(), 5)
                    task.cancel()
                    with self.assertRaises(asyncio.CancelledError):
                        await task
                    self.assertIsNotNone(process.returncode)
                finally:
                    if not task.done():
                        task.cancel()
                        await asyncio.gather(task, return_exceptions=True)
                    if process is not None and process.returncode is None:
                        process.kill()
                        await process.wait()
        asyncio.run(run())
