"""HTTP contract tests using synthetic downloads only."""
import asyncio
import io
import sys
import unittest
from html.parser import HTMLParser
from unittest.mock import patch
from urllib.parse import urlencode

import httpx
import zstandard as zstd

from cs2_demo_sanitizer import api

URL = 'https://cdn.example/sample.dem?signature=private'
ZSTD_MAGIC = b'\x28\xb5\x2f\xfd'
RAW_MAGIC = b'PBDEMS2\0'


class DownloadTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        with patch.dict('os.environ', {'MAX_CONCURRENT_DOWNLOADS': '1'}):
            self.app = api.create_app()
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=self.app), base_url='http://test')

    async def asyncTearDown(self):
        await self.client.aclose()

    async def test_validation_rejects_invalid_requests_before_worker(self):
        invalid = ['', 'signedUrl=', 'signedUrl=http%3A%2F%2Fexample.com%2Fa',
                   'signedUrl=https%3A%2F%2Fexample.com%2Fa&signedUrl=x',
                   'signedUrl=https%3A%2F%2Fexample.com%2Fa&unknown=1',
                   'signedUrl=https%3A%2F%2Fexample.com%2Fa&format=zip',
                   'signedUrl=https%3A%2F%2Fexample.com%2Fa&replace=0',
                   'signedUrl=https%3A%2F%2Fexample.com%2Fa&noId=0', 'signedUrl=%zz']
        with patch.object(api, 'stream_job') as worker:
            for query in invalid:
                with self.subTest(query=query):
                    self.assertEqual((await self.client.get('/download?' + query)).status_code, 400)
            self.assertEqual((await self.client.get('/download', params={'signedUrl': URL}, headers={'Range': 'bytes=0-1'})).status_code, 416)
            with patch.object(api, 'MAX_QUERY_LENGTH', 8):
                self.assertEqual((await self.client.get('/download?' + 'x' * 9)).status_code, 413)
            self.assertEqual((await self.client.post('/download')).status_code, 405)
            worker.assert_not_called()

    async def test_options_and_response_headers(self):
        for params, magic, expected_kwargs, name in [
            ({}, ZSTD_MAGIC, {}, 'sample.dem.zst'),
            ({'format': 'dem'}, RAW_MAGIC, {'raw': True}, 'sample.dem'),
            ({'replace': '1'}, ZSTD_MAGIC, {'raw': False, 'replace': True}, 'sample.dem.zst'),
            ({'format': 'dem', 'replace': '1', 'noId': '1'}, RAW_MAGIC,
             {'raw': True, 'replace': True, 'no_id': True}, 'sample.dem'),
        ]:
            with self.subTest(params=params):
                calls = []
                async def worker(url, write, **kwargs):
                    calls.append((url, kwargs))
                    await write(magic[:2])
                    await write(magic[2:] + b'payload')
                with patch.object(api, 'stream_job', worker):
                    response = await self.client.get('/download', params={'signedUrl': URL, **params})
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.content, magic + b'payload')
                self.assertEqual(calls, [(URL, expected_kwargs)])
                self.assertIn(name, response.headers['content-disposition'])
                self.assertEqual(response.headers['content-type'], 'application/octet-stream' if magic == RAW_MAGIC else 'application/zstd')
                self.assertNotIn('content-length', response.headers)
                self.assertEqual(response.headers['x-accel-buffering'], 'no')
                self.assertEqual(response.headers['referrer-policy'], 'no-referrer')

    async def test_signed_url_and_filename_handling(self):
        calls = []
        async def worker(url, write, **kwargs):
            calls.append(url)
            await write(RAW_MAGIC if kwargs.get('raw') else ZSTD_MAGIC)

        cases = [
            ('https://cdn.example/a%20b%2Bc.dem?sig=a+b%2Bc%2Fz', {}, 'filename="a b+c.dem.zst"'),
            ('https://cdn.example/caf%C3%A9.dem.zst?sig=x%26y', {}, "filename*=UTF-8''caf%C3%A9.dem.zst"),
            ('https://cdn.example/a%20b%2Bc.dem.zst?sig=x', {'format': 'dem'}, 'filename="a b+c.dem"'),
            ('https://cdn.example/archive?sig=x', {'format': 'dem'}, 'filename="archive.dem"'),
        ]
        with patch.object(api, 'stream_job', worker):
            for url, options, disposition in cases:
                with self.subTest(url=url, options=options):
                    response = await self.client.get('/download', params={'signedUrl': url, **options})
                    self.assertEqual(response.status_code, 200)
                    self.assertEqual(calls[-1], url)
                    self.assertIn(disposition, response.headers['content-disposition'])

    async def test_rejects_unsafe_signed_urls(self):
        urls = [
            'https://user:pass@cdn.example/a.dem',
            'https://cdn.example:444/a.dem',
            'https://cdn.example/a.dem#fragment',
            'https://cdn.example/%2e%2e',
            'https://cdn.example/a%2fb.dem',
            'https://cdn.example/a%5cb.dem',
            'https://cdn.example/a%00b.dem',
        ]
        with patch.object(api, 'stream_job') as worker:
            for url in urls:
                with self.subTest(url=url):
                    response = await self.client.get('/download', params={'signedUrl': url})
                    self.assertEqual(response.status_code, 400)
            worker.assert_not_called()

    async def test_early_error_and_invalid_magic_do_not_expose_url(self):
        async def fail(url, write):
            raise api.JobError(403, 'upstream_forbidden')
        async def invalid(url, write):
            await write(b'not a zstd file')
        for worker, status, code in [(fail, 403, 'upstream_forbidden'), (invalid, 422, 'invalid_demo')]:
            with patch.object(api, 'stream_job', worker):
                response = await self.client.get('/download', params={'signedUrl': URL})
            self.assertEqual(response.status_code, status)
            self.assertEqual(response.json()['error'], code)
            self.assertNotIn('private', response.text)

    async def test_streaming_late_failure_and_capacity_release(self):
        entered, proceed = asyncio.Event(), asyncio.Event()
        messages = []
        async def worker(url, write):
            await write(ZSTD_MAGIC + b'prefix')
            entered.set()
            await proceed.wait()
            raise api.JobError(422, 'invalid_demo')
        queue = asyncio.Queue()
        queue.put_nowait({'type': 'http.request', 'body': b'', 'more_body': False})
        async def send(message):
            messages.append(message)
        scope = {'type': 'http', 'asgi': {'version': '3.0'}, 'http_version': '1.1', 'method': 'GET',
                 'scheme': 'http', 'path': '/download', 'raw_path': b'/download',
                 'query_string': urlencode({'signedUrl': URL}).encode(), 'headers': [],
                 'server': ('test', 80), 'client': ('test', 1), 'root_path': ''}
        with patch.object(api, 'stream_job', worker):
            task = asyncio.create_task(self.app(scope, queue.get, send))
            try:
                await asyncio.wait_for(entered.wait(), 2)
                self.assertEqual(messages[0]['status'], 200)
                self.assertEqual(messages[1]['body'], ZSTD_MAGIC + b'prefix')
                self.assertTrue(messages[1]['more_body'])
                busy = await asyncio.wait_for(self.client.get('/download', params={'signedUrl': URL}), 2)
                self.assertEqual(busy.status_code, 503)
                self.assertEqual(busy.headers['retry-after'], '1')
                proceed.set()
                with self.assertRaisesRegex(RuntimeError, '^download failed$'):
                    await task
                self.assertFalse(any(m['type'] == 'http.response.body' and not m.get('more_body') for m in messages))
            finally:
                proceed.set()
                if not task.done():
                    task.cancel()
                    await asyncio.gather(task, return_exceptions=True)
        async def success(url, write):
            await write(ZSTD_MAGIC)
        with patch.object(api, 'stream_job', success):
            self.assertEqual((await self.client.get('/download', params={'signedUrl': URL})).status_code, 200)

    async def test_disconnect_cancels_worker_and_releases_capacity(self):
        queue = asyncio.Queue()
        queue.put_nowait({'type': 'http.request', 'body': b'', 'more_body': False})
        cancelled = asyncio.Event()
        async def worker(url, write):
            try:
                await write(ZSTD_MAGIC)
                await asyncio.Future()
            finally:
                cancelled.set()
        async def send(message):
            if message['type'] == 'http.response.body':
                queue.put_nowait({'type': 'http.disconnect'})
        scope = {'type': 'http', 'method': 'GET', 'path': '/download',
                 'query_string': urlencode({'signedUrl': URL}).encode(), 'headers': []}
        with patch.object(api, 'stream_job', worker):
            await asyncio.wait_for(self.app(scope, queue.get, send), 2)
        self.assertTrue(cancelled.is_set())
        async def success(url, write):
            await write(ZSTD_MAGIC)
        with patch.object(api, 'stream_job', success):
            self.assertEqual((await self.client.get('/download', params={'signedUrl': URL})).status_code, 200)

    async def test_disconnect_before_first_byte_releases_capacity(self):
        queue = asyncio.Queue()
        queue.put_nowait({'type': 'http.request', 'body': b'', 'more_body': False})
        entered, cancelled = asyncio.Event(), asyncio.Event()
        async def worker(url, write):
            entered.set()
            try:
                await asyncio.Future()
            finally:
                cancelled.set()
        async def send(message):
            self.fail('response sent before worker produced output')
        scope = {'type': 'http', 'method': 'GET', 'path': '/download',
                 'query_string': urlencode({'signedUrl': URL}).encode(), 'headers': []}
        with patch.object(api, 'stream_job', worker):
            task = asyncio.create_task(self.app(scope, queue.get, send))
            try:
                await asyncio.wait_for(entered.wait(), 2)
                queue.put_nowait({'type': 'http.disconnect'})
                await asyncio.wait_for(task, 2)
            finally:
                if not task.done():
                    task.cancel()
                    await asyncio.gather(task, return_exceptions=True)
        self.assertTrue(cancelled.is_set())
        async def success(url, write):
            await write(ZSTD_MAGIC)
        with patch.object(api, 'stream_job', success):
            self.assertEqual((await self.client.get('/download', params={'signedUrl': URL})).status_code, 200)

    async def test_worker_subprocess_with_synthetic_source(self):
        from cs2_demo_sanitizer import demo as demo_module
        start = asyncio.create_subprocess_exec
        code = '''
from contextlib import contextmanager
import io
from tests.fixtures import demo, message, voice
import zstandard as zstd
from cs2_demo_sanitizer import api_worker
@contextmanager
def source(url):
    yield io.BufferedReader(io.BytesIO(zstd.ZstdCompressor().compress(demo([voice(), message(55, b"preserve")]))))
api_worker.sources.open_restricted_url = source
api_worker._main()
'''
        async def spawn(*args, **kwargs):
            return await start(sys.executable, '-c', code, **kwargs)
        with patch.object(asyncio, 'create_subprocess_exec', spawn):
            for fmt in ('zst', 'dem'):
                with self.subTest(format=fmt):
                    response = await self.client.get('/download', params={'signedUrl': URL, 'format': fmt})
                    self.assertEqual(response.status_code, 200)
                    data = response.content
                    if fmt == 'zst':
                        with zstd.ZstdDecompressor().stream_reader(io.BytesIO(data)) as reader:
                            data = reader.read()
                    self.assertEqual(demo_module.transform(io.BytesIO(data))[0].messages, 0)
                    self.assertIn(b'preserve', data)


class OverlappingDownloadTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        with patch.dict('os.environ', {'MAX_CONCURRENT_DOWNLOADS': '2'}):
            self.app = api.create_app()
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=self.app), base_url='http://test')
        self.addAsyncCleanup(self.client.aclose)

    async def _check_overlapping_worker_isolation(self, disconnect):
        first_started, second_started = asyncio.Event(), asyncio.Event()
        release_first, release_second, first_stopped = asyncio.Event(), asyncio.Event(), asyncio.Event()
        queue = asyncio.Queue()
        queue.put_nowait({'type': 'http.request', 'body': b'', 'more_body': False})

        async def worker(url, write):
            if url.endswith('&job=first'):
                try:
                    await write(ZSTD_MAGIC + b'first')
                    first_started.set()
                    await release_first.wait()
                    raise api.JobError(422, 'invalid_demo')
                finally:
                    first_stopped.set()
            elif url.endswith('&job=second'):
                await write(ZSTD_MAGIC + b'second')
                second_started.set()
                await release_second.wait()
                await write(b'-finished')
            else:
                await write(ZSTD_MAGIC + b'reused')

        async def send(message):
            if message['type'] == 'http.response.start':
                self.assertEqual(message['status'], 200)

        scope = {'type': 'http', 'method': 'GET', 'path': '/download',
                 'query_string': urlencode({'signedUrl': URL + '&job=first'}).encode(), 'headers': []}
        with patch.object(api, 'stream_job', worker):
            first = asyncio.create_task(self.app(scope, queue.get, send))
            second = None
            try:
                await asyncio.wait_for(first_started.wait(), 2)
                second = asyncio.create_task(self.client.get('/download', params={'signedUrl': URL + '&job=second'}))
                await asyncio.wait_for(second_started.wait(), 2)
                busy = await asyncio.wait_for(self.client.get('/download', params={'signedUrl': URL}), 2)
                self.assertEqual(busy.status_code, 503)
                if disconnect:
                    queue.put_nowait({'type': 'http.disconnect'})
                    await asyncio.wait_for(first, 2)
                else:
                    release_first.set()
                    with self.assertRaisesRegex(RuntimeError, '^download failed$'):
                        await asyncio.wait_for(first, 2)
                self.assertTrue(first_stopped.is_set())
                self.assertFalse(second.done())
                reused = await asyncio.wait_for(self.client.get('/download', params={'signedUrl': URL}), 2)
                self.assertEqual((reused.status_code, reused.content), (200, ZSTD_MAGIC + b'reused'))
                release_second.set()
                response = await asyncio.wait_for(second, 2)
                self.assertEqual((response.status_code, response.content), (200, ZSTD_MAGIC + b'second-finished'))
            finally:
                release_first.set()
                release_second.set()
                for task in (first, second):
                    if task is not None and not task.done():
                        task.cancel()
                await asyncio.gather(*(task for task in (first, second) if task is not None), return_exceptions=True)

    async def test_overlapping_failure_keeps_other_worker_running_and_reuses_slot(self):
        await self._check_overlapping_worker_isolation(disconnect=False)

    async def test_overlapping_disconnect_keeps_other_worker_running_and_reuses_slot(self):
        await self._check_overlapping_worker_isolation(disconnect=True)


class FormParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.form = None
        self.inputs = []
        self.frames = []
    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == 'form' and attrs.get('id') == 'scrub-form':
            self.form = attrs
        elif tag == 'input':
            self.inputs.append(attrs)
        elif tag == 'iframe':
            self.frames.append(attrs)


class WebTests(unittest.IsolatedAsyncioTestCase):
    async def test_page_and_assets(self):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=api.create_app()), base_url='http://test') as client:
            response = await client.get('/')
            self.assertEqual(response.status_code, 200)
            self.assertNotIn('{{LAST_UPDATED}}', response.text)
            self.assertEqual(response.headers['content-security-policy'], api.WEB_CSP)
            self.assertEqual(response.headers['x-content-type-options'], 'nosniff')
            self.assertEqual(response.headers['referrer-policy'], 'no-referrer')
            self.assertTrue(response.headers['x-request-id'])
            directives = {part.strip() for part in response.headers['cache-control'].split(',')}
            self.assertTrue({'private', 'no-store'} <= directives)
            for directive in ("default-src 'none'", "script-src 'self'", "style-src 'self'", "connect-src 'self'"):
                self.assertIn(directive, response.headers['content-security-policy'])
            parser = FormParser()
            parser.feed(response.text)
            self.assertEqual(parser.form['method'], 'get')
            self.assertEqual(parser.form['action'], '/download')
            inputs = {i.get('name'): i for i in parser.inputs}
            self.assertEqual(set(inputs), {'signedUrl', 'format', 'replace', 'noId'})
            self.assertEqual(inputs['signedUrl']['type'], 'url')
            self.assertIn('required', inputs['signedUrl'])
            self.assertEqual((inputs['format']['type'], inputs['format']['value']), ('hidden', 'zst'))
            for name in ('replace', 'noId'):
                self.assertEqual((inputs[name]['type'], inputs[name]['value']), ('checkbox', '1'))
            self.assertNotIn('target', parser.form)
            self.assertFalse(parser.frames)
            for path, content_type in [('/style.css', 'text/css'), ('/app.js', 'application/javascript')]:
                asset = await client.get(path)
                self.assertEqual(asset.status_code, 200)
                self.assertTrue(asset.headers['content-type'].startswith(content_type))
                self.assertEqual(asset.headers['content-security-policy'], api.WEB_CSP)
                self.assertEqual(asset.headers['x-content-type-options'], 'nosniff')
                self.assertEqual(asset.headers['referrer-policy'], 'no-referrer')
                self.assertTrue(asset.headers['x-request-id'])
                self.assertTrue({'private', 'no-store'} <= {part.strip() for part in asset.headers['cache-control'].split(',')})
                if path == '/app.js':
                    for forbidden in ('fetch(', 'XMLHttpRequest', 'createObjectURL', '.blob(', 'setInterval('):
                        self.assertNotIn(forbidden, asset.text)
            for path in ('/index.html', '/web/index.html', '/missing', '/download/status/abc', '/v1/scrub'):
                self.assertEqual((await client.get(path)).status_code, 404)
