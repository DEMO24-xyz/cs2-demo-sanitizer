"""Concurrent download capacity tests with simulated workers."""
import asyncio
import os
import unittest
from contextlib import AsyncExitStack
from unittest.mock import patch

import httpx

from cs2_demo_sanitizer import api

URL = 'https://cdn.example/sample.dem?signature=private'
ZSTD_MAGIC = b'\x28\xb5\x2f\xfd'
RAW_MAGIC = b'PBDEMS2\0'


class DownloadConcurrencyTests(unittest.IsolatedAsyncioTestCase):
    async def exercise_capacity(self, capacity, distinct_clients):
        options = [
            ({}, {}, ZSTD_MAGIC),
            ({'format': 'dem'}, {'raw': True}, RAW_MAGIC),
            ({'replace': '1'}, {'raw': False, 'replace': True}, ZSTD_MAGIC),
            ({'format': 'dem', 'replace': '1', 'noId': '1'},
             {'raw': True, 'replace': True, 'no_id': True}, RAW_MAGIC),
        ][:capacity]
        gates = [asyncio.Event() for _ in options]
        entered = [asyncio.Event() for _ in options]
        calls = []

        async def worker(url, write, **kwargs):
            index = next(i for i, (_, expected, _) in enumerate(options) if kwargs == expected)
            calls.append((url, kwargs))
            entered[index].set()
            await gates[index].wait()
            await write(options[index][2] + str(index).encode())

        app = api.create_app()
        tasks = []
        async with AsyncExitStack() as stack:
            clients = [await stack.enter_async_context(httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app, client=(f'192.0.2.{i + 1}', 1234)),
                base_url='http://test')) for i in range(capacity if distinct_clients else 1)]
            with patch.object(api, 'stream_job', worker):
                try:
                    for i, (params, _, _) in enumerate(options):
                        client = clients[i] if distinct_clients else clients[0]
                        tasks.append(asyncio.create_task(client.get('/download', params={'signedUrl': URL, **params})))
                    await asyncio.wait_for(asyncio.gather(*(event.wait() for event in entered)), 2)
                    busy = await asyncio.wait_for(clients[0].get('/download', params={'signedUrl': URL}), 2)
                    self.assertEqual(busy.status_code, 503)
                    self.assertEqual(busy.json()['error'], 'capacity_unavailable')
                    self.assertEqual(busy.headers['retry-after'], '1')
                    self.assertEqual(len(calls), capacity)

                    gates[0].set()
                    first = await asyncio.wait_for(tasks[0], 2)
                    self.assertEqual(first.status_code, 200)
                    self.assertEqual(first.content, options[0][2] + b'0')
                    reused = await asyncio.wait_for(clients[0].get('/download', params={'signedUrl': URL}), 2)
                    self.assertEqual(reused.status_code, 200)
                    self.assertEqual(reused.content, options[0][2] + b'0')
                    for gate in gates:
                        gate.set()
                    responses = await asyncio.wait_for(asyncio.gather(*tasks), 2)
                    for i, response in enumerate(responses):
                        self.assertEqual(response.status_code, 200)
                        self.assertEqual(response.content, options[i][2] + str(i).encode())
                    self.assertCountEqual(calls, [(URL, expected) for _, expected, _ in options] + [(URL, {})])
                finally:
                    for gate in gates:
                        gate.set()
                    for task in tasks:
                        if not task.done():
                            task.cancel()
                    await asyncio.gather(*tasks, return_exceptions=True)

    async def test_capacity_same_and_distinct_clients(self):
        with patch.dict(os.environ, {'MAX_CONCURRENT_DOWNLOADS': '4'}):
            for distinct in (False, True):
                with self.subTest(distinct_clients=distinct):
                    await self.exercise_capacity(4, distinct)

    async def test_default_capacity(self):
        gate = asyncio.Event()
        entered = asyncio.Event()
        calls = 0

        async def worker(url, write, **kwargs):
            nonlocal calls
            calls += 1
            if calls == 8:
                entered.set()
            await gate.wait()
            await write(ZSTD_MAGIC)

        with patch.dict(os.environ):
            os.environ.pop('MAX_CONCURRENT_DOWNLOADS', None)
            app = api.create_app()
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://test') as client:
                with patch.object(api, 'stream_job', worker):
                    tasks = [asyncio.create_task(client.get('/download', params={'signedUrl': URL})) for _ in range(8)]
                    try:
                        await asyncio.wait_for(entered.wait(), 2)
                        busy = await asyncio.wait_for(client.get('/download', params={'signedUrl': URL}), 2)
                        self.assertEqual(busy.status_code, 503)
                        self.assertEqual(calls, 8)
                        gate.set()
                        responses = await asyncio.wait_for(asyncio.gather(*tasks), 2)
                        for response in responses:
                            self.assertEqual(response.status_code, 200)
                            self.assertEqual(response.content, ZSTD_MAGIC)
                    finally:
                        gate.set()
                        for task in tasks:
                            if not task.done():
                                task.cancel()
                        await asyncio.gather(*tasks, return_exceptions=True)

    async def test_custom_positive_capacity(self):
        with patch.dict(os.environ, {'MAX_CONCURRENT_DOWNLOADS': '2'}):
            await self.exercise_capacity(2, False)

    def test_invalid_capacity(self):
        for value in ('', '0', '-1', '1.5', 'abc', ' 2'):
            with self.subTest(value=value), patch.dict(os.environ, {'MAX_CONCURRENT_DOWNLOADS': value}):
                with self.assertRaisesRegex(ValueError, 'MAX_CONCURRENT_DOWNLOADS'):
                    api.create_app()
