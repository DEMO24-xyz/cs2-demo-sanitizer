"""Optional browser coverage: pip install playwright && playwright install chromium."""

import asyncio
from pathlib import Path
import unittest
from urllib.parse import parse_qs, urlsplit

try:
    from playwright.async_api import Error, async_playwright
except ImportError:
    async_playwright = None


WEB = Path(__file__).resolve().parents[1] / 'cs2_demo_sanitizer' / 'web'


@unittest.skipIf(async_playwright is None, 'Playwright is not installed')
class BrowserDownloadTests(unittest.IsolatedAsyncioTestCase):
    async def test_concurrent_downloads_keep_independent_frames(self):
        playwright = await async_playwright().start()
        self.addAsyncCleanup(playwright.stop)
        try:
            browser = await playwright.chromium.launch(headless=True)
        except Error as exc:
            if 'Executable doesn\'t exist' in str(exc):
                self.skipTest('Playwright Chromium is not installed')
            raise
        self.addAsyncCleanup(browser.close)
        page = await browser.new_page(accept_downloads=True)
        requests = []
        first_seen = asyncio.Event()
        second_seen = asyncio.Event()

        async def handle(route):
            path = urlsplit(route.request.url).path
            if path == '/':
                await route.fulfill(content_type='text/html', body=(WEB / 'index.html').read_text())
            elif path in ('/app.js', '/style.css'):
                content_type = 'application/javascript' if path.endswith('.js') else 'text/css'
                await route.fulfill(content_type=content_type, body=(WEB / path[1:]).read_text())
            elif path == '/download':
                requests.append((route, route.request.frame.name, parse_qs(urlsplit(route.request.url).query)))
                if len(requests) == 1:
                    first_seen.set()
                else:
                    await route.fulfill(status=503, content_type='application/json',
                                        body='{"error":"capacity_unavailable"}')
                    second_seen.set()
            else:
                await route.abort()

        await page.route('**/*', handle)
        await page.goto('http://local.test/')
        await page.evaluate('''() => {
            const input = document.querySelector('#signed-url');
            input.reportValidity = function () {
                window.lastValidationMessage = this.validationMessage;
                return false;
            };
        }''')
        await page.locator('#signed-url').fill('https://example.test/first')
        await page.locator('#submit').click()
        await asyncio.wait_for(first_seen.wait(), 5)
        await page.locator('#signed-url').fill('https://example.test/second')
        await page.locator('#submit').click()
        await asyncio.wait_for(second_seen.wait(), 5)
        await page.wait_for_function("window.lastValidationMessage === 'server at capacity'", timeout=5000)

        self.assertEqual(len(requests), 2)
        self.assertNotEqual(requests[0][1], requests[1][1])
        self.assertEqual([item[2]['signedUrl'] for item in requests],
                         [['https://example.test/first'], ['https://example.test/second']])
        self.assertEqual(await page.locator('iframe').count(), 1)
        self.assertEqual(await page.locator('iframe').get_attribute('name'), requests[0][1])
        async with page.expect_download(timeout=5000) as download_info:
            await requests[0][0].fulfill(
                status=200, content_type='application/octet-stream', body='synthetic output',
                headers={'Content-Disposition': 'attachment; filename="result.txt"'})
        download = await download_info.value
        self.assertEqual(download.suggested_filename, 'result.txt')
        self.assertIsNone(await download.failure())
