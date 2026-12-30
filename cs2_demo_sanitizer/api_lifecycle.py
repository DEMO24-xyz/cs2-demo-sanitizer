"""Lifetime of a single download, including disconnects."""

import asyncio


class DisconnectGuard:
    """Watch the download request for disconnects while it is processed."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope["method"] != "GET" or scope["path"] != "/download":
            return await self.app(scope, receive, send)
        task = asyncio.current_task()
        disconnected = False
        finished = False

        async def watch():
            nonlocal disconnected
            while not finished:
                if (await receive())["type"] == "http.disconnect":
                    if not finished:
                        disconnected = True
                        task.cancel()
                    return

        async def read():
            # The watcher owns the receive channel for the lifetime of the request.
            await asyncio.Future()

        async def write(message):
            nonlocal finished
            if message["type"] == "http.response.body" and not message.get("more_body"):
                finished = True
            if disconnected:
                raise asyncio.CancelledError
            await asyncio.wait_for(send(message), timeout=60)
            # Python 3.9 wait_for can consume cancellation when send finishes
            # on the same loop turn as the disconnect notification.
            if disconnected:
                raise asyncio.CancelledError

        watcher = asyncio.create_task(watch())
        try:
            await self.app(scope, read, write)
        except asyncio.CancelledError:
            if not disconnected:
                raise
        finally:
            watcher.cancel()
            await asyncio.gather(watcher, return_exceptions=True)
