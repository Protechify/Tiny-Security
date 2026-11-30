class BodyTooLarge(Exception):
    pass


class BodyLimitMiddleware:
    """Cap upload/request bytes even when Content-Length is absent."""
    def __init__(self, app, limit=6 * 1024 * 1024):
        self.app, self.limit = app, limit

    async def __call__(self, scope, receive, send):
        if scope['type'] != 'http':
            return await self.app(scope, receive, send)
        async def reject():
            payload = b'{"detail":"Request too large. Screenshots must be smaller than 5 MB."}'
            await send({'type': 'http.response.start', 'status': 413, 'headers': [(b'content-type', b'application/json'), (b'content-length', str(len(payload)).encode())]})
            await send({'type': 'http.response.body', 'body': payload})
        headers = dict(scope.get('headers', []))
        try:
            length = int(headers.get(b'content-length', b'0'))
        except ValueError:
            length = self.limit + 1
        if length > self.limit or length < 0:
            return await reject()
        total = 0
        async def limited_receive():
            nonlocal total
            message = await receive()
            if message['type'] == 'http.request':
                total += len(message.get('body', b''))
                if total > self.limit:
                    raise BodyTooLarge()
            return message
        try:
            await self.app(scope, limited_receive, send)
        except BodyTooLarge:
            await reject()
