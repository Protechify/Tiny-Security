import json
import urllib.request
from urllib.parse import urlparse


def server_url(value):
    parsed = urlparse(value.strip())
    if not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.path not in ('', '/'):
        raise ValueError('Use your server origin, such as https://security.example.com, without a path or credentials.')
    if parsed.scheme != 'https' and not (parsed.scheme == 'http' and parsed.hostname in ('localhost', '127.0.0.1', '::1')):
        raise ValueError('HTTPS is required. HTTP is allowed only for local development on this computer.')
    return value.strip().rstrip('/')


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def request(server, path, credential=None, data=None):
    origin = server_url(server)
    headers = {'Content-Type': 'application/json', 'User-Agent': 'TinyMagiq-Helper/0.1.0'}
    if credential:
        headers['Authorization'] = 'Bearer ' + credential
    req = urllib.request.Request(origin + '/api' + path, data=json.dumps(data).encode() if data is not None else None, headers=headers)
    with urllib.request.build_opener(NoRedirect()).open(req, timeout=60) as response:
        payload = response.read(1024 * 1024 + 1)
        if len(payload) > 1024 * 1024:
            raise ValueError('Server response is too large.')
        return json.loads(payload)
