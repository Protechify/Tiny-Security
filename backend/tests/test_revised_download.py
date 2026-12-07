from importlib import import_module
from app.config import settings


def test_revised_download_uses_revised_bytes_despite_legacy_file_and_redirect(env, monkeypatch, tmp_path):
    main = import_module('app.main')
    monkeypatch.setattr(main, '__file__', str(tmp_path / 'backend/app/main.py'))
    monkeypatch.setattr(settings(), 'windows_helper_url', 'https://example.invalid/Orginal_Version.exe')
    legacy = tmp_path / 'Orginal_Version.exe'
    legacy.write_bytes(b'old installer')
    monkeypatch.setattr(settings(), 'windows_helper_exe', str(legacy))
    client = env['client']()
    # Missing revised build must not fall back to either legacy source.
    missing = client.get('/api/downloads/windows?release=revised-2.0.0', follow_redirects=False)
    assert missing.status_code == 503
    revised = tmp_path / 'desktop/releases/Tinymagiq_revised_exe.exe'
    revised.parent.mkdir(parents=True)
    revised.write_bytes(b'revised installer bytes')
    response = client.get('/api/downloads/windows?release=revised-2.0.0', follow_redirects=False)
    assert response.status_code == 200
    assert response.content == b'revised installer bytes'
    assert response.headers['content-disposition'].endswith('filename="Tinymagiq_revised_exe.exe"')
    assert 'no-store' in response.headers['cache-control']
    assert response.headers['x-tinymagiq-release'] == 'revised-2.0.0'


def test_revised_download_still_requires_login_and_rejects_unknown_release(env):
    from fastapi.testclient import TestClient
    from app.main import app
    assert TestClient(app).get('/api/downloads/windows?release=revised-2.0.0').status_code == 401
    assert env['client']().get('/api/downloads/windows?release=unknown').status_code == 422
