"""Run migrations and tests in a new isolated local PostgreSQL cluster.

Never connects to or modifies an existing database. Requires PostgreSQL tools on PATH.
"""
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

root = Path(__file__).resolve().parents[1]
runtime = root / '.runtime' / ('test-postgres-' + secrets.token_hex(5))
runtime.mkdir(parents=True)
data = runtime / 'data'
password_file = runtime / 'password'
password = secrets.token_urlsafe(32)
password_file.write_text(password, encoding='utf-8')
port = 45000 + secrets.randbelow(10000)
environment = dict(os.environ)
environment['DATABASE_URL'] = f'postgresql+psycopg://security_test:{password}@127.0.0.1:{port}/postgres'
environment['TEST_DATABASE_URL'] = environment['DATABASE_URL']
environment['SECRET_KEY'] = secrets.token_urlsafe(48)
environment['PYTHONPATH'] = str(root / 'backend')
flags = getattr(subprocess, 'CREATE_NO_WINDOW', 0)
started = False


def run(args, cwd=root):
    # File-backed output avoids Windows child-process pipe inheritance keeping communicate() open.
    with tempfile.TemporaryFile(mode='w+b', dir=runtime) as output:
        proc = subprocess.run(args, cwd=cwd, env=environment, creationflags=flags, stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT, timeout=120)
        output.seek(0)
        print(output.read().decode('utf-8', errors='replace').replace('\r\n', '\n').replace(password, '[redacted]'), end='', flush=True)
    if proc.returncode:
        raise RuntimeError(f'Command failed: {Path(args[0]).name} (exit {proc.returncode})')


try:
    initdb = shutil.which('initdb')
    pg_ctl = shutil.which('pg_ctl')
    if not initdb or not pg_ctl:
        raise RuntimeError('Install PostgreSQL and add its bin directory to PATH.')
    run([initdb, '-D', str(data), '-U', 'security_test', '--pwfile', str(password_file), '-A', 'scram-sha-256', '--no-locale', '--encoding=UTF8'])
    password_file.unlink(missing_ok=True)
    run([pg_ctl, '-D', str(data), '-l', str(runtime / 'server.log'), '-o', f'-h 127.0.0.1 -p {port}', '-w', '-t', '20', 'start'])
    started = True
    run([sys.executable, '-m', 'alembic', 'upgrade', 'head'], root / 'backend')
    run([sys.executable, '-m', 'alembic', 'check'], root / 'backend')
    run([sys.executable, '-m', 'alembic', 'downgrade', 'base'], root / 'backend')
    run([sys.executable, '-m', 'alembic', 'upgrade', 'head'], root / 'backend')
    run([sys.executable, '-m', 'pytest', 'backend/tests', '-q', '--tb=short', '-p', 'no:cacheprovider', '--basetemp', str(runtime / 'pytest')])
finally:
    password_file.unlink(missing_ok=True)
    if started:
        run([pg_ctl, '-D', str(data), '-m', 'fast', '-w', 'stop'])
