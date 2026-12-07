import os
import sys
from pathlib import Path
os.environ.setdefault('SECRET_KEY', 'isolated-test-secret-that-is-at-least-32-characters')
os.environ.setdefault('DATABASE_URL', os.environ.get('TEST_DATABASE_URL', 'sqlite+pysqlite:///:memory:'))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from app.db import Base, get_db
from app.main import app
from app.models import Organization, User, Invitation, RuleVersion, Session, now
from app.rules import seed_definitions, starter_rules
from app.security import digest
from datetime import timedelta


@pytest.fixture
def env(monkeypatch, tmp_path):
    url = os.environ['DATABASE_URL']
    engine = create_engine(url, **({'connect_args': {'check_same_thread': False}, 'poolclass': StaticPool} if url.startswith('sqlite') else {}))
    if url.startswith('sqlite'):
        @event.listens_for(engine, 'connect')
        def foreign_keys(connection, record):
            connection.execute('PRAGMA foreign_keys=ON')
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    factory = sessionmaker(engine, expire_on_commit=False)
    def override():
        with factory() as db:
            yield db
    app.dependency_overrides[get_db] = override
    from app.config import settings
    monkeypatch.setattr(settings(), 'private_dir', str(tmp_path / 'private'))
    monkeypatch.setattr(settings(), 'email_only_login', False)
    mail = []
    monkeypatch.setattr('app.main.send_mail', lambda *args: mail.append(args))
    with factory() as db:
        org = Organization(name='TinyMagiq')
        other = Organization(name='Other company')
        db.add_all([org, other]); db.flush()
        seed_definitions(db)
        people = {}
        for key, role, company in [('manager','manager',org),('alex','employee',org),('priya','employee',org),('outsider','manager',other)]:
            person = User(org_id=company.id, email=key+'@tinymagiq.com', name=key.title(), role=role)
            db.add(person);db.flush()
            db.add(Invitation(user_id=person.id, expires_at=now()+timedelta(days=7)))
            db.add(Session(user_id=person.id, token_hash=digest('test-session-'+key), csrf='test-csrf-'+key, expires_at=now()+timedelta(hours=1)))
            people[key]=person
        for company in (org,other):
            db.add(RuleVersion(org_id=company.id, version=1, data=starter_rules()))
        db.commit()
    def client(key='alex'):
        result=TestClient(app)
        result.cookies.set('security_session','test-session-'+key)
        result.headers.update({'Origin':'http://localhost:5173','X-CSRF-Token':'test-csrf-'+key})
        return result
    yield {'client':client, 'db':factory, 'people':people, 'mail':mail, 'engine':engine}
    app.dependency_overrides.clear()
    Base.metadata.drop_all(engine)
    engine.dispose()
