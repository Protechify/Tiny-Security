import argparse
from pathlib import Path
from datetime import timedelta
from sqlalchemy import select, delete
from email_validator import validate_email
from .db import SessionLocal
from .models import Organization, User, RuleVersion, Evidence, LoginChallenge, LoginAttempt, Session, now
from .rules import seed_definitions, starter_rules
from .config import settings


def main():
    parser = argparse.ArgumentParser(description='Security Check administration')
    commands = parser.add_subparsers(dest='command', required=True)
    create = commands.add_parser('create-manager')
    create.add_argument('--email', required=True)
    create.add_argument('--name', default='Administrator')
    create.add_argument('--organization', default='TinyMagiq')
    upgrade = commands.add_parser('upgrade-windows-checks')
    upgrade.add_argument('--organization', default='TinyMagiq')
    commands.add_parser('purge-expired')
    args = parser.parse_args()
    with SessionLocal() as db:
        if args.command == 'create-manager':
            email = validate_email(args.email, check_deliverability=False).normalized.lower()
            if email != 'admin@tinymagiq.com':
                raise SystemExit('The only manager account is admin@tinymagiq.com.')
            if db.scalar(select(User).where(User.email == email)):
                raise SystemExit('That email already has an account. No role was changed.')
            organization = db.scalar(select(Organization).where(Organization.name == args.organization))
            if not organization:
                organization = Organization(name=args.organization)
                db.add(organization)
                db.flush()
                db.add(RuleVersion(org_id=organization.id, version=1, data=starter_rules()))
            seed_definitions(db)
            db.add(User(org_id=organization.id, email=email, name=args.name, role='manager'))
            db.commit()
            print('Manager created. Sign in with an emailed code. No password was created.')
        elif args.command == 'upgrade-windows-checks':
            organization = db.scalar(select(Organization).where(Organization.name == args.organization))
            if not organization:
                raise SystemExit(f"Organization not found: {args.organization}")
            current = db.scalar(select(RuleVersion).where(RuleVersion.org_id == organization.id).order_by(RuleVersion.version.desc()).limit(1))
            if not current:
                raise SystemExit('No company rule version exists for this organization.')
            data = current.data.copy()
            windows = data.setdefault('platforms', {}).setdefault('windows', {})
            defaults = starter_rules()['platforms']['windows']
            added = [key for key in ('updates', 'screen_lock') if key not in windows]
            for key in added:
                windows[key] = defaults[key]
            if added:
                db.add(RuleVersion(org_id=organization.id, version=current.version + 1, data=data))
                db.commit()
                print(f"Created rules version {current.version + 1}; added: {', '.join(added)}.")
            else:
                print(f"Windows already has all five checks in rules version {current.version}; no change made.")
        else:
            count = 0
            for evidence in db.scalars(select(Evidence).where(Evidence.expires_at < now())):
                (Path(settings().private_dir) / evidence.storage_key).unlink(missing_ok=True)
                count += 1
            db.execute(delete(LoginChallenge).where(LoginChallenge.expires_at < now()))
            db.execute(delete(LoginAttempt).where(LoginAttempt.created_at < now() - timedelta(days=1)))
            db.execute(delete(Session).where(Session.expires_at < now()))
            db.commit()
            print(f'Purged expired evidence files ({count} metadata records retained) and expired login records.')


if __name__ == '__main__':
    main()
