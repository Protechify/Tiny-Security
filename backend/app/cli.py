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
    upgrade_android = commands.add_parser('upgrade-android-checks')
    upgrade_android.add_argument('--organization', default='TinyMagiq')
    commands.add_parser('purge-expired')
    args = parser.parse_args()
    with SessionLocal() as db:
        if args.command == 'create-manager':
            email = validate_email(args.email, check_deliverability=False).normalized.lower()
            if email != settings().manager_email.lower().strip():
                raise SystemExit(f'The configured manager account is {settings().manager_email}.')
            existing = db.scalar(select(User).where(User.email == email))
            if existing:
                if existing.role != 'manager':
                    existing.role = 'manager'
                    existing.name = args.name
                    db.commit()
                    print('Existing account promoted to manager.')
                    return
                raise SystemExit('That email already has a manager account.')
            old_manager = db.scalar(select(User).where(User.role == 'manager'))
            if old_manager:
                old_manager.email = email
                old_manager.name = args.name
                db.commit()
                print('Existing manager account updated to the configured email.')
                return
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
        elif args.command == 'upgrade-android-checks':
            organization = db.scalar(select(Organization).where(Organization.name == args.organization))
            if not organization:
                raise SystemExit(f"Organization not found: {args.organization}")
            current = db.scalar(select(RuleVersion).where(RuleVersion.org_id == organization.id).order_by(RuleVersion.version.desc()).limit(1))
            if not current:
                raise SystemExit('No company rule version exists for this organization.')
            data = current.data.copy()
            defaults = starter_rules()['platforms']['android']
            previous = data.setdefault('platforms', {}).setdefault('android', {})
            data['platforms']['android'] = defaults
            if previous != defaults:
                db.add(RuleVersion(org_id=organization.id, version=current.version + 1, data=data))
                db.commit()
                print(f'Created rules version {current.version + 1}; Android now has three automatic checks.')
            else:
                print(f'Android already has the three automatic checks in rules version {current.version}; no change made.')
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
