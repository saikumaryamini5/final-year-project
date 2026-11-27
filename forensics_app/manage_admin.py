"""
manage_admin.py - Secure Administrator Account Recovery & Provisioning Utility
==============================================================================
Cybersecurity Digital Forensics Investigation Platform — Version 7.1.0

Usage:
    python manage_admin.py [--username USER] [--email EMAIL] [--password PWD] [--name NAME]
    python manage_admin.py --list
    python manage_admin.py --help
"""
import argparse
import os
import sys
from pathlib import Path
from datetime import datetime

# Add project root to sys.path
_ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(_ROOT))

from dotenv import load_dotenv
load_dotenv(_ROOT / ".env", override=False)

from app import create_app, db
from app.models.user import User, ROLE_ADMINISTRATOR, ACCOUNT_STATUS_ACTIVE
from app.utils.security import validate_password_strength


def list_administrators(app):
    """List all accounts with Administrator privileges."""
    with app.app_context():
        admins = User.query.filter_by(role=ROLE_ADMINISTRATOR).all()
        print("\n" + "=" * 65)
        print("  ForensicChain — Registered Administrator Accounts")
        print("=" * 65)
        if not admins:
            print("  [WARNING] No administrator accounts found in the database!")
        for a in admins:
            print(f"  ID: {a.id} | Username: {a.username} | Email: {a.email} | Active: {a.is_active} | Verified: {a.email_verified}")
        print("=" * 65 + "\n")


def provision_or_reset_admin(app, username, email, password, full_name):
    """Provision a new administrator or safely update an existing administrator."""
    with app.app_context():
        is_strong, err = validate_password_strength(password)
        if not is_strong:
            print(f"\n[ERROR] Password does not meet security requirements: {err}")
            sys.exit(1)

        user = User.query.filter_by(username=username).first()
        if user:
            print(f"\n[...] Administrator account '{username}' exists. Updating credentials...")
            user.email = email.lower()
            user.full_name = full_name or user.full_name
            user.set_password(password)
            user.role = ROLE_ADMINISTRATOR
            user.is_active = True
            user.email_verified = True
            user.pending_approval = False
            user.status = ACCOUNT_STATUS_ACTIVE
            user.must_change_password = False
            user.failed_login_attempts = 0
            user.locked_until = None
            db.session.commit()
            print(f"[SUCCESS] Administrator '{username}' password and email ({email}) updated successfully!")
        else:
            # Check duplicate email
            email_match = User.query.filter_by(email=email.lower()).first()
            if email_match:
                print(f"\n[ERROR] Email address '{email}' is already in use by user '{email_match.username}'.")
                sys.exit(1)

            print(f"\n[...] Creating new Administrator account '{username}'...")
            new_admin = User(
                username=username,
                email=email.lower(),
                full_name=full_name or "System Administrator",
                role=ROLE_ADMINISTRATOR,
                is_active=True,
                email_verified=True,
                pending_approval=False,
                status=ACCOUNT_STATUS_ACTIVE,
                must_change_password=False,
                created_at=datetime.utcnow(),
            )
            new_admin.set_password(password)
            db.session.add(new_admin)
            db.session.commit()
            print(f"[SUCCESS] Administrator '{username}' created successfully with email '{email}'!")


def update_user_email_cli(app, username, new_email):
    """Safely update user email with verification required, preserving all account attributes."""
    with app.app_context():
        user = User.query.filter_by(username=username).first()
        if not user:
            print(f"[ERROR] User '{username}' not found in the database.")
            sys.exit(1)
        new_email = new_email.lower().strip()
        if not new_email or "@" not in new_email or "." not in new_email:
            print(f"[ERROR] Invalid email address: '{new_email}'")
            sys.exit(1)
        existing = User.query.filter(User.email.ilike(new_email), User.id != user.id).first()
        if existing:
            print(f"[ERROR] Email '{new_email}' is already in use by '{existing.username}'.")
            sys.exit(1)

        old_email = user.email
        user.email = new_email
        user.email_verified = False
        if user.status == ACCOUNT_STATUS_ACTIVE:
            user.status = "pending_verification"
        db.session.commit()
        print(f"[SUCCESS] User '{username}' email updated from '{old_email}' to '{new_email}'.")
        print(f"          Status set to 'Email Pending' — verification required prior to login.")


def main():
    parser = argparse.ArgumentParser(description="ForensicChain Secure Administrator Recovery Tool")
    parser.add_argument("--list", action="store_true", help="List all administrator accounts")
    parser.add_argument("--update-email", type=str, default=None, metavar="USERNAME", help="Username of account to update email")
    parser.add_argument("--new-email", type=str, default=None, help="New email address to assign")
    parser.add_argument("--username", type=str, default=None, help="Administrator username")
    parser.add_argument("--email", type=str, default=None, help="Administrator corporate email address")
    parser.add_argument("--password", type=str, default=None, help="Secure administrator password")
    parser.add_argument("--name", type=str, default=None, help="Administrator full name")

    args = parser.parse_args()
    app = create_app("development")

    if args.list:
        list_administrators(app)
        return

    if args.update_email:
        target_username = args.update_email
        target_email = args.new_email or args.email
        if not target_email:
            if sys.stdin.isatty():
                target_email = input(f"Enter new email address for '{target_username}': ").strip()
            else:
                print("[ERROR] --new-email is required when using --update-email non-interactively.")
                sys.exit(1)
        update_user_email_cli(app, target_username, target_email)
        return

    # Credentials from CLI arguments or prompt interactively if missing
    username = args.username
    email = args.email
    password = args.password
    full_name = args.name or "System Administrator"

    if not username:
        if sys.stdin.isatty():
            username = input("Enter Administrator Username [default: admin]: ").strip() or "admin"
        else:
            username = "admin"

    if not email:
        if sys.stdin.isatty():
            email = input(f"Enter Administrator Email for '{username}': ").strip()
        else:
            print("[ERROR] Email is required when running non-interactively.")
            sys.exit(1)

    if not password:
        if sys.stdin.isatty():
            import getpass
            password = getpass.getpass("Enter New Administrator Password: ").strip()
        else:
            print("[ERROR] Password is required when running non-interactively.")
            sys.exit(1)

    if not email or "@" not in email:
        print("[ERROR] A valid email address is required for administrator OTP verification.")
        sys.exit(1)

    provision_or_reset_admin(app, username, email, password, full_name)


if __name__ == "__main__":
    main()
