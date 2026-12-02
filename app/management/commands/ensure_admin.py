"""
Create the first admin account on a brand-new database. Runs on every deploy (see render.yaml):

    python manage.py ensure_admin

It reads the login from the server's environment, never from the code (the code is on GitHub):
    ADMIN_USERNAME   default "Admin"
    ADMIN_PASSWORD   required - without it nothing happens
    ADMIN_EMAIL      optional

Safe to run on every start:
* It only creates the account when the database has NO admin (superuser) yet.
* It never changes an existing account, so a password you change later stays changed.
* If you later delete this account after making your own admin, it is not created again.
"""
import os

from django.contrib.auth import get_user_model
from django.core.management.base import BaseCommand
from django.db import transaction


class Command(BaseCommand):
    help = 'Create the first admin (superuser) from ADMIN_USERNAME / ADMIN_PASSWORD if the database has none.'

    def handle(self, *args, **options):
        User = get_user_model()
        username = os.getenv('ADMIN_USERNAME', 'Admin').strip() or 'Admin'
        password = os.getenv('ADMIN_PASSWORD', '')
        email = os.getenv('ADMIN_EMAIL', '').strip() or None

        if User.objects.filter(is_superuser=True).exists():
            self.stdout.write('ensure_admin: an admin already exists - nothing to do.')
            return
        if not password:
            self.stdout.write(self.style.WARNING('ensure_admin: no admin yet, but ADMIN_PASSWORD is not set - skipped.'))
            return
        if User.objects.filter(username__iexact=username).exists():
            self.stdout.write(self.style.WARNING(
                f'ensure_admin: a normal user named "{username}" already exists - not touching it. '
                'Set ADMIN_USERNAME to another name.'))
            return

        with transaction.atomic():
            user = User.objects.create_superuser(username=username, email=email, password=password)
            user.varified = True
            user.save(update_fields=['varified'])
        self.stdout.write(self.style.SUCCESS(
            f'ensure_admin: created admin "{username}". Log in and change the password now.'))
