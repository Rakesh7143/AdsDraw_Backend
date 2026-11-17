"""
Remove user history older than DATA_RETENTION_DAYS (payments and transactions are never removed).

    python manage.py purge_old_data            # uses the admin settings
    python manage.py purge_old_data --days 45  # one-off with a different window
The app also runs this automatically once a day; see app/retention.py.
"""
from django.core.management.base import BaseCommand

from app.retention import run_retention


class Command(BaseCommand):
    help = 'Delete old history (games, logs, ...) past the retention window. Payments/transactions are kept.'

    def add_arguments(self, parser):
        parser.add_argument('--days', type=int, default=None)

    def handle(self, *args, **opts):
        run = run_retention('manual', by='command', days=opts['days'])
        self.stdout.write(self.style.SUCCESS(f'{run.status}: removed {sum(run.deleted.values())} rows {run.deleted}'))
