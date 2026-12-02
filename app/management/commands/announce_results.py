"""
Publish today's draw result automatically once it is due.

Run every minute from cron / a scheduler container, e.g.:
    * * * * *  cd /app && python manage.py announce_results
or keep it running:
    python manage.py announce_results --loop
"""
import time

from django.core.management.base import BaseCommand
from django.db import close_old_connections

from app import mail_outbox
from app.draw_service import run_auto_announce
from app.retention import maybe_run_retention


class Command(BaseCommand):
    help = "At the auto time (default 17:05), draw and announce today's result if the admin has not set a lucky number."

    def add_arguments(self, parser):
        parser.add_argument('--loop', action='store_true', help='Keep running and check every --interval seconds.')
        parser.add_argument('--interval', type=int, default=60)

    def handle(self, *args, **opts):
        while True:
            close_old_connections()
            outcome = run_auto_announce()
            maybe_run_retention(background=False)  # daily history clean-up (no-op once done today)
            if opts['loop']:
                mail_outbox.maybe_retry()  # in the background: a slow mail server must not delay a draw
            else:
                mail_outbox.process_due()
            if outcome:
                r = outcome.result
                how = 'random draw'
                self.stdout.write(self.style.SUCCESS(
                    f'Announced {r.date}: #{r.winning_number} ({how}), winners={r.total_winners}, paid=₹{r.total_distributed}'
                ))
            elif not opts['loop']:
                self.stdout.write('Nothing to announce.')
            if not opts['loop']:
                break
            time.sleep(max(10, opts['interval']))
