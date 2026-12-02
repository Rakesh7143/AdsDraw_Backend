"""
Scheduler over HTTP, for hosts without a long-running scheduler process (Render free plan).

An external cron service (cron-job.org) calls POST /api/cron/tick/ with the header
    X-Cron-Secret: <CRON_SECRET>
and this runs one round of exactly what `python manage.py announce_results` does:
publish today's result if it is due, start the daily history clean-up, send due emails.

Disabled (404) unless CRON_SECRET is set. A wrong or missing secret also gets 404, so the URL
looks like it does not exist. With Docker, the `scheduler` container keeps doing this instead.
"""
import logging
import os
import secrets

from django.http import JsonResponse
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_POST

from . import mail_outbox
from .draw_service import run_auto_announce
from .retention import maybe_run_retention

logger = logging.getLogger(__name__)

HEADER = 'HTTP_X_CRON_SECRET'


def _authorized(request):
    expected = os.getenv('CRON_SECRET', '').strip()
    given = request.META.get(HEADER, '').strip()
    return bool(expected) and bool(given) and secrets.compare_digest(given.encode(), expected.encode())


@csrf_exempt
@require_POST
def cron_tick(request):
    if not _authorized(request):
        return JsonResponse({'detail': 'Not found.'}, status=404)

    report, ok = {}, True

    try:
        outcome = run_auto_announce()
        report['announced'] = str(outcome.result.date) if outcome else None
        if outcome:
            r = outcome.result
            logger.info('Cron: announced %s #%s, winners=%s', r.date, r.winning_number, r.total_winners)
    except Exception:
        logger.exception('Cron: automatic result announcement failed')
        report['announced'], ok = 'error', False

    try:
        # In the background: the daily clean-up can take longer than a web request may run.
        report['retention_started'] = bool(maybe_run_retention(background=True))
    except Exception:
        logger.exception('Cron: retention check failed')
        report['retention_started'], ok = 'error', False

    report['emails_sent'] = mail_outbox.process_due()  # never raises

    # A failed step answers 500, so cron-job.org shows the run as failed and can alert you.
    return JsonResponse(report, status=200 if ok else 500)
