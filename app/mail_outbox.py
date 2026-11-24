"""
Delivery and automatic retries for the emails built in app/mailer.py.

* enqueue() saves the email in the same database transaction as the action it reports: a rolled-back
  action sends nothing, and a committed one is not lost to a Gmail outage or a server restart.
* The first attempt starts right after the commit, in a background thread. If it fails, the row waits
  in RETRY_DELAYS steps and is tried again by the `announce_results` scheduler or, where that is not
  running (local dev), by the app heartbeat.
* A sent email is deleted, so the table only holds mail that is still waiting or has been given up on.
  Given-up rows (status 'failed') can be re-sent from the Django admin, and go after KEEP_FAILED.

Several processes may work on the table at once. A row belongs to whoever moves its next_attempt_at
forward (one conditional UPDATE). If that process dies mid-send, the row is due again after LEASE, so
in that rare case an email can arrive twice; it is never silently dropped.

One-time codes, reset links and support messages do not come here: see mailer.send_now / send_code.
"""
import logging
import re
import smtplib
import threading
import time
from datetime import timedelta

from django.conf import settings
from django.core.files.storage import default_storage
from django.core.mail import EmailMultiAlternatives
from django.db import connection, transaction
from django.db.models import F
from django.utils import timezone

logger = logging.getLogger(__name__)

# Wait after attempt 1, 2, ... About 34 hours in all, so mail outlives Gmail's 24-hour sending limit.
RETRY_DELAYS = [timedelta(minutes=m) for m in (1, 5, 15, 60, 180, 360, 720, 720)]
MAX_ATTEMPTS = len(RETRY_DELAYS) + 1
LEASE = timedelta(minutes=10)       # longer than any single send can take
KEEP_FAILED = timedelta(days=7)
BATCH = 50
CHECK_EVERY = 60                    # seconds between maybe_retry() checks in one process

_drain_lock = threading.Lock()
_last_check = None


def transmit(to, subject, text, html, attachments=()):
    """Hand one email to the mail server. `attachments` is [(file name, path in media storage)].
    A file that can't be read is left out. Raises if the email can't be sent."""
    message = EmailMultiAlternatives(subject, text, settings.DEFAULT_FROM_EMAIL, to)
    message.attach_alternative(html, 'text/html')
    for filename, path in attachments:
        try:
            with default_storage.open(path, 'rb') as f:
                content = f.read()
        except Exception:
            logger.exception('Could not attach %s to email "%s"', path, subject)
            continue
        message.attach(filename, content)  # content type is guessed from the file name
    message.send(fail_silently=False)


def enqueue(to, subject, text, html, attachments=()):
    """Save one email and start sending it after the current transaction commits."""
    from .models import EmailOutbox
    try:
        with transaction.atomic():  # a savepoint: a failure here must not break the caller's transaction
            pk = EmailOutbox.objects.create(to=list(to), subject=subject, text=text, html=html,
                                            attachments=[list(a) for a in attachments]).pk
    except Exception:
        logger.exception('Could not save email "%s" for retries; sending it once', subject)
        target, args = _send_once, (to, subject, text, html, tuple(attachments))
    else:
        target, args = attempt, (pk,)

    if getattr(settings, 'EMAIL_ASYNC', True):
        transaction.on_commit(lambda: threading.Thread(target=_in_thread, args=(target, *args), daemon=True).start())
    else:
        target(*args)


def _in_thread(target, *args):
    try:
        target(*args)
    except Exception:  # e.g. the database is down: the row stays and is retried
        logger.exception('Email worker failed')
    finally:
        connection.close()  # this thread's own connection


def _send_once(to, subject, text, html, attachments):
    try:
        transmit(to, subject, text, html, attachments)
    except Exception:
        logger.exception('Email "%s" to %s failed', subject, to)


def attempt(pk):
    """Try to send one due email. Returns 'sent', 'retry', 'failed' or 'skipped' (not due / taken)."""
    from .models import EmailOutbox
    now = timezone.now()
    row = EmailOutbox.objects.filter(pk=pk)
    if not row.filter(status='pending', next_attempt_at__lte=now).update(
            attempts=F('attempts') + 1, next_attempt_at=now + LEASE):
        return 'skipped'
    mail = row.get()
    try:
        if mail.attempts > MAX_ATTEMPTS:  # earlier attempts died without reporting back
            raise RuntimeError(mail.last_error or 'Sending was interrupted every time')
        transmit(mail.to, mail.subject, mail.text, mail.html, mail.attachments)
    except Exception as exc:
        return _record_failure(row, mail, exc)
    row.delete()
    return 'sent'


def _record_failure(row, mail, exc):
    error = f'{type(exc).__name__}: {exc}'[:300]
    if mail.attempts >= MAX_ATTEMPTS or _is_permanent(exc):
        row.update(status='failed', last_error=error)
        logger.error('Email "%s" to %s given up after %s attempt(s)', mail.subject, mail.to, mail.attempts, exc_info=exc)
        return 'failed'
    delay = RETRY_DELAYS[mail.attempts - 1]
    row.update(next_attempt_at=timezone.now() + delay, last_error=error)
    logger.warning('Email "%s" to %s failed (attempt %s of %s), next try in %s: %s',
                   mail.subject, mail.to, mail.attempts, MAX_ATTEMPTS, delay, error)
    return 'retry'


def _is_permanent(exc):
    """True when trying again can't help: the address does not exist, or the message itself is invalid.
    Other 5xx replies are retried, because Gmail uses 550 for "daily sending limit exceeded"."""
    if isinstance(exc, smtplib.SMTPRecipientsRefused):
        replies = [r for r in exc.recipients.values()]
        return bool(replies) and all(code >= 500 and re.search(rb'\b5\.1\.\d', _bytes(reply)) for code, reply in replies)
    return isinstance(exc, ValueError) and not isinstance(exc, OSError)  # TLS errors are both


def _bytes(reply):
    return reply if isinstance(reply, bytes) else str(reply).encode()


def process_due(limit=BATCH):
    """Send the emails that are due. Never raises. Returns how many were sent."""
    from .models import EmailOutbox
    sent = 0
    try:
        now = timezone.now()
        due = EmailOutbox.objects.filter(status='pending', next_attempt_at__lte=now).order_by('next_attempt_at')
        for pk in list(due.values_list('pk', flat=True)[:limit]):
            outcome = attempt(pk)
            sent += outcome == 'sent'
            if outcome == 'retry':  # the mail server is probably down or limiting us: leave the rest for the next run
                break
        EmailOutbox.objects.filter(status='failed', created_at__lt=now - KEEP_FAILED).delete()
    except Exception:
        logger.exception('Email retry run failed')
    return sent


def maybe_retry():
    """Start a retry run in the background, at most once a minute per process. Safe to call often."""
    global _last_check
    if not getattr(settings, 'EMAIL_ASYNC', True):
        return False
    now = time.monotonic()
    if _last_check is not None and now - _last_check < CHECK_EVERY:
        return False
    _last_check = now
    threading.Thread(target=_in_thread, args=(_drain,), name='mail-retry', daemon=True).start()
    return True


def _drain():
    if _drain_lock.acquire(blocking=False):  # a slow earlier run may still be going
        try:
            process_due()
        finally:
            _drain_lock.release()


def forget(email):
    """Drop unsent mail to an address whose owner deleted their account."""
    from .models import EmailOutbox
    if not email:
        return
    try:
        with transaction.atomic():
            EmailOutbox.objects.filter(to=[email]).delete()
    except Exception:
        logger.exception('Could not clear unsent email')
