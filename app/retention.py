"""
Storage management: automatic clean-up of old user history.

Everything listed in CATEGORIES that is older than DATA_RETENTION_DAYS (default 30) is removed
once a day, for the categories switched on in DATA_RETENTION_CATEGORIES (Admin › Settings › Storage).

NEVER removed (money and proof trail), whatever the settings say:
  wallets, withdrawal requests + payment proofs, prizes (Winner), referral rewards, referrals,
  coin -> cash conversions (CoinLedger kind='convert'), draw results, winning picks,
  user accounts, game progress/coin balances and the admin audit log.

How it runs
-----------
* maybe_run_retention() is cheap and is called from frequent paths (app heartbeat, admin
  console) and from the `announce_results --loop` scheduler. It runs at most once per local
  day, after RUN_AFTER_HOUR, in a background thread guarded by a cache lock + DB check.
* `python manage.py purge_old_data` runs it on demand (cron friendly).
* Deletes go in batches so a big backlog never holds long locks.
"""
import logging
import threading
from datetime import datetime, time, timedelta

from django.conf import settings
from django.core.cache import cache
from django.db import close_old_connections
from django.utils import timezone

from .security import conf

logger = logging.getLogger(__name__)

BATCH = 2000
RUN_AFTER_HOUR = 2          # the daily pass starts after 02:00 local time
LOCK_KEY = 'retention:lock'
DONE_KEY = 'retention:done:{date}'
KEEP_RUNS = 60

PROTECTED = [
    'Wallet balances and wallet totals',
    'Withdrawal requests and payment proofs',
    'Prizes won and prize credits',
    'Referral rewards and referral links',
    'Coin to cash conversions',
    'Draw results and winning picks',
    'Accounts, game progress and coin balances',
    'Admin audit log',
]


def _sets(cutoff):
    """key -> (label, help, [querysets to delete]). Imported lazily to keep app loading light."""
    from rest_framework_simplejwt.token_blacklist.models import OutstandingToken

    from .models import (
        OTP, AdWatch, AppVisit, CoinLedger, DailySpin, DashboardEvent, ExtraPickChance, GameSession, LoginEvent,
        Notification, PickedNumber, RegistrationOTP, WinnerAnnouncementSeen,
    )
    day = timezone.localtime(cutoff).date()
    return {
        'games': ('Game play history', 'Each mini-game play (score, stage, time).',
                  [GameSession.objects.filter(started_at__lt=cutoff)]),
        'coins': ('Coin earning log', 'Coins picked up in games. Coin-to-cash conversions are kept.',
                  [CoinLedger.objects.filter(created_at__lt=cutoff).exclude(kind='convert')]),
        'ads': ('Ad watch log', 'Every rewarded ad watched.', [AdWatch.objects.filter(watched_at__lt=cutoff)]),
        'spins': ('Spin wheel history', 'Daily spins and their results.', [DailySpin.objects.filter(created_at__lt=cutoff)]),
        'extra_picks': ('Extra pick records', 'Old extra-pick chances (they only work on their own day).',
                        [ExtraPickChance.objects.filter(earned_date__lt=day)]),
        'logins': ('Login history', 'Sign-ins with device and IP.', [LoginEvent.objects.filter(created_at__lt=cutoff)]),
        'visits': ('App open log', 'Daily app opens (Live users chart history).', [AppVisit.objects.filter(date__lt=day)]),
        'popups': ('Seen winner pop-ups', 'Which result pop-ups a user already saw.',
                   [WinnerAnnouncementSeen.objects.filter(seen_at__lt=cutoff)]),
        'otps': ('Login & sign-up codes', 'One-time codes sent by email.',
                 [OTP.objects.filter(created_at__lt=cutoff), RegistrationOTP.objects.filter(created_at__lt=cutoff)]),
        'sessions': ('Expired login sessions', 'Sign-in tokens that have already expired.',
                     [OutstandingToken.objects.filter(expires_at__lt=timezone.now())]),
        'events': ('Ended dashboard events', 'Events that finished before the cut-off (and their images).',
                   [DashboardEvent.objects.filter(end_at__lt=cutoff)]),
        'notifications': ('Old notifications', 'Inbox messages (and who read them).',
                          [Notification.objects.filter(created_at__lt=cutoff)]),
        'picks': ('Old non-winning picks', 'Lost picks from past draws. Note: lowers “total picks” and changes win-rate stats.',
                  [PickedNumber.objects.filter(is_winner=False, watch_date__lt=day)]),
    }


def enabled_categories():
    return [c for c in conf('DATA_RETENTION_CATEGORIES').split(',') if c]


def cutoff_for(days=None):
    return timezone.now() - timedelta(days=days or conf('DATA_RETENTION_DAYS'))


def preview(days=None):
    """[{key, label, help, on, count}] for the admin card: what the next pass would remove."""
    on = set(enabled_categories())
    out = []
    for key, (label, help_, qsets) in _sets(cutoff_for(days)).items():
        out.append({'key': key, 'label': label, 'help': help_, 'on': key in on, 'count': sum(q.count() for q in qsets)})
    return out


def _delete_batched(qs):
    model = qs.model
    total = 0
    while True:
        ids = list(qs.values_list('pk', flat=True)[:BATCH])
        if not ids:
            return total
        batch = model.objects.filter(pk__in=ids)
        if model.__name__ == 'DashboardEvent':
            for e in batch:
                if e.image:
                    e.image.delete(save=False)
        total += batch.delete()[0]


def run_retention(trigger='auto', by='', days=None, categories=None):
    """Delete old history now. Returns the RetentionRun row."""
    from .models import RetentionRun
    days = days or conf('DATA_RETENTION_DAYS')
    cats = categories if categories is not None else enabled_categories()
    run = RetentionRun.objects.create(trigger=trigger, started_by=by, days=days)
    deleted = {}
    try:
        sets = _sets(cutoff_for(days))
        for key in cats:
            if key in sets:
                deleted[key] = sum(_delete_batched(q) for q in sets[key][2])
        run.status = 'done'
    except Exception as e:  # keep what was done, record the failure
        logger.exception('Retention run failed')
        run.status, run.error = 'failed', str(e)[:300]
    run.deleted = deleted
    run.finished_at = timezone.now()
    run.save()
    stale = RetentionRun.objects.values_list('pk', flat=True)[KEEP_RUNS:]
    if stale:
        RetentionRun.objects.filter(pk__in=list(stale)).delete()
    logger.info('Retention (%s, %s days): %s', trigger, days, deleted)
    return run


def _ran_today(today):
    from .models import RetentionRun
    start = timezone.make_aware(datetime.combine(today, time.min), timezone.get_current_timezone())
    return RetentionRun.objects.filter(trigger='auto', started_at__gte=start, status='done').exists()


def maybe_run_retention(background=True):
    """Start today's automatic pass if it is due. Safe to call often (one cache read when done)."""
    if not getattr(settings, 'RETENTION_AUTORUN', True) or not conf('DATA_RETENTION_ENABLED'):
        return False
    now = timezone.localtime()
    if now.hour < RUN_AFTER_HOUR:
        return False
    done_key = DONE_KEY.format(date=now.date().isoformat())
    try:
        if cache.get(done_key):
            return False
    except Exception:
        pass
    if _ran_today(now.date()):
        cache.set(done_key, 1, 26 * 3600)
        return False
    if not cache.add(LOCK_KEY, 1, 30 * 60):  # someone else is running it
        return False

    def job():
        try:
            run_retention('auto')
            cache.set(done_key, 1, 26 * 3600)
        finally:
            cache.delete(LOCK_KEY)
            close_old_connections()

    if background:
        threading.Thread(target=job, name='retention', daemon=True).start()
    else:
        job()
    return True


def next_run_at():
    now = timezone.localtime()
    day = now.date() if now.hour < RUN_AFTER_HOUR or not _ran_today(now.date()) else now.date() + timedelta(days=1)
    return timezone.make_aware(datetime.combine(day, time.min), timezone.get_current_timezone()) + timedelta(hours=RUN_AFTER_HOUR)
