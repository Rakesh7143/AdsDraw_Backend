"""
Daily draw: one code path for publishing a result, used by the admin "Announce"
button and by the automatic 5 PM job.

Rules
-----
* Picking closes at PICK_CLOSE_HOUR. The result can be published from then on.
* Admin flow: set a number (can be changed while pending) -> Announce.
* Automatic flow (RESULT_AUTO_ANNOUNCE, at RESULT_ANNOUNCE_HOUR:RESULT_ANNOUNCE_MINUTE, default 17:05):
    - runs ONLY if the admin has not set a lucky number for the day; it then draws a
      number uniformly at random from PICK_NUMBER_MIN..MAX with a cryptographically
      secure generator and announces it. The draw never looks at what users picked,
      so every number (and every player) has the same chance;
    - if the admin set a number, the automatic job does nothing (no number, no
      announcement) - the admin announces it manually.
* Publishing is idempotent and race-safe: the day's Result row is locked
  (SELECT ... FOR UPDATE) and only a 'pending' result can be published, so the
  admin button and the automatic job can never pay out twice.
"""
import logging
import secrets
from dataclasses import dataclass
from datetime import datetime, time, timedelta
from decimal import Decimal

from django.conf import settings
from django.core.cache import cache
from django.db import transaction
from django.utils import timezone

from . import mailer
from .cache_keys import CacheKeys
from .models import PickedNumber, Result, WinnerAnnouncement
from .security import conf

logger = logging.getLogger(__name__)


class DrawError(Exception):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.message = message
        self.status = status


@dataclass
class DrawOutcome:
    result: Result
    auto: bool
    drawn_randomly: bool

    @property
    def prize_per_winner(self) -> Decimal:
        r = self.result
        return (r.total_distributed / r.total_winners) if r.total_winners else Decimal('0')


# ── timing ───────────────────────────────────────────────
def announce_time(day=None) -> datetime:
    day = day or timezone.localdate()
    t = time(conf('RESULT_ANNOUNCE_HOUR'), conf('RESULT_ANNOUNCE_MINUTE'))
    return timezone.make_aware(datetime.combine(day, t), timezone.get_current_timezone())


def pick_close_time() -> time:
    """Admin-set result time: picking closes and results can be published from here (local time)."""
    return time(conf('PICK_CLOSE_HOUR'), conf('PICK_CLOSE_MINUTE'))


def clock_label(t: time) -> str:
    return datetime.combine(datetime.today(), t).strftime('%I:%M %p').lstrip('0')


def picking_open(now=None) -> bool:
    now = timezone.localtime(now or timezone.now())
    return now.time() < pick_close_time()


def auto_announce_due(now=None) -> bool:
    now = now or timezone.now()
    return bool(conf('RESULT_AUTO_ANNOUNCE')) and now >= announce_time(timezone.localtime(now).date())


# ── fair number ──────────────────────────────────────────
def fair_random_number() -> int:
    """Uniform over PICK_NUMBER_MIN..PICK_NUMBER_MAX using the OS CSPRNG (secrets)."""
    lo, hi = settings.PICK_NUMBER_MIN, settings.PICK_NUMBER_MAX
    return lo + secrets.randbelow(hi - lo + 1)


# ── publish ──────────────────────────────────────────────
def _invalidate_caches(day):
    for key in (CacheKeys.prize_pool(day.isoformat()), CacheKeys.winners(day.isoformat())):
        try:
            cache.delete(key)
        except Exception as e:  # cache backend down must not block the draw
            logger.warning('Cache invalidation failed for %s: %s', key, e)


def publish_result(day=None, *, auto=False, now=None) -> DrawOutcome:
    """
    Credit winners and mark the day's result as announced.
    Manual (auto=False): requires a winning number set by the admin.
    Automatic (auto=True): only when no number is set - draws one fairly. If the admin
    set a number, raises DrawError(status=409) and changes nothing.
    Raises DrawError if picking is still open or the result was already published.
    """
    now = now or timezone.now()
    day = day or timezone.localtime(now).date()

    if day == timezone.localtime(now).date() and picking_open(now):
        raise DrawError(f'Number picking is still open. Results can be published after {clock_label(pick_close_time())}.')

    drawn_randomly = False
    with transaction.atomic():
        result, _ = Result.objects.select_for_update().get_or_create(
            date=day,
            defaults={'status': 'pending', 'source': 'admin', 'prize_pool': conf('DEFAULT_PRIZE_POOL')},
        )
        if result.status == 'announced':
            raise DrawError('The result for this day has already been announced.', 409)

        if auto and result.winning_number:
            # Checked under the row lock, so an admin setting a number at the same
            # moment always wins: the automatic job never overrides or announces it.
            raise DrawError('Admin has set the lucky number; automatic draw skipped.', 409)

        if not result.winning_number:
            if not auto:
                raise DrawError('Set the winning number first.')
            result.winning_number = fair_random_number()
            result.source = 'auto_random'
            drawn_randomly = True
            result.save(update_fields=['winning_number', 'source'])

        result.calculate_winners()  # credits real winners' wallets (inside this transaction)
        result.status = 'announced'
        result.announced_by = 'auto' if auto else 'admin'
        result.announced_at = now
        result.save(update_fields=['status', 'announced_by', 'announced_at'])

        WinnerAnnouncement.objects.create(
            result=result,
            title='Winners Announced',
            message=f"Today's lucky number for {day.strftime('%d %b %Y')} is #{result.winning_number}. Check the leaderboard now.",
        )

    _invalidate_caches(day)
    _notify_result(result, day)
    if auto:
        from .models import AdminAuditLog
        try:
            AdminAuditLog.objects.create(
                admin=None, admin_username='system', action='draw.auto_announce', target_type='result',
                target_id=str(result.pk),
                summary=f'Automatic draw #{result.winning_number} for {day}: {result.total_winners} winner(s), paid {result.total_distributed}',
            )
        except Exception:
            logger.exception('Audit log for auto announce failed')
    logger.info(
        'Draw %s published by %s: #%s (%s), winners=%s, paid=%s',
        day, result.announced_by, result.winning_number,
        'random draw' if drawn_randomly else 'admin number', result.total_winners, result.total_distributed,
    )
    return DrawOutcome(result=result, auto=auto, drawn_randomly=drawn_randomly)


def _notify_result(result, day):
    """Inbox notices: everyone gets the number, each real winner gets their prize. Never blocks publishing."""
    try:
        from .models import Winner
        from .notifications import notify_everyone, notify_user
        notify_everyone(f'Result is out: #{result.winning_number}',
                        f"The lucky number for {day.strftime('%d %b')} is #{result.winning_number}. See who won!",
                        kind='result', target='winners')
        for w in Winner.objects.filter(result=result).select_related('user', 'user__wallet'):
            notify_user(w.user, 'You won! 🏆', f'Your pick #{w.winning_number} won ₹{w.prize_amount:,.2f}. It is in your wallet.'.replace('.00', ''),
                        kind='win', target='wallet')
            mailer.prize_won(w.user, w.prize_amount, w.winning_number, day)
            wallet = getattr(w.user, 'wallet', None)
            if wallet is not None:  # the prize may have taken the wallet past the minimum withdrawal
                mailer.maybe_withdrawal_ready(w.user, wallet.available_balance - w.prize_amount, wallet.available_balance)
    except Exception:
        logger.exception('Result notifications failed')
    try:
        from django.db.models import Count, Sum
        from .models import WithdrawalRequest
        waiting = WithdrawalRequest.objects.filter(status__in=('pending', 'approved')).aggregate(n=Count('id'), amount=Sum('amount'))
        mailer.admin_draw_summary(result, day, waiting['n'] or 0, waiting['amount'] or 0)
    except Exception:
        logger.exception('Draw summary email failed')


# ── automatic job ────────────────────────────────────────
def run_auto_announce(now=None):
    """Publish today's result if it is due and still pending. Safe to call any number of times."""
    now = now or timezone.now()
    if not auto_announce_due(now):
        return None
    day = timezone.localtime(now).date()
    # Fast path (re-checked under lock in publish_result): already announced, or the
    # admin set a number -> nothing to do.
    if Result.objects.filter(date=day).filter(status='announced').exists():
        return None
    if Result.objects.filter(date=day, winning_number__isnull=False).exists():
        return None
    try:
        return publish_result(day, auto=True, now=now)
    except DrawError as e:
        if e.status != 409:  # 409 = someone else just published it, which is fine
            logger.warning('Auto announce for %s skipped: %s', day, e.message)
        return None


def maybe_auto_announce():
    """
    Cheap trigger for request paths (no cron needed): at most one check per minute
    per process, and only after the announce time.
    """
    now = timezone.now()
    if not auto_announce_due(now):
        return
    key = f'draw:auto_check:{timezone.localtime(now):%Y%m%d%H%M}'
    try:
        if not cache.add(key, 1, 60):
            return
    except Exception:
        pass
    try:
        run_auto_announce(now)
    except Exception:
        logger.exception('Automatic result announcement failed')


# ── status for the admin console ─────────────────────────
def draw_status(now=None) -> dict:
    now = now or timezone.now()
    day = timezone.localtime(now).date()
    result = Result.objects.filter(date=day).first()
    at = announce_time(day)
    picks = PickedNumber.objects.filter(watch_date=day)
    number = result.winning_number if result else None
    return {
        'date': day.isoformat(),
        'status': result.status if result else 'pending',
        'winning_number': number,
        'number_source': (result.source if result and number else None),
        'announced_by': (result.announced_by or None) if result else None,
        'announced_at': result.announced_at.isoformat() if result and result.announced_at else None,
        'prize_pool': float(result.prize_pool if result else conf('DEFAULT_PRIZE_POOL')),
        'total_winners': result.total_winners if result else 0,
        'total_distributed': float(result.total_distributed) if result else 0.0,
        'picks_today': picks.count(),
        'pickers_of_number': picks.filter(picked_number=number).count() if number else None,
        'picking_open': picking_open(now),
        'pick_close_at': timezone.make_aware(datetime.combine(day, pick_close_time()), timezone.get_current_timezone()).isoformat(),
        'auto_enabled': bool(conf('RESULT_AUTO_ANNOUNCE')),
        'auto_announce_at': at.isoformat(),
        'seconds_to_auto': max(0, int((at - now).total_seconds())),
        # True when the automatic job will act at the auto time (no number set yet)
        'auto_will_run': bool(conf('RESULT_AUTO_ANNOUNCE')) and not number and not (result and result.status == 'announced'),
        'auto_rule': 'At the auto time, if no lucky number is set, a number from 1-99 is drawn at random '
                     'with equal odds and announced. If you set a number, you announce it yourself.',
    }
