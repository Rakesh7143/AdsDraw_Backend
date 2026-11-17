"""
Admin analytics: GET /api/admin/analytics/?days=7|14|30

Everything excludes admin accounts. Each KPI is compared with the previous period of the
same length. Day-level history is limited by the data-retention window (app opens, ads,
games older than DATA_RETENTION_DAYS are cleaned up), so the range is capped to it.
"""
from collections import Counter, defaultdict
from datetime import datetime, time, timedelta
from decimal import Decimal

from django.conf import settings
from django.contrib.auth import get_user_model
from django.db.models import Avg, Count, Sum
from django.db.models.functions import ExtractHour, TruncDate
from django.utils import timezone
from rest_framework.decorators import api_view, permission_classes
from rest_framework.response import Response

from .admin_users import ADMIN
from .models import AdWatch, AppVisit, CoinLedger, GameSession, PickedNumber, Referral, Result, WithdrawalRequest
from .security import conf

User = get_user_model()
RANGES = (7, 14, 30)


def _aware(d, t=time.min):
    return timezone.make_aware(datetime.combine(d, t), timezone.get_current_timezone())


def _users():
    return User.objects.filter(is_superuser=False)


def _period(start, end):
    """Totals for [start, end) local dates (end exclusive)."""
    s, e = _aware(start), _aware(end)
    visits = AppVisit.objects.filter(user__is_superuser=False, date__gte=start, date__lt=end)
    active = visits.values('user').distinct().count()
    ads = AdWatch.objects.filter(user__is_superuser=False, is_completed=True, watched_at__gte=s, watched_at__lt=e).count()
    coins = CoinLedger.objects.filter(user__is_superuser=False, created_at__gte=s, created_at__lt=e)
    converted = -(coins.filter(kind='convert').aggregate(t=Sum('amount'))['t'] or 0)
    paid = WithdrawalRequest.objects.filter(status='paid', paid_at__gte=s, paid_at__lt=e)
    prizes = Result.objects.filter(status='announced', date__gte=start, date__lt=end)
    refs = Referral.objects.filter(created_at__gte=s, created_at__lt=e)
    return {
        'active_users': active,
        'new_users': _users().filter(date_joined__gte=s, date_joined__lt=e).count(),
        'picks': PickedNumber.objects.filter(user__is_superuser=False, submitted_at__gte=s, submitted_at__lt=e).count(),
        'ads': ads,
        'ads_per_active': round(ads / active, 1) if active else 0,
        'game_plays': GameSession.objects.filter(user__is_superuser=False, status='finished', started_at__gte=s, started_at__lt=e).count(),
        'coins_earned': coins.filter(amount__gt=0).aggregate(t=Sum('amount'))['t'] or 0,
        'coins_converted': converted,
        'coins_converted_rupees': float(settings.GAME_RUPEES_PER_BLOCK * converted / settings.GAME_COINS_PER_BLOCK),
        'payouts_paid': float(paid.aggregate(t=Sum('amount'))['t'] or Decimal('0')),
        'payouts_count': paid.count(),
        'prizes_paid': float(prizes.aggregate(t=Sum('total_distributed'))['t'] or Decimal('0')),
        'prize_pool': float(prizes.aggregate(t=Sum('prize_pool'))['t'] or Decimal('0')),
        'referral_signups': refs.count(),
        'referral_activated': refs.filter(activity_reward_paid=True).count(),
    }


def _delta(cur, prev):
    out = {}
    for k, v in cur.items():
        p = prev.get(k) or 0
        if not p:
            out[k] = 0 if not v else None  # 0 -> 0 is "no change"; 0 -> something is "new"
        else:
            out[k] = round((float(v) - float(p)) / float(p) * 100, 1)
    return out


def _series(start, end):
    days = [start + timedelta(days=i) for i in range((end - start).days)]
    s, e = _aware(start), _aware(end)
    rows = defaultdict(lambda: Counter())

    def fill(name, qs, field):
        for r in qs.annotate(d=TruncDate(field)).values('d').annotate(n=Count('*')):
            rows[r['d']][name] = r['n']

    for r in (AppVisit.objects.filter(user__is_superuser=False, date__gte=start, date__lt=end)
              .values('date').annotate(n=Count('user', distinct=True))):
        rows[r['date']]['active'] = r['n']
    fill('signups', _users().filter(date_joined__gte=s, date_joined__lt=e), 'date_joined')
    fill('picks', PickedNumber.objects.filter(user__is_superuser=False, submitted_at__gte=s, submitted_at__lt=e), 'submitted_at')
    fill('ads', AdWatch.objects.filter(user__is_superuser=False, is_completed=True, watched_at__gte=s, watched_at__lt=e), 'watched_at')
    fill('plays', GameSession.objects.filter(user__is_superuser=False, status='finished', started_at__gte=s, started_at__lt=e), 'started_at')
    for r in (WithdrawalRequest.objects.filter(status='paid', paid_at__gte=s, paid_at__lt=e)
              .annotate(d=TruncDate('paid_at')).values('d').annotate(t=Sum('amount'))):
        rows[r['d']]['payouts'] = float(r['t'] or 0)
    keys = ('active', 'signups', 'picks', 'ads', 'plays', 'payouts')
    return [{'date': d.isoformat(), **{k: rows[d].get(k, 0) for k in keys}} for d in days]


def _retention(start, end, today):
    """Of users who joined in the range, % who opened the app again 1 / 7 days later."""
    cohort = list(_users().filter(date_joined__gte=_aware(start), date_joined__lt=_aware(end)).values_list('pk', 'date_joined'))
    if not cohort:
        return {'cohort': 0, 'd1': None, 'd7': None, 'd1_base': 0, 'd7_base': 0}
    visits = defaultdict(set)
    for uid, d in AppVisit.objects.filter(user_id__in=[c[0] for c in cohort]).values_list('user_id', 'date'):
        visits[uid].add(d)
    out = {'cohort': len(cohort)}
    for n in (1, 7):
        base = hits = 0
        for uid, joined in cohort:
            jd = timezone.localtime(joined).date()
            if jd + timedelta(days=n) > today:
                continue  # not old enough to measure yet
            base += 1
            hits += any(jd + timedelta(days=1) <= d <= jd + timedelta(days=n) for d in visits[uid]) if n == 7 else (jd + timedelta(days=1) in visits[uid])
        out[f'd{n}'] = round(hits / base * 100, 1) if base else None
        out[f'd{n}_base'] = base
    return out


def _funnel(start, end):
    ids = list(_users().filter(date_joined__gte=_aware(start), date_joined__lt=_aware(end)).values_list('pk', flat=True))
    steps = [('Signed up', len(ids))]
    steps.append(('Watched an ad', AdWatch.objects.filter(user_id__in=ids, is_completed=True).values('user').distinct().count()))
    steps.append(('Picked a number', PickedNumber.objects.filter(user_id__in=ids).values('user').distinct().count()))
    steps.append(('Played a game', GameSession.objects.filter(user_id__in=ids).values('user').distinct().count()))
    steps.append(('Asked for a payout', WithdrawalRequest.objects.filter(user_id__in=ids).values('user').distinct().count()))
    return [{'step': s, 'users': n} for s, n in steps]


def _hours(start, end):
    s, e = _aware(start), _aware(end)
    c = Counter()
    for qs, f in ((PickedNumber.objects.filter(user__is_superuser=False, submitted_at__gte=s, submitted_at__lt=e), 'submitted_at'),
                  (AdWatch.objects.filter(user__is_superuser=False, watched_at__gte=s, watched_at__lt=e), 'watched_at'),
                  (GameSession.objects.filter(user__is_superuser=False, started_at__gte=s, started_at__lt=e), 'started_at')):
        for r in qs.annotate(h=ExtractHour(f, tzinfo=timezone.get_current_timezone())).values('h').annotate(n=Count('*')):
            c[r['h']] += r['n']
    return [c.get(h, 0) for h in range(24)]


def _games(start, end):
    from .games import GAMES
    qs = (GameSession.objects.filter(user__is_superuser=False, status='finished', started_at__gte=_aware(start), started_at__lt=_aware(end))
          .values('game').annotate(plays=Count('*'), players=Count('user', distinct=True), avg=Avg('duration'), coins=Sum('coins_awarded'))
          .order_by('-plays'))
    return [{'game': r['game'], 'name': GAMES.get(r['game'], {}).get('name', r['game']), 'plays': r['plays'],
             'players': r['players'], 'avg_seconds': round(r['avg'] or 0), 'coins': r['coins'] or 0} for r in qs]


@api_view(['GET'])
@permission_classes(ADMIN)
def admin_analytics(request):
    try:
        days = int(request.GET.get('days') or 7)
    except ValueError:
        days = 7
    days = days if days in RANGES else 7
    keep = conf('DATA_RETENTION_DAYS') if conf('DATA_RETENTION_ENABLED') else 365
    capped = days > keep
    days = min(days, keep)
    today = timezone.localdate()
    end = today + timedelta(days=1)
    start = end - timedelta(days=days)
    prev_start = start - timedelta(days=days)

    cur, prev = _period(start, end), _period(prev_start, start)
    month_active = AppVisit.objects.filter(user__is_superuser=False, date__gt=today - timedelta(days=30)).values('user').distinct().count()
    today_active = AppVisit.objects.filter(user__is_superuser=False, date=today).values('user').distinct().count()
    week_active = AppVisit.objects.filter(user__is_superuser=False, date__gt=today - timedelta(days=7)).values('user').distinct().count()
    return Response({
        'success': True,
        'days': days,
        'capped_to_retention': capped,
        'range': {'from': start.isoformat(), 'to': today.isoformat()},
        'audience': {
            'total_users': _users().count(),
            'dau': today_active, 'wau': week_active, 'mau': month_active,
            'stickiness': round(today_active / month_active * 100, 1) if month_active else 0,
        },
        'kpis': cur,
        'previous': prev,
        'change': _delta(cur, prev),
        'series': _series(start, end),
        'retention': _retention(start, end, today),
        'funnel': _funnel(start, end),
        'hours': _hours(start, end),
        'games': _games(start, end),
    })
