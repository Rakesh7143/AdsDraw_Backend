"""
Admin: user activity timeline, data clearing (with financial records protected),
platform cleanup and the draw status card.
"""
import logging
from datetime import datetime, time, timedelta

from django.contrib.auth import get_user_model
from django.db import transaction
from django.db.models import Count, DateTimeField, Exists, F, IntegerField, OuterRef, Q, Subquery, Sum, Value
from django.db.models.functions import Coalesce, TruncDate
from django.utils import timezone
from rest_framework.decorators import api_view, permission_classes
from rest_framework.response import Response
from rest_framework_simplejwt.token_blacklist.models import OutstandingToken

from .admin_users import ADMIN
from .draw_service import draw_status, maybe_auto_announce
from .security import audit
from .models import (
    OTP, AdWatch, AppVisit, CoinLedger, DailySpin, DeviceFingerprint, ExtraPickChance, GameSession, LoginEvent,
    PickedNumber, Referral, RegistrationOTP, Winner, WinnerAnnouncementSeen, WithdrawalRequest,
)

logger = logging.getLogger(__name__)
User = get_user_model()

ACTIVITY_TYPES = ('pick', 'win', 'ad', 'game', 'spin', 'payout', 'referral', 'login', 'visit', 'joined')
SPIN_LABEL = {'none': 'No reward', 'one_chance': '+1 extra pick', 'two_chances': '+2 extra picks', 'fifty_rupees': '₹50'}
MAX_RANGE_DAYS = 366
DIRECTORY_PAGE = 30


def _aware(d, t=time(12, 0)):
    """DateFields have no time: place them at noon local so they sort sensibly."""
    return timezone.make_aware(datetime.combine(d, t), timezone.get_current_timezone())


def _who(u):
    full = ' '.join(x for x in (u.first_name, u.last_name) if x).strip()  # names may be NULL
    return {'id': u.id, 'username': u.username, 'name': full or u.username}


def _game_name(slug):
    from .games import GAMES
    return GAMES.get(slug, {}).get('name') or (slug or 'a game').replace('-', ' ').title()


def _duration(sec):
    sec = int(sec or 0)
    if sec < 60:
        return f'{sec}s'
    m, s = divmod(sec, 60)
    if m < 60:
        return f'{m}m {s}s' if s else f'{m}m'
    h, m = divmod(m, 60)
    return f'{h}h {m}m'


# ── event sources ────────────────────────────────────────
# Each source: (activity type, queryset factory(user), timestamp field, row -> event dict).
# The factory scopes to one user (or everyone when user is None).
def _ev(type_, at, user, title, detail='', amount=None, tone='default', icon='ellipse', **extra):
    return {'type': type_, 'at': at, 'user': _who(user), 'title': title, 'detail': detail,
            'amount': amount, 'tone': tone, 'icon': icon, **extra}


def _by_user(model, field='user', related=('user',)):
    def qs(user):
        q = model.objects.select_related(*related)
        # platform-wide views leave admin accounts out
        return q.filter(**{field: user}) if user else q.exclude(**{f'{field}__is_superuser': True})
    return qs


def _referrals(user):
    q = Referral.objects.select_related('referrer', 'referred_user')
    return q.filter(Q(referrer=user) | Q(referred_user=user)) if user else q.exclude(referrer__is_superuser=True)


def _users(user):
    return User.objects.filter(pk=user.pk) if user else User.objects.filter(is_superuser=False)


SOURCES = [
    ('pick', _by_user(PickedNumber), 'submitted_at', lambda p: _ev(
        'pick', p.submitted_at, p.user, f'Picked #{p.picked_number}', f'For the {p.watch_date.strftime("%d %b")} draw',
        tone='primary', icon='locate')),
    ('win', _by_user(Winner, related=('user', 'result')), 'created_at', lambda w: _ev(
        'win', w.created_at, w.user, f'Won with #{w.winning_number}', 'Prize credited' if w.credited else 'Prize pending',
        amount=float(w.prize_amount), tone='success', icon='trophy')),
    ('ad', _by_user(AdWatch), 'watched_at', lambda a: _ev(
        'ad', a.watched_at, a.user, 'Watched an ad' if a.is_completed else 'Started an ad (not finished)',
        f'{a.ad_duration}s' if a.ad_duration else '', tone='warning' if a.is_completed else 'default', icon='play-circle')),
    ('game', _by_user(GameSession), 'started_at', lambda g: _ev(
        'game', g.started_at, g.user, f'Played {_game_name(g.game)}',
        ' · '.join(x for x in (f'Stage {g.stage}', f'score {g.score}', _duration(g.duration) if g.duration else '',
                               'goal met' if g.goal_met else '', g.status if g.status != 'finished' else '') if x),
        tone='info', icon='game-controller', coins=g.coins_awarded or 0)),
    ('spin', _by_user(DailySpin), 'created_at', lambda sp: _ev(
        'spin', sp.created_at, sp.user, 'Spun the wheel', SPIN_LABEL.get(sp.reward, sp.reward), tone='gold', icon='aperture')),
    ('payout', _by_user(WithdrawalRequest), 'created_at', lambda wr: _ev(
        'payout', wr.created_at, wr.user, 'Requested a withdrawal', wr.status.capitalize(), amount=float(wr.amount),
        tone={'paid': 'success', 'rejected': 'danger', 'approved': 'info'}.get(wr.status, 'warning'), icon='card')),
    ('payout', lambda u: _by_user(WithdrawalRequest)(u).filter(paid_at__isnull=False), 'paid_at', lambda wr: _ev(
        'payout', wr.paid_at, wr.user, 'Withdrawal paid', 'Proof uploaded', amount=float(wr.amount),
        tone='success', icon='checkmark-done')),
    ('referral', _referrals, 'created_at', lambda r: _ev(
        'referral', r.created_at, r.referrer, f'Invited {r.referred_user.username}',
        'Bonus earned' if r.activity_reward_paid else f'{r.active_days} active days', tone='danger', icon='people')),
    ('login', _by_user(LoginEvent), 'created_at', lambda e: _ev(
        'login', e.created_at, e.user, 'Signed in with Google' if e.method == 'google' else 'Signed in',
        ' · '.join(x for x in (e.device[:60], e.ip or '') if x), tone='primary', icon='log-in')),
    ('visit', _by_user(AppVisit), 'first_seen', lambda v: _ev(
        'visit', v.first_seen, v.user, 'Opened the app',
        f'{v.opens} open{"s" if v.opens != 1 else ""} · last seen {timezone.localtime(v.last_seen).strftime("%I:%M %p").lstrip("0")}',
        tone='default', icon='phone-portrait')),
    ('joined', _users, 'date_joined', lambda u: _ev(
        'joined', u.date_joined, u, 'Joined Roz Pick', f'via code {u.refferred_by}' if u.refferred_by else 'Direct sign-up',
        tone='default', icon='person-add')),
]


def _window(qs, field, since=None, until=None, before=None):
    if since:
        qs = qs.filter(**{f'{field}__gte': since})
    upper = min([x for x in (until, before) if x], default=None)
    if upper:
        qs = qs.filter(**{f'{field}__lt': upper})
    return qs


def build_activity(user=None, types=None, since=None, limit=60, before=None, until=None):
    """Merge events from several tables into one newest-first timeline."""
    types = set(types or ACTIVITY_TYPES)
    per = limit + 1
    events = []
    for type_, factory, field, to_event in SOURCES:
        if type_ not in types:
            continue
        qs = _window(factory(user), field, since, until, before)
        events.extend(to_event(row) for row in qs.order_by(f'-{field}')[:per])

    events.sort(key=lambda e: e['at'], reverse=True)
    page = events[:limit]
    has_more = len(events) > limit
    for e in page:
        e['at'] = e['at'].isoformat()
    return page, has_more


def type_counts(user=None, since=None, until=None):
    counts = {t: 0 for t in ACTIVITY_TYPES}
    for type_, factory, field, _ in SOURCES:
        counts[type_] += _window(factory(user), field, since, until).count()
    return counts


def daily_series(user, since, until):
    """Events per local day for one user between since and until (both aware datetimes)."""
    per_day = {}
    for type_, factory, field, _ in SOURCES:
        if type_ in ('joined',):
            continue
        rows = (_window(factory(user), field, since, until).annotate(d=TruncDate(field)).order_by()
                .values('d').annotate(n=Count('*')))
        for r in rows:
            if r['d']:
                per_day[r['d']] = per_day.get(r['d'], 0) + r['n']
    out, d = [], timezone.localtime(since).date()
    last = timezone.localtime(until - timedelta(microseconds=1)).date()
    while d <= last:
        out.append({'date': d.isoformat(), 'count': per_day.get(d, 0)})
        d += timedelta(days=1)
    return out


def _range_from_request(request):
    """
    Returns (since, until, error). Accepts ?from=YYYY-MM-DD&to=YYYY-MM-DD (inclusive local days)
    or the older ?days=N. Missing values mean open-ended.
    """
    f, t = request.GET.get('from'), request.GET.get('to')
    try:
        d_from = datetime.strptime(f, '%Y-%m-%d').date() if f else None
        d_to = datetime.strptime(t, '%Y-%m-%d').date() if t else None
    except ValueError:
        return None, None, 'Invalid date. Use YYYY-MM-DD.'
    if d_from and d_to and d_from > d_to:
        return None, None, '"From" date must be on or before the "To" date.'
    since = _aware(d_from, time.min) if d_from else None
    until = _aware(d_to + timedelta(days=1), time.min) if d_to else None
    days = request.GET.get('days')
    if not since and days and days.isdigit() and int(days) > 0:
        since = timezone.now() - timedelta(days=int(days))
    return since, until, None


def _range_summary(user, since, until):
    w = lambda qs, field: _window(qs, field, since, until)  # noqa: E731
    wins = w(Winner.objects.filter(user=user), 'created_at')
    games = w(GameSession.objects.filter(user=user, status='finished'), 'started_at')
    visits = w(AppVisit.objects.filter(user=user), 'first_seen')
    coins = w(CoinLedger.objects.filter(user=user, amount__gt=0), 'created_at')
    return {
        'picks': w(PickedNumber.objects.filter(user=user), 'submitted_at').count(),
        'wins': wins.count(),
        'won_amount': float(wins.aggregate(t=Sum('prize_amount'))['t'] or 0),
        'ads': w(AdWatch.objects.filter(user=user, is_completed=True), 'watched_at').count(),
        'games': games.count(),
        'games_started': w(GameSession.objects.filter(user=user), 'started_at').count(),
        'game_seconds': games.aggregate(t=Sum('duration'))['t'] or 0,
        'coins': coins.aggregate(t=Sum('amount'))['t'] or 0,
        'logins': w(LoginEvent.objects.filter(user=user), 'created_at').count(),
        'active_days': visits.values('date').distinct().count(),
        'app_opens': visits.aggregate(t=Sum('opens'))['t'] or 0,
        'withdrawn': float(w(WithdrawalRequest.objects.filter(user=user, status='paid'), 'created_at')
                           .aggregate(t=Sum('amount'))['t'] or 0),
    }


def _presence(user, request):
    from .presence import ACTIVE_WINDOW
    now = timezone.now()
    last_visit = AppVisit.objects.filter(user=user).order_by('-last_seen').first()
    online = bool(last_visit and last_visit.left_at is None and last_visit.last_seen >= now - ACTIVE_WINDOW)
    last_seen = max([x for x in (last_visit.last_seen if last_visit else None, user.last_login) if x], default=None)
    return {
        **_who(user),
        'email': user.email or '',
        'phone_number': user.phone_number or '',
        'profile_pic': request.build_absolute_uri(user.profile_pic.url) if user.profile_pic else None,
        'is_active': user.is_active,
        'is_staff': user.is_staff or user.is_superuser,
        'date_joined': user.date_joined.isoformat(),
        'online': online,
        'last_seen': last_seen.isoformat() if last_seen else None,
        'device': last_visit.device if last_visit else '',
    }


@api_view(['GET'])
@permission_classes(ADMIN)
def admin_activity(request):
    """
    GET /api/admin/activity/?user_id=&type=pick,ad&from=YYYY-MM-DD&to=YYYY-MM-DD&days=7&before=<iso>&limit=60
    With user_id the response also carries the user's profile, range KPIs and a daily series.
    """
    user = None
    if request.GET.get('user_id'):
        user = User.objects.filter(pk=request.GET['user_id']).first()
        if not user:
            return Response({'error': 'User not found'}, status=404)
    types = [t for t in (request.GET.get('type') or '').split(',') if t in ACTIVITY_TYPES] or None
    since, until, err = _range_from_request(request)
    if err:
        return Response({'error': err}, status=400)
    before = None
    if request.GET.get('before'):
        try:
            before = datetime.fromisoformat(request.GET['before'])
        except ValueError:
            return Response({'error': 'Invalid "before" timestamp'}, status=400)
    try:
        limit = max(10, min(int(request.GET.get('limit') or 60), 200))
    except ValueError:
        limit = 60

    items, has_more = build_activity(user, types, since, limit, before, until)
    payload = {'success': True, 'items': items, 'has_more': has_more,
               'next_before': items[-1]['at'] if has_more and items else None, 'summary': None}

    # first page only: counts / KPIs don't change while paging
    if not before:
        payload['type_counts'] = type_counts(user, since, until)
    if user:
        today = timezone.localdate()
        payload['summary'] = {
            'picks': PickedNumber.objects.filter(user=user).count(),
            'wins': Winner.objects.filter(user=user).count(),
            'ads': AdWatch.objects.filter(user=user, is_completed=True).count(),
            'ads_today': AdWatch.objects.filter(user=user, watch_date=today, is_completed=True).count(),
            'spins': DailySpin.objects.filter(user=user).count(),
            'payouts': WithdrawalRequest.objects.filter(user=user).count(),
            'active_days_30': PickedNumber.objects.filter(user=user, watch_date__gte=today - timedelta(days=30)).values('watch_date').distinct().count(),
        }
        if not before and request.GET.get('detail') == '1':
            s = since or _aware(timezone.localtime(user.date_joined).date(), time.min)
            u = until or _aware(today + timedelta(days=1), time.min)
            s = max(s, u - timedelta(days=MAX_RANGE_DAYS))
            payload['user'] = _presence(user, request)
            payload['range_summary'] = _range_summary(user, since, until)
            payload['series'] = daily_series(user, s, u)
    return Response(payload)


@api_view(['GET'])
@permission_classes(ADMIN)
def admin_activity_users(request):
    """
    GET /api/admin/activity/users/?search=&from=&to=&sort=recent|active|name|newest&show=all|active|idle|online&page=1
    One row per user with how much they did in the date range and when they were last seen.
    """
    from .presence import ACTIVE_WINDOW

    since, until, err = _range_from_request(request)
    if err:
        return Response({'error': err}, status=400)
    now = timezone.now()

    def counted(model, field, **extra):
        qs = _window(model.objects.filter(user=OuterRef('pk'), **extra), field, since, until)
        sub = qs.order_by().values('user').annotate(c=Count('*')).values('c')[:1]
        return Coalesce(Subquery(sub, output_field=IntegerField()), Value(0))

    last_seen_sub = AppVisit.objects.filter(user=OuterRef('pk')).order_by('-last_seen').values('last_seen')[:1]
    qs = User.objects.filter(is_superuser=False).annotate(
        n_picks=counted(PickedNumber, 'submitted_at'),
        n_ads=counted(AdWatch, 'watched_at', is_completed=True),
        n_games=counted(GameSession, 'started_at', status='finished'),
        n_wins=counted(Winner, 'created_at'),
        n_logins=counted(LoginEvent, 'created_at'),
        n_days=counted(AppVisit, 'first_seen'),
        seen=Subquery(last_seen_sub, output_field=DateTimeField()),
        is_online=Exists(AppVisit.objects.filter(user=OuterRef('pk'), left_at__isnull=True,
                                                 last_seen__gte=now - ACTIVE_WINDOW)),
    ).annotate(
        n_total=F('n_picks') + F('n_ads') + F('n_games') + F('n_wins') + F('n_logins'),
        last_active=Coalesce('seen', 'last_login'),
    )

    q = (request.GET.get('search') or '').strip()
    if q:
        qs = qs.filter(Q(username__icontains=q) | Q(first_name__icontains=q) | Q(last_name__icontains=q)
                       | Q(email__icontains=q) | Q(phone_number__icontains=q) | Q(referral_id__iexact=q))

    totals = {'users': qs.count(), 'active': qs.filter(n_total__gt=0).count(), 'online': qs.filter(is_online=True).count()}

    show = request.GET.get('show') or 'all'
    if show == 'active':
        qs = qs.filter(n_total__gt=0)
    elif show == 'idle':
        qs = qs.filter(n_total=0)
    elif show == 'online':
        qs = qs.filter(is_online=True)

    order = {
        'active': ('-n_total', F('last_active').desc(nulls_last=True)),
        'name': ('username',),
        'newest': ('-date_joined',),
    }.get(request.GET.get('sort'), ('-is_online', F('last_active').desc(nulls_last=True), '-date_joined'))
    qs = qs.order_by(*order)

    try:
        page = max(1, int(request.GET.get('page') or 1))
    except ValueError:
        page = 1
    start = (page - 1) * DIRECTORY_PAGE
    rows = list(qs[start:start + DIRECTORY_PAGE + 1])
    return Response({
        'success': True,
        'totals': totals,
        'has_more': len(rows) > DIRECTORY_PAGE,
        'users': [{
            **_who(u),
            'profile_pic': request.build_absolute_uri(u.profile_pic.url) if u.profile_pic else None,
            'is_active': u.is_active,
            'is_staff': u.is_staff or u.is_superuser,
            'online': u.is_online,
            'last_active': u.last_active.isoformat() if u.last_active else None,
            'date_joined': u.date_joined.isoformat(),
            'counts': {'picks': u.n_picks, 'ads': u.n_ads, 'games': u.n_games, 'wins': u.n_wins,
                       'logins': u.n_logins, 'days': u.n_days, 'total': u.n_total},
        } for u in rows[:DIRECTORY_PAGE]],
    })


# ── clear a user's data ──────────────────────────────────
def _clearable(user):
    today = timezone.localdate()
    return {
        'ad_watches': ('Ad watch history', AdWatch.objects.filter(user=user)),
        'spins': ('Spin history', DailySpin.objects.filter(user=user)),
        'extra_chances': ('Extra pick chances', ExtraPickChance.objects.filter(user=user)),
        'popups_seen': ('Seen winner popups', WinnerAnnouncementSeen.objects.filter(user=user)),
        # Only past, non-winning picks: today's picks are part of an unsettled draw and
        # winning picks back a prize that was paid.
        'old_picks': ('Old non-winning picks', PickedNumber.objects.filter(user=user, is_winner=False, watch_date__lt=today)),
        'devices': ('Device links', DeviceFingerprint.objects.filter(user=user)),
    }


PROTECTED_NOTE = 'Wallet balance, withdrawals, prizes, referral rewards and today’s picks are never deleted.'


@api_view(['GET', 'POST'])
@permission_classes(ADMIN)
def admin_clear_user_data(request, user_id):
    """
    GET  -> what can be cleared and how many rows each category has.
    POST {types: [...], confirm: "<username>"} -> deletes the selected categories.
    """
    user = User.objects.filter(pk=user_id).first()
    if not user:
        return Response({'error': 'User not found'}, status=404)
    options = _clearable(user)

    if request.method == 'GET':
        return Response({
            'success': True,
            'username': user.username,
            'categories': [{'key': k, 'label': lbl, 'count': qs.count()} for k, (lbl, qs) in options.items()]
            + [{'key': 'photo', 'label': 'Profile photo', 'count': 1 if user.profile_pic else 0}],
            'protected': PROTECTED_NOTE,
        })

    types = request.data.get('types') or []
    if isinstance(types, str):
        types = [t for t in types.split(',') if t]
    unknown = [t for t in types if t not in options and t != 'photo']
    if not types or unknown:
        return Response({'error': 'Choose what to clear.' if not types else f'Unknown categories: {", ".join(unknown)}'}, status=400)
    if (request.data.get('confirm') or '').strip() != user.username:
        return Response({'error': 'Type the username exactly to confirm.'}, status=400)
    if user.is_superuser and user.pk != request.user.pk:
        return Response({'error': 'Another admin’s data cannot be cleared.'}, status=403)

    deleted = {}
    with transaction.atomic():
        for t in types:
            if t == 'photo':
                if user.profile_pic:
                    user.profile_pic.delete(save=True)
                    deleted['photo'] = 1
                continue
            count, _ = options[t][1].delete()
            deleted[t] = count
    logger.info('Admin %s cleared %s for %s', request.user.username, deleted, user.username)
    audit(request, 'user.clear_data', user, f'Cleared data for {user.username}', deleted=deleted)
    return Response({'success': True, 'deleted': deleted, 'protected': PROTECTED_NOTE})


# ── platform cleanup ─────────────────────────────────────
@api_view(['GET', 'POST'])
@permission_classes(ADMIN)
def admin_cleanup(request):
    """
    GET  ?days=30 -> preview counts.
    POST {days, types: ['otps','ad_logs','expired_tokens']} -> delete old technical data.
    """
    try:
        days = int(request.data.get('days') if request.method == 'POST' else request.GET.get('days', 30))
    except (TypeError, ValueError):
        return Response({'error': 'days must be a number'}, status=400)
    days = max(7, days)  # never purge the last week
    cutoff = timezone.now() - timedelta(days=days)
    sets = {
        'otps': ('Used / expired login & signup codes',
                 [OTP.objects.filter(created_at__lt=cutoff), RegistrationOTP.objects.filter(created_at__lt=cutoff)]),
        'ad_logs': ('Ad watch logs', [AdWatch.objects.filter(watched_at__lt=cutoff)]),
        'expired_tokens': ('Expired login sessions', [OutstandingToken.objects.filter(expires_at__lt=timezone.now())]),
    }
    if request.method == 'GET':
        return Response({'success': True, 'days': days, 'categories': [
            {'key': k, 'label': lbl, 'count': sum(q.count() for q in qs)} for k, (lbl, qs) in sets.items()]})

    types = [t for t in (request.data.get('types') or []) if t in sets]
    if not types:
        return Response({'error': 'Choose what to clean up.'}, status=400)
    deleted = {}
    with transaction.atomic():
        for t in types:
            deleted[t] = sum(q.delete()[0] for q in sets[t][1])
    logger.info('Admin %s cleanup (> %s days): %s', request.user.username, days, deleted)
    audit(request, 'system.cleanup', summary=f'Cleanup older than {days} days', deleted=deleted)
    return Response({'success': True, 'deleted': deleted, 'days': days})


# ── draw status ──────────────────────────────────────────
@api_view(['GET'])
@permission_classes(ADMIN)
def admin_draw_status(request):
    from .retention import maybe_run_retention
    maybe_auto_announce()
    maybe_run_retention()
    return Response({'success': True, **draw_status()})


# ── daily results (what users see, with real vs generated labelled) ──
@api_view(['GET'])
@permission_classes(ADMIN)
def admin_daily_results(request):
    """
    GET /api/admin/results/?date=YYYY-MM-DD
    Same winners list the user app shows for that date, but each entry is labelled
    'real' (a player, prize credited to their wallet) or 'generated' (FakeWinner row,
    no person, nothing paid). Also returns recent announced dates for navigation.
    """
    from .models import FakeWinner, Result

    date_str = request.GET.get('date')
    try:
        day = datetime.strptime(date_str, '%Y-%m-%d').date() if date_str else timezone.localdate()
    except ValueError:
        return Response({'error': 'Invalid date. Use YYYY-MM-DD.'}, status=400)

    recent = list(
        Result.objects.filter(status='announced').order_by('-date').values_list('date', flat=True)[:30]
    )
    result = Result.objects.filter(date=day).first()
    base = {
        'success': True,
        'date': day.isoformat(),
        'recent_dates': [d.isoformat() for d in recent],
        'status': result.status if result else 'none',
    }
    if not result or result.status != 'announced':
        return Response({**base, 'winning_number': result.winning_number if result else None,
                         'prize_pool': float(result.prize_pool) if result else None,
                         'winners': [], 'totals': None})

    winners = []
    real_total = 0.0
    for w in Winner.objects.filter(result=result).select_related('user').order_by('-prize_amount', 'created_at'):
        real_total += float(w.prize_amount)
        winners.append({
            'key': f'real_{w.id}', 'kind': 'real', 'user_id': w.user_id,
            'name': w.user.get_full_name() or w.user.username, 'username': w.user.username,
            'prize_amount': float(w.prize_amount), 'credited': w.credited,
            'credited_at': w.credited_at.isoformat() if w.credited_at else None,
        })
    generated_total = 0.0
    for f in FakeWinner.objects.filter(result=result).order_by('rank'):
        generated_total += float(f.prize_amount)
        winners.append({
            'key': f'gen_{f.id}', 'kind': 'generated', 'user_id': None, 'name': f.name, 'username': None,
            'prize_amount': float(f.prize_amount), 'credited': False, 'rank': f.rank,
        })

    pool = float(result.prize_pool)
    return Response({
        **base,
        'winning_number': result.winning_number,
        'prize_pool': pool,
        'announced_by': result.announced_by or 'admin',
        'announced_at': result.announced_at.isoformat() if result.announced_at else None,
        'number_source': result.source,
        'winners': winners,
        'totals': {
            'shown_to_users': round(real_total + generated_total, 2),
            'real_winners': sum(1 for w in winners if w['kind'] == 'real'),
            'generated_winners': sum(1 for w in winners if w['kind'] == 'generated'),
            'paid_to_players': round(real_total, 2),
            'generated_amount': round(generated_total, 2),
            'paid_share_of_pool': round(real_total / pool * 100, 1) if pool else 0,
        },
    })


# ── runtime settings ─────────────────────────────────────
@api_view(['GET', 'PUT'])
@permission_classes(ADMIN)
def admin_settings(request):
    """GET grouped settings · PUT {changes: {KEY: value}} (validated, audited)."""
    from .ad_ssv import ssv_status
    from .security import audit, crowdsec_status, save_settings, settings_payload
    if request.method == 'PUT':
        changes = request.data.get('changes') or {}
        if not isinstance(changes, dict) or not changes:
            return Response({'error': 'Nothing to save.'}, status=400)
        try:
            diff = save_settings(changes, by=request.user.username)
        except ValueError as e:
            errs = e.args[0] if e.args and isinstance(e.args[0], dict) else {'_': str(e)}
            return Response({'error': 'Please fix the highlighted settings.', 'errors': errs}, status=400)
        if diff:
            audit(request, 'settings.update', summary=', '.join(f'{k}: {o} → {n}' for k, (o, n) in diff.items()),
                  changes={k: {'from': o, 'to': n} for k, (o, n) in diff.items()})
        return Response({'success': True, 'changed': list(diff), 'settings': settings_payload()})
    return Response({'success': True, 'settings': settings_payload(), 'crowdsec': crowdsec_status(), 'ad_ssv': ssv_status()})


# ── audit log ────────────────────────────────────────────
@api_view(['GET'])
@permission_classes(ADMIN)
def admin_audit_log(request):
    """GET ?search=&action=prefix&days=&before=<id>"""
    from django.db.models import Q
    from .models import AdminAuditLog
    qs = AdminAuditLog.objects.all()
    if request.GET.get('action'):
        qs = qs.filter(action__startswith=request.GET['action'])
    if request.GET.get('search'):
        q = request.GET['search'].strip()
        qs = qs.filter(Q(admin_username__icontains=q) | Q(summary__icontains=q) | Q(target_id=q) | Q(action__icontains=q))
    days = request.GET.get('days')
    if days and days.isdigit():
        qs = qs.filter(created_at__gte=timezone.now() - timedelta(days=int(days)))
    if request.GET.get('before', '').isdigit():
        qs = qs.filter(pk__lt=int(request.GET['before']))
    rows = list(qs[:51])
    return Response({'success': True, 'has_more': len(rows) > 50, 'items': [{
        'id': r.id, 'at': r.created_at.isoformat(), 'admin': r.admin_username, 'action': r.action,
        'target_type': r.target_type, 'target_id': r.target_id, 'summary': r.summary, 'details': r.details, 'ip': r.ip,
    } for r in rows[:50]]})


@api_view(['POST'])
@permission_classes(ADMIN)
def admin_audit_log_clear(request):
    """
    POST {confirm: "CLEAR", older_than_days?: N}
    Deletes audit entries (all, or only those older than N days). The clear itself is then
    recorded as the first entry of the new log, so there is always a trace of who cleared it.
    """
    from .models import AdminAuditLog
    if (request.data.get('confirm') or '').strip().upper() != 'CLEAR':
        return Response({'error': 'Type CLEAR to confirm.'}, status=400)
    days = request.data.get('older_than_days')
    qs = AdminAuditLog.objects.all()
    if days not in (None, '', 0, '0'):
        try:
            days = int(days)
            if days < 1:
                raise ValueError
        except (TypeError, ValueError):
            return Response({'error': 'older_than_days must be a whole number of days.'}, status=400)
        qs = qs.filter(created_at__lt=timezone.now() - timedelta(days=days))
        scope = f'older than {days} days'
    else:
        days, scope = None, 'all entries'
    deleted, _ = qs.delete()
    audit(request, 'audit.clear', summary=f'Cleared the audit log ({scope}): {deleted} entr{"y" if deleted == 1 else "ies"} removed',
          deleted=deleted, older_than_days=days)
    return Response({'success': True, 'deleted': deleted, 'message': f'Removed {deleted} entr{"y" if deleted == 1 else "ies"}.'})


# ── reset all settings to defaults ───────────────────────
@api_view(['GET', 'POST'])
@permission_classes(ADMIN)
def admin_settings_reset(request):
    """
    GET  -> settings that differ from their defaults (what a reset would change).
    POST {confirm: "RESET", keys?: [...]} -> remove admin overrides (all, or only `keys`). Audited.
    """
    from .security import customized_settings, reset_settings, settings_payload
    if request.method == 'GET':
        return Response({'success': True, 'customized': customized_settings()})
    if (request.data.get('confirm') or '').strip().upper() != 'RESET':
        return Response({'error': 'Type RESET to confirm.'}, status=400)
    keys = request.data.get('keys') or None
    diff = reset_settings(by=request.user.username, keys=keys)
    audit(request, 'settings.reset', summary=f'Reset {len(diff)} setting(s) to defaults' if diff else 'Reset settings (nothing changed)',
          changes={k: {'from': o, 'to': n} for k, (o, n) in diff.items()})
    return Response({'success': True, 'reset': list(diff), 'settings': settings_payload()})


# ── storage: automatic clean-up of old history ───────────
@api_view(['GET', 'POST'])
@permission_classes(ADMIN)
def admin_retention(request):
    """
    GET  ?days=N -> preview counts per category (N defaults to the saved setting), protected list, recent runs.
    POST -> run the clean-up now with the saved settings.
    """
    from .models import RetentionRun
    from .retention import PROTECTED, next_run_at, preview, run_retention
    from .security import conf

    if request.method == 'POST':
        run = run_retention('manual', by=request.user.username)
        audit(request, 'system.retention', summary=f'Cleaned up history older than {run.days} days', deleted=run.deleted)
        if run.status != 'done':
            return Response({'error': f'Clean-up failed: {run.error}', 'deleted': run.deleted}, status=500)
        return Response({'success': True, 'deleted': run.deleted, 'total': sum(run.deleted.values())})

    try:
        days = max(7, min(365, int(request.GET.get('days') or conf('DATA_RETENTION_DAYS'))))
    except ValueError:
        days = conf('DATA_RETENTION_DAYS')
    runs = RetentionRun.objects.all()[:10]
    return Response({
        'success': True,
        'enabled': conf('DATA_RETENTION_ENABLED'),
        'days': days,
        'categories': preview(days),
        'protected': PROTECTED,
        'next_run_at': next_run_at().isoformat() if conf('DATA_RETENTION_ENABLED') else None,
        'runs': [{
            'id': r.id, 'trigger': r.trigger, 'by': r.started_by, 'days': r.days, 'status': r.status,
            'started_at': r.started_at.isoformat(), 'finished_at': r.finished_at.isoformat() if r.finished_at else None,
            'deleted': r.deleted, 'total': sum((r.deleted or {}).values()), 'error': r.error,
        } for r in runs],
    })
