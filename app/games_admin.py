"""
Admin view of the mini games (read-only).

GET /api/admin/games/                      totals, per-game stats (most played), top players
GET /api/admin/games/players/              everyone who has played: coins, plays, favourite game
GET /api/admin/games/players/<user_id>/    one player: scores per game, play history, coin history
GET /api/admin/games/plays/                play history across all users (filter by game / user)
GET /api/admin/games/conversions/          every coins -> wallet conversion
GET /api/admin/games/day/                  who played on one day (?date=YYYY-MM-DD), time spent, coins, by hour
GET /api/admin/games/players/<user_id>/plays/
                                           one player's plays with score and coins (?from= &to= &game=)

Lists are paged with ?page=1 (PAGE_SIZE rows) and return has_more.
"""
from datetime import date as Date, timedelta

from django.conf import settings
from django.contrib.auth import get_user_model
from django.db.models import Avg, Count, Max, Min, Q, Sum
from django.utils import timezone
from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.response import Response

from .admin_users import ADMIN
from .games import GAMES, _today_stats, _wallet_payload
from .models import CoinLedger, GameProgress, GameSession, GameWallet
from .security import conf

User = get_user_model()
PAGE_SIZE = 40
KIND_LABEL = {'pickup': 'Bonus coin', 'goal': 'Goal reward', 'playtime': 'Play-time bonus', 'convert': 'Converted to wallet'}


def _name(slug):
    return GAMES.get(slug, {}).get('name', slug)


def _who(u):
    return {'id': u.id, 'username': u.username, 'name': u.get_full_name() or u.username or u.email or f'User {u.id}', 'email': u.email}


def _page(request):
    try:
        return max(1, int(request.GET.get('page', 1)))
    except (TypeError, ValueError):
        return 1


def _paged(qs, page):
    """Return (rows, has_more) for a 1-based page."""
    start = (page - 1) * PAGE_SIZE
    rows = list(qs[start:start + PAGE_SIZE + 1])
    return rows[:PAGE_SIZE], len(rows) > PAGE_SIZE


def _rupees(coins):
    return float(settings.GAME_RUPEES_PER_BLOCK * coins / settings.GAME_COINS_PER_BLOCK)


def _play(s, with_user=True):
    row = {
        'id': str(s.id), 'game': s.game, 'game_name': _name(s.game), 'stage': s.stage, 'status': s.status,
        'score': s.score, 'duration': s.duration, 'goal_met': s.goal_met, 'coins': s.coins_awarded,
        'at': (s.finished_at or s.started_at).isoformat(), 'date': s.play_date.isoformat(),
    }
    if with_user:
        row['user'] = _who(s.user)
    return row


def _coin_row(r, with_user=False):
    row = {'amount': r.amount, 'kind': r.kind, 'label': KIND_LABEL.get(r.kind, r.kind), 'game': _name(r.game) if r.game else '',
           'note': r.note, 'at': r.created_at.isoformat()}
    if r.kind == 'convert':
        row['rupees'] = _rupees(-r.amount)
    if with_user:
        row['user'] = _who(r.user)
    return row


# ── overview ─────────────────────────────────────────────
@api_view(['GET'])
@permission_classes(ADMIN)
def admin_games_overview(request):
    today = timezone.localdate()
    done = GameSession.objects.filter(status='finished')
    ledger = CoinLedger.objects.all()

    issued = ledger.filter(amount__gt=0).aggregate(t=Sum('amount'))['t'] or 0
    converted = -(ledger.filter(kind='convert').aggregate(t=Sum('amount'))['t'] or 0)
    total_plays = done.count()

    coins_by_game = {r['game']: r['t'] for r in ledger.filter(amount__gt=0).exclude(game='').values('game').annotate(t=Sum('amount'))}
    per_game = {r['game']: r for r in done.values('game').annotate(
        plays=Count('id'), players=Count('user', distinct=True), avg_score=Avg('score'), best_score=Max('score'),
        seconds=Sum('duration'), goals=Count('id', filter=Q(goal_met=True)))}
    games = []
    for slug, g in GAMES.items():
        r = per_game.get(slug) or {}
        best_by = None
        if r.get('best_score'):
            top = done.filter(game=slug, score=r['best_score']).select_related('user').order_by('finished_at').first()
            best_by = _who(top.user) if top else None
        games.append({
            'slug': slug, 'name': g['name'], 'plays': r.get('plays', 0), 'players': r.get('players', 0),
            'avg_score': round(r.get('avg_score') or 0), 'best_score': r.get('best_score') or 0, 'best_by': best_by,
            'seconds': r.get('seconds') or 0, 'goals_met': r.get('goals', 0), 'coins': coins_by_game.get(slug, 0),
            'share': round(100 * r.get('plays', 0) / total_plays, 1) if total_plays else 0,
        })
    games.sort(key=lambda x: -x['plays'])

    top_players = [
        {**_who(w.user), 'coins': w.coins, 'lifetime_coins': w.lifetime_coins, 'converted_coins': w.converted_coins}
        for w in GameWallet.objects.filter(lifetime_coins__gt=0).select_related('user').order_by('-lifetime_coins')[:8]
    ]

    return Response({
        'summary': {
            'total_plays': total_plays,
            'players': done.values('user').distinct().count(),
            'plays_today': done.filter(play_date=today).count(),
            'players_today': done.filter(play_date=today).values('user').distinct().count(),
            'seconds_played': done.aggregate(t=Sum('duration'))['t'] or 0,
            'coins_issued': issued,
            'coins_issued_today': ledger.filter(amount__gt=0, date=today).aggregate(t=Sum('amount'))['t'] or 0,
            'coins_outstanding': GameWallet.objects.aggregate(t=Sum('coins'))['t'] or 0,
            'coins_converted': converted,
            'rupees_paid': _rupees(converted),
            'conversions': ledger.filter(kind='convert').count(),
            'liability_rupees': _rupees(GameWallet.objects.aggregate(t=Sum('coins'))['t'] or 0),
        },
        'rules': {
            'coins_per_block': settings.GAME_COINS_PER_BLOCK, 'rupees_per_block': float(settings.GAME_RUPEES_PER_BLOCK),
            'daily_min': conf('GAME_DAILY_COINS_MIN'), 'daily_max': conf('GAME_DAILY_COINS_MAX'),
            'first_win_coins': conf('GAME_FIRST_WIN_COINS'),
            'win_coins': [conf('GAME_WIN_COINS_MIN'), conf('GAME_WIN_COINS_MAX')],
            'playtime_bonus_minutes': conf('GAME_PLAYTIME_BONUS_MINUTES'),
            'playtime_bonus_coins': conf('GAME_PLAYTIME_BONUS_COINS'),
        },
        'games': games,
        'top_players': top_players,
    })


# ── players ──────────────────────────────────────────────
@api_view(['GET'])
@permission_classes(ADMIN)
def admin_games_players(request):
    search = (request.GET.get('search') or '').strip()
    sort = request.GET.get('sort', 'coins')
    page = _page(request)

    qs = User.objects.filter(game_progress__isnull=False).distinct()
    if search:
        qs = qs.filter(Q(username__icontains=search) | Q(email__icontains=search) | Q(first_name__icontains=search) | Q(last_name__icontains=search))
    qs = qs.annotate(plays=Sum('game_progress__plays'), seconds=Sum('game_progress__total_seconds'), last_played=Max('game_progress__last_played'))
    order = {'coins': '-game_wallet__coins', 'earned': '-game_wallet__lifetime_coins', 'plays': '-plays', 'recent': '-last_played'}.get(sort, '-game_wallet__coins')
    rows, more = _paged(qs.select_related('game_wallet').order_by(order, 'id'), page)

    # favourite game = the one each player has played most
    fav = {}
    for p in GameProgress.objects.filter(user__in=[u.id for u in rows]).order_by('user_id', '-plays'):
        fav.setdefault(p.user_id, p)

    players = []
    for u in rows:
        w = getattr(u, 'game_wallet', None)
        f = fav.get(u.id)
        players.append({
            **_who(u),
            'coins': w.coins if w else 0, 'lifetime_coins': w.lifetime_coins if w else 0, 'converted_coins': w.converted_coins if w else 0,
            'rupees_converted': _rupees(w.converted_coins) if w else 0,
            'plays': u.plays or 0, 'seconds': u.seconds or 0, 'last_played': u.last_played.isoformat() if u.last_played else None,
            'favourite': {'slug': f.game, 'name': _name(f.game), 'plays': f.plays, 'best_score': f.best_score} if f else None,
        })
    return Response({'players': players, 'page': page, 'has_more': more})


@api_view(['GET'])
@permission_classes(ADMIN)
def admin_games_player(request, user_id):
    try:
        u = User.objects.get(pk=user_id)
    except User.DoesNotExist:
        return Response({'error': 'User not found'}, status=status.HTTP_404_NOT_FOUND)
    wallet, _ = GameWallet.objects.get_or_create(user=u)
    money = getattr(u, 'wallet', None)
    progress = {p.game: p for p in GameProgress.objects.filter(user=u)}
    games = []
    for slug, g in GAMES.items():
        p = progress.get(slug)
        games.append({
            'slug': slug, 'name': g['name'], 'plays': p.plays if p else 0, 'best_score': p.best_score if p else 0,
            'last_score': p.last_score if p else 0, 'stage': p.stage if p else 1, 'best_stage': p.best_stage if p else 1,
            'seconds': p.total_seconds if p else 0, 'coins': p.coins_earned if p else 0,
            'last_played': p.last_played.isoformat() if p and p.last_played else None,
        })
    games.sort(key=lambda x: -x['plays'])
    sessions = GameSession.objects.filter(user=u).exclude(status='open')
    return Response({
        'user': _who(u),
        'wallet': _wallet_payload(wallet),
        'rupees_converted': _rupees(wallet.converted_coins),
        'money_balance': float(money.available_balance) if money else 0,
        'today': _today_stats(u),
        'totals': {
            'plays': sessions.filter(status='finished').count(),
            'abandoned': sessions.filter(status='abandoned').count(),
            'seconds': sessions.filter(status='finished').aggregate(t=Sum('duration'))['t'] or 0,
            'goals_met': sessions.filter(goal_met=True).count(),
        },
        'games': games,
        'plays': [_play(s, with_user=False) for s in sessions.filter(status='finished').order_by('-finished_at')[:50]],
        'coins': [_coin_row(r) for r in CoinLedger.objects.filter(user=u)[:60]],
        'conversions': [_coin_row(r) for r in CoinLedger.objects.filter(user=u, kind='convert')[:30]],
    })


# ── history ──────────────────────────────────────────────
@api_view(['GET'])
@permission_classes(ADMIN)
def admin_games_plays(request):
    qs = GameSession.objects.filter(status='finished').select_related('user')
    game = request.GET.get('game')
    if game in GAMES:
        qs = qs.filter(game=game)
    search = (request.GET.get('search') or '').strip()
    if search:
        qs = qs.filter(Q(user__username__icontains=search) | Q(user__email__icontains=search) | Q(user__first_name__icontains=search))
    page = _page(request)
    rows, more = _paged(qs.order_by('-finished_at'), page)
    return Response({'plays': [_play(s) for s in rows], 'page': page, 'has_more': more})


# ── one day / one player's dated history ─────────────────
DAY_SORTS = {'time': 'seconds', 'coins': 'coins', 'plays': 'plays', 'score': 'best_score', 'recent': 'last_at'}
DAY_LIMIT = 500


def _parse_day(raw):
    """'YYYY-MM-DD' -> date, None when missing. Raises ValueError when malformed."""
    return Date.fromisoformat(raw.strip()) if raw and raw.strip() else None


def _person(u):
    return {**_who(u), 'phone': u.phone_number or '', 'joined': u.date_joined.isoformat() if u.date_joined else None}


def _day_totals(day):
    done = GameSession.objects.filter(status='finished', play_date=day)
    t = done.aggregate(plays=Count('id'), seconds=Sum('duration'), goals=Count('id', filter=Q(goal_met=True)))
    return {
        'players': done.values('user').distinct().count(),
        'plays': t['plays'] or 0,
        'seconds': t['seconds'] or 0,
        'goals_met': t['goals'] or 0,
        'coins': CoinLedger.objects.filter(date=day, amount__gt=0).aggregate(t=Sum('amount'))['t'] or 0,
    }


@api_view(['GET'])
@permission_classes(ADMIN)
def admin_games_day(request):
    """Everyone who finished a game on ?date= (default today): time spent, plays, coins, games."""
    today = timezone.localdate()
    try:
        day = _parse_day(request.GET.get('date')) or today
    except ValueError:
        return Response({'error': 'Use date=YYYY-MM-DD'}, status=status.HTTP_400_BAD_REQUEST)
    sort = request.GET.get('sort', 'time')
    sort = sort if sort in DAY_SORTS else 'time'
    search = (request.GET.get('search') or '').strip()

    done = GameSession.objects.filter(status='finished', play_date=day)
    summary = _day_totals(day)
    top = done.values('game').annotate(n=Count('id')).order_by('-n').first()
    summary['top_game'] = {'slug': top['game'], 'name': _name(top['game']), 'plays': top['n']} if top else None

    hourly = [0] * 24
    for t in done.values_list('finished_at', flat=True):
        if t:
            hourly[timezone.localtime(t).hour] += 1

    qs = done
    if search:
        qs = qs.filter(Q(user__username__icontains=search) | Q(user__email__icontains=search) | Q(user__first_name__icontains=search)
                       | Q(user__last_name__icontains=search) | Q(user__phone_number__icontains=search))
    rows = {}
    for r in qs.values('user_id', 'game').annotate(
            plays=Count('id'), seconds=Sum('duration'), best=Max('score'), goals=Count('id', filter=Q(goal_met=True)),
            first=Min('started_at'), last=Max('finished_at')):
        p = rows.setdefault(r['user_id'], {'plays': 0, 'seconds': 0, 'best_score': 0, 'goals_met': 0, 'first_at': None, 'last_at': None, 'games': []})
        p['plays'] += r['plays']
        p['seconds'] += r['seconds'] or 0
        p['best_score'] = max(p['best_score'], r['best'] or 0)
        p['goals_met'] += r['goals']
        p['first_at'] = min(x for x in (p['first_at'], r['first']) if x) if (p['first_at'] or r['first']) else None
        p['last_at'] = max(x for x in (p['last_at'], r['last']) if x) if (p['last_at'] or r['last']) else None
        p['games'].append({'slug': r['game'], 'name': _name(r['game']), 'plays': r['plays'], 'seconds': r['seconds'] or 0, 'best_score': r['best'] or 0})

    coins = dict(CoinLedger.objects.filter(date=day, amount__gt=0, user_id__in=list(rows))
                 .values('user_id').annotate(t=Sum('amount')).values_list('user_id', 't'))
    users = {u.id: u for u in User.objects.filter(id__in=list(rows)).select_related('game_wallet')}
    players = []
    for uid, p in rows.items():
        u = users.get(uid)
        if not u:
            continue
        w = getattr(u, 'game_wallet', None)
        p['games'].sort(key=lambda g: -g['seconds'])
        players.append({**_person(u), **p, 'coins': coins.get(uid, 0), 'wallet_coins': w.coins if w else 0})
    key = DAY_SORTS[sort]
    players.sort(key=lambda p: (p[key] is not None, p[key] or 0, p['seconds']), reverse=True)
    for p in players:
        p['first_at'] = p['first_at'].isoformat() if p['first_at'] else None
        p['last_at'] = p['last_at'].isoformat() if p['last_at'] else None

    return Response({
        'date': day.isoformat(),
        'is_today': day == today,
        'summary': summary,
        'previous': _day_totals(day - timedelta(days=1)),
        'hourly': hourly,
        'players': players[:DAY_LIMIT],
        'truncated': len(players) > DAY_LIMIT,
    })


@api_view(['GET'])
@permission_classes(ADMIN)
def admin_games_player_plays(request, user_id):
    """One player's finished plays (score, coins, time, date) for ?from= &to= (both optional) and ?game=."""
    try:
        u = User.objects.select_related('game_wallet').get(pk=user_id)
    except User.DoesNotExist:
        return Response({'error': 'User not found'}, status=status.HTTP_404_NOT_FOUND)
    try:
        start, end = _parse_day(request.GET.get('from')), _parse_day(request.GET.get('to'))
    except ValueError:
        return Response({'error': 'Use from / to = YYYY-MM-DD'}, status=status.HTTP_400_BAD_REQUEST)
    if start and end and start > end:
        return Response({'error': '"from" must be on or before "to"'}, status=status.HTTP_400_BAD_REQUEST)

    everything = GameSession.objects.filter(user=u, status='finished')
    qs, ledger = everything, CoinLedger.objects.filter(user=u, amount__gt=0)
    if start:
        qs, ledger = qs.filter(play_date__gte=start), ledger.filter(date__gte=start)
    if end:
        qs, ledger = qs.filter(play_date__lte=end), ledger.filter(date__lte=end)
    game = request.GET.get('game') or ''
    if game in GAMES:
        qs, ledger = qs.filter(game=game), ledger.filter(game=game)

    t = qs.aggregate(plays=Count('id'), seconds=Sum('duration'), best=Max('score'), avg=Avg('score'),
                     goals=Count('id', filter=Q(goal_met=True)), days=Count('play_date', distinct=True))
    coins_by_day = dict(ledger.values('date').annotate(t=Sum('amount')).values_list('date', 't'))
    daily = [{'date': r['play_date'].isoformat(), 'plays': r['plays'], 'seconds': r['seconds'] or 0, 'best_score': r['best'] or 0,
              'coins': coins_by_day.get(r['play_date'], 0)}
             for r in qs.values('play_date').annotate(plays=Count('id'), seconds=Sum('duration'), best=Max('score')).order_by('-play_date')]
    games = [{'slug': r['game'], 'name': _name(r['game']), 'plays': r['plays'], 'seconds': r['seconds'] or 0, 'best_score': r['best'] or 0,
              'coins': r['coins'] or 0}
             for r in qs.values('game').annotate(plays=Count('id'), seconds=Sum('duration'), best=Max('score'), coins=Sum('coins_awarded')).order_by('-plays')]
    span = everything.aggregate(first=Min('play_date'), last=Max('play_date'))
    page = _page(request)
    rows, more = _paged(qs.order_by('-finished_at', '-started_at'), page)
    w = getattr(u, 'game_wallet', None)

    return Response({
        'user': _person(u),
        'wallet': {'coins': w.coins if w else 0, 'lifetime_coins': w.lifetime_coins if w else 0},
        'first_played': span['first'].isoformat() if span['first'] else None,
        'last_played': span['last'].isoformat() if span['last'] else None,
        'from': start.isoformat() if start else None,
        'to': end.isoformat() if end else None,
        'game': game if game in GAMES else '',
        'totals': {
            'plays': t['plays'] or 0, 'seconds': t['seconds'] or 0, 'best_score': t['best'] or 0, 'avg_score': round(t['avg'] or 0),
            'goals_met': t['goals'] or 0, 'days_active': t['days'] or 0, 'coins': ledger.aggregate(s=Sum('amount'))['s'] or 0,
        },
        'daily': daily,
        'games': games,
        'plays': [_play(s, with_user=False) for s in rows],
        'page': page,
        'has_more': more,
    })


@api_view(['GET'])
@permission_classes(ADMIN)
def admin_games_conversions(request):
    qs = CoinLedger.objects.filter(kind='convert').select_related('user')
    search = (request.GET.get('search') or '').strip()
    if search:
        qs = qs.filter(Q(user__username__icontains=search) | Q(user__email__icontains=search) | Q(user__first_name__icontains=search))
    page = _page(request)
    rows, more = _paged(qs.order_by('-created_at'), page)
    total = -(qs.aggregate(t=Sum('amount'))['t'] or 0)
    return Response({
        'conversions': [_coin_row(r, with_user=True) for r in rows], 'page': page, 'has_more': more,
        'total_coins': total, 'total_rupees': _rupees(total), 'count': qs.count(),
    })
