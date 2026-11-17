"""
Admin view of the mini games (read-only).

GET /api/admin/games/                      totals, per-game stats (most played), top players
GET /api/admin/games/players/              everyone who has played: coins, plays, favourite game
GET /api/admin/games/players/<user_id>/    one player: scores per game, play history, coin history
GET /api/admin/games/plays/                play history across all users (filter by game / user)
GET /api/admin/games/conversions/          every coins -> wallet conversion

Lists are paged with ?page=1 (PAGE_SIZE rows) and return has_more.
"""
from django.conf import settings
from django.contrib.auth import get_user_model
from django.db.models import Avg, Count, Max, Q, Sum
from django.utils import timezone
from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.response import Response

from .admin_users import ADMIN
from .games import GAMES, _today_stats, _wallet_payload
from .models import CoinLedger, GameProgress, GameSession, GameWallet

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
        'at': (s.finished_at or s.started_at).isoformat(),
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
            'daily_cap': settings.GAME_DAILY_COIN_CAP, 'playtime_bonus_minutes': settings.GAME_PLAYTIME_BONUS_MINUTES,
            'playtime_bonus_coins': settings.GAME_PLAYTIME_BONUS_COINS,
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
