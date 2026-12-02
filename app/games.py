"""
Mini games, scores and coins.

The app only reports what happened in a play; the SERVER decides every coin:
* /start/  creates a session and a hidden "coin plan" (0-2 small bonus tokens: 2-10 coins).
* /finish/ checks the report against the plan and the clock, then awards
    - win reward     : the FIRST win of the day (any game) pays GAME_FIRST_WIN_COINS (40), once.
                       Every later win that day pays a random GAME_WIN_COINS_MIN..MAX (5-30).
    - pickup coins   : small tokens from the plan the player actually collected
    - play-time bonus: GAME_PLAYTIME_BONUS_COINS once a day after GAME_PLAYTIME_BONUS_MINUTES of play
* EVERYTHING above is limited by a hidden daily limit per player, picked between
  GAME_DAILY_COINS_MIN and GAME_DAILY_COINS_MAX (80-100) for each player and day. The app is
  never told the limit or today's total - only whether coins are still open today.
* /convert/ turns every full 1000 coins into Rs 10 in the money wallet.

With the defaults a very active player earns 80-100 coins a day, so Rs 10 takes 10+ days.
"""
import hashlib
import hmac
import logging
import random
from datetime import timedelta

from django.conf import settings
from django.core.cache import cache
from django.db import transaction
from django.db.models import Count, Max, Q, Sum
from django.utils import timezone
from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from .cache_keys import CacheKeys
from .models import CoinLedger, GameProgress, GameSession, GameWallet
from .services import credit_wallet
from .security import conf

logger = logging.getLogger(__name__)

MAX_STAGE = 30
MIN_SESSION_SECONDS = 5
MAX_SESSION_SECONDS = 20 * 60          # one play can't count for more than 20 minutes
CLOCK_TOLERANCE = 8                    # seconds of slack between app and server clocks
TOKEN_VALUES = ((2, 40), (3, 30), (5, 20), (10, 10))   # value, weight - pickups are always small
TOKEN_COUNT = ((0, 50), (1, 45), (2, 5))                # tokens per play, weight
EARN_KINDS = ('pickup', 'goal', 'playtime')             # everything that counts toward the daily limit
FIRST_WIN_NOTE = 'first'                                # CoinLedger.note of the once-a-day first-win reward

# goal = the "big" achievement of one play. goal_min_s = fastest it can honestly be done.
# max_rate = highest believable score per second (reports above it are clamped).
GAMES = {
    'dune-drift-derby': {'name': 'Dune Drift Derby', 'goal': 'Win the race (finish 1st)', 'goal_min_s': 50, 'max_rate': 60, 'maps': ['coral-coast', 'ember-canyon', 'midnight-bay']},
    'throttle-trail':   {'name': 'Throttle Trail',   'goal': 'Reach the checkpoint distance',  'goal_min_s': 45, 'max_rate': 60},
    'sixer-storm':      {'name': 'Sixer Storm',      'goal': 'Chase the target before time runs out', 'goal_min_s': 25, 'max_rate': 12},
    'feather-glide':    {'name': 'Feather Glide',    'goal': 'Fly through all the gates',      'goal_min_s': 35, 'max_rate': 8},
    'hoop-blitz':       {'name': 'Hoop Blitz',       'goal': 'Beat the target score in time',  'goal_min_s': 30, 'max_rate': 6},
    'block-summit':     {'name': 'Block Summit',     'goal': 'Build the tower to the target height', 'goal_min_s': 25, 'max_rate': 12},
    'star-sweep':       {'name': 'Star Sweep',       'goal': 'Clear every wave',               'goal_min_s': 45, 'max_rate': 80},
}


def _weighted(pairs):
    return random.choices([p[0] for p in pairs], weights=[p[1] for p in pairs])[0]


def _wallet(user, lock=False):
    GameWallet.objects.get_or_create(user=user)
    qs = GameWallet.objects.select_for_update() if lock else GameWallet.objects
    return qs.get(user=user)


def daily_limit(user_id, today):
    """This player's hidden coin limit for `today`, between GAME_DAILY_COINS_MIN and MAX.

    Derived from SECRET_KEY + user + date: stable all day (no DB row needed), different per player
    and day, and impossible for a player to predict.
    """
    lo, hi = conf('GAME_DAILY_COINS_MIN'), conf('GAME_DAILY_COINS_MAX')
    lo, hi = min(lo, hi), max(lo, hi)
    msg = f'game-limit:{user_id}:{today.isoformat()}'.encode()
    digest = hmac.new(settings.SECRET_KEY.encode(), msg, hashlib.sha256).digest()
    return lo + int.from_bytes(digest[:4], 'big') % (hi - lo + 1)


def _today_stats(user, today=None):
    """Full picture for the server and the ADMIN screens. Never send this to the player."""
    today = today or timezone.localdate()
    ledger = CoinLedger.objects.filter(user=user, date=today)
    earned = ledger.filter(kind__in=EARN_KINDS).aggregate(t=Sum('amount'))['t'] or 0
    seconds = GameSession.objects.filter(user=user, play_date=today, status='finished').aggregate(t=Sum('duration'))['t'] or 0
    limit = daily_limit(user.pk, today)
    return {
        'earned': earned,
        'limit': limit,
        'room': max(0, limit - earned),
        'seconds_played': seconds,
        'first_win_claimed': ledger.filter(kind='goal', note=FIRST_WIN_NOTE).exists(),
        'bonus_minutes': conf('GAME_PLAYTIME_BONUS_MINUTES'),
        'bonus_coins': conf('GAME_PLAYTIME_BONUS_COINS'),
        'bonus_claimed': ledger.filter(kind='playtime').exists(),
    }


def _public_today(stats):
    """What the player may see: no limit, no daily total - only whether coins are still open."""
    open_ = stats['room'] > 0
    return {
        'coins_open': open_,
        'first_win_open': open_ and not stats['first_win_claimed'],
        'seconds_played': stats['seconds_played'],
    }


def _wallet_payload(w):
    block = settings.GAME_COINS_PER_BLOCK
    blocks = w.coins // block
    return {
        'coins': w.coins,
        'lifetime_coins': w.lifetime_coins,
        'converted_coins': w.converted_coins,
        'block': block,
        'rupees_per_block': float(settings.GAME_RUPEES_PER_BLOCK),
        'to_next': block - (w.coins % block),
        'convertible_rupees': float(settings.GAME_RUPEES_PER_BLOCK * blocks),
    }


# ── catalog + my scores ──────────────────────────────────
@api_view(['GET'])
@permission_classes([IsAuthenticated])
def games_home(request):
    user = request.user
    today = timezone.localdate()
    progress = {p.game: p for p in GameProgress.objects.filter(user=user)}

    games = []
    for slug, g in GAMES.items():
        p = progress.get(slug)
        games.append({
            'slug': slug,
            'name': g['name'],
            'goal': g['goal'],
            'maps': g.get('maps', []),
            'best_score': p.best_score if p else 0,
            'last_score': p.last_score if p else 0,
            'stage': p.stage if p else 1,
            'best_stage': p.best_stage if p else 1,
            'plays': p.plays if p else 0,
            'seconds_played': p.total_seconds if p else 0,
            'coins_earned': p.coins_earned if p else 0,
            'last_played': p.last_played.isoformat() if p and p.last_played else None,
        })

    recent = [
        {'amount': r.amount, 'kind': r.kind, 'game': GAMES.get(r.game, {}).get('name', ''), 'note': r.note, 'at': r.created_at.isoformat()}
        for r in CoinLedger.objects.filter(user=user)[:15]
    ]
    return Response({
        'games': games,
        'wallet': _wallet_payload(_wallet(user)),
        'today': _public_today(_today_stats(user, today)),
        'recent': recent,
    })


# ── my history (charts in the app) ───────────────────────
HISTORY_RANGES = (7, 14, 30)


@api_view(['GET'])
@permission_classes([IsAuthenticated])
def games_history(request):
    """The signed-in user's own play history: per day, per game, score trends, recent plays."""
    user = request.user
    try:
        days = int(request.GET.get('days', 14))
    except (TypeError, ValueError):
        days = 14
    if days not in HISTORY_RANGES:
        days = 14
    today = timezone.localdate()
    start = today - timedelta(days=days - 1)
    done = GameSession.objects.filter(user=user, status='finished')
    wallet = _wallet(user)
    cleared = wallet.history_cleared_at  # set by "Clear my history"; older plays are hidden, not deleted
    ledger = CoinLedger.objects.filter(user=user, amount__gt=0)
    if cleared:
        done = done.filter(finished_at__gt=cleared)
        ledger = ledger.filter(created_at__gt=cleared)

    per_day = {r['play_date']: r for r in done.filter(play_date__gte=start).values('play_date').annotate(plays=Count('id'), seconds=Sum('duration'))}
    coins_day = {r['date']: r['t'] for r in ledger.filter(date__gte=start).values('date').annotate(t=Sum('amount'))}
    daily = []
    for i in range(days):
        d = start + timedelta(days=i)
        r = per_day.get(d) or {}
        daily.append({'date': d.isoformat(), 'plays': r.get('plays', 0), 'minutes': round((r.get('seconds') or 0) / 60), 'coins': coins_day.get(d, 0)})

    # days in a row with at least one play, ending today (or yesterday if not played yet today)
    played = set(done.filter(play_date__gte=today - timedelta(days=60)).values_list('play_date', flat=True))
    streak, d = 0, today if today in played else today - timedelta(days=1)
    while d in played:
        streak += 1
        d -= timedelta(days=1)

    progress = {p.game: p for p in GameProgress.objects.filter(user=user)}
    # after a clear, per-game numbers are counted from the remaining plays (the stage is never reset)
    since = {r['game']: r for r in done.values('game').annotate(plays=Count('id'), seconds=Sum('duration'), best=Max('score'), coins=Sum('coins_awarded'))} if cleared else {}
    games = []
    for slug, g in GAMES.items():
        p = progress.get(slug)
        last = list(done.filter(game=slug).order_by('-finished_at').values_list('score', flat=True)[:12])[::-1]
        row = {
            'slug': slug, 'name': g['name'], 'plays': p.plays if p else 0, 'seconds': p.total_seconds if p else 0,
            'best_score': p.best_score if p else 0, 'last_score': p.last_score if p else 0, 'stage': p.stage if p else 1,
            'coins': p.coins_earned if p else 0, 'recent_scores': last,
        }
        if cleared:
            r = since.get(slug) or {}
            row.update(plays=r.get('plays', 0), seconds=r.get('seconds') or 0, best_score=r.get('best') or 0,
                       last_score=last[-1] if last else 0, coins=r.get('coins') or 0)
        games.append(row)

    totals = done.aggregate(plays=Count('id'), seconds=Sum('duration'), goals=Count('id', filter=Q(goal_met=True)))
    best_day = max(daily, key=lambda x: x['plays']) if daily else None
    coins_earned = (ledger.aggregate(t=Sum('amount'))['t'] or 0) if cleared else wallet.lifetime_coins
    return Response({
        'days': days,
        'cleared_at': cleared.isoformat() if cleared else None,
        'daily': daily,
        'games': games,
        'totals': {
            'plays': totals['plays'] or 0, 'seconds': totals['seconds'] or 0, 'goals_met': totals['goals'] or 0,
            'coins_earned': coins_earned, 'coins_converted': wallet.converted_coins,
            'rupees_converted': float(settings.GAME_RUPEES_PER_BLOCK * wallet.converted_coins / settings.GAME_COINS_PER_BLOCK),
            'streak_days': streak,
            'best_day': {'date': best_day['date'], 'plays': best_day['plays']} if best_day and best_day['plays'] else None,
        },
        'recent': [
            {'id': str(x.id), 'game': x.game, 'game_name': GAMES.get(x.game, {}).get('name', x.game), 'stage': x.stage, 'score': x.score,
             'duration': x.duration, 'goal_met': x.goal_met, 'coins': x.coins_awarded, 'at': (x.finished_at or x.started_at).isoformat()}
            for x in done.order_by('-finished_at')[:40]
        ],
    })


@api_view(['POST'])
@permission_classes([IsAuthenticated])
def games_history_clear(request):
    """Clear the signed-in user's own history screen (charts, totals, recent plays).

    It only moves a marker: plays before now are hidden from /api/games/history/. Coins, the daily
    limits, best scores / stages on the games hub and the admin reports all stay exactly as they are.
    """
    with transaction.atomic():
        wallet = _wallet(request.user, lock=True)
        wallet.history_cleared_at = timezone.now()
        wallet.save(update_fields=['history_cleared_at', 'updated_at'])
    return Response({'cleared_at': wallet.history_cleared_at.isoformat()})


# ── play ─────────────────────────────────────────────────
def _coin_plan(remaining_today):
    """Bonus coin tokens for one play. Mostly none or one small one."""
    if remaining_today <= 0:
        return []
    plan, at = [], 0
    for i in range(_weighted(TOKEN_COUNT)):
        at += random.randint(40, 110)          # seconds of play before the token appears
        plan.append({'id': i, 'at': at, 'value': _weighted(TOKEN_VALUES)})
    return plan


@api_view(['POST'])
@permission_classes([IsAuthenticated])
def game_start(request, slug):
    game = GAMES.get(slug)
    if not game:
        return Response({'error': 'Unknown game'}, status=status.HTTP_404_NOT_FOUND)
    user = request.user
    mode = request.data.get('mode', 'continue')
    today = timezone.localdate()

    with transaction.atomic():
        # one play at a time, so play time can't be farmed with parallel sessions
        GameSession.objects.filter(user=user, status='open').update(status='abandoned', finished_at=timezone.now())
        progress, _ = GameProgress.objects.select_for_update().get_or_create(user=user, game=slug)
        if mode == 'new' and progress.stage != 1:
            progress.stage = 1
            progress.save(update_fields=['stage'])
        stats = _today_stats(user, today)
        plan = _coin_plan(stats['room'])
        session = GameSession.objects.create(user=user, game=slug, stage=progress.stage, plan=plan, play_date=today)

    return Response({
        'session': str(session.id),
        'stage': session.stage,
        'best_score': progress.best_score,
        'plan': plan,
        'goal': game['goal'],
        'today': _public_today(stats),
    })


@api_view(['POST'])
@permission_classes([IsAuthenticated])
def game_finish(request, session_id):
    user = request.user
    data = request.data if isinstance(request.data, dict) else {}
    now = timezone.now()
    today = timezone.localdate()

    def as_int(v, default=0):
        try:
            return max(0, int(float(v)))
        except (TypeError, ValueError):
            return default

    with transaction.atomic():
        try:
            session = GameSession.objects.select_for_update().get(pk=session_id, user=user)
        except GameSession.DoesNotExist:
            return Response({'error': 'Unknown play session'}, status=status.HTTP_404_NOT_FOUND)
        if session.status != 'open':
            return Response({'error': 'This play was already submitted'}, status=status.HTTP_409_CONFLICT)
        # Lock the player's coin wallet BEFORE reading today's totals: every award for this player
        # is serialised, so parallel requests can't both see the same room under the daily limit.
        wallet = _wallet(user, lock=True)

        game = GAMES[session.game]
        elapsed = int((now - session.started_at).total_seconds())
        duration = min(as_int(data.get('duration')), elapsed + CLOCK_TOLERANCE, MAX_SESSION_SECONDS)
        valid = duration >= MIN_SESSION_SECONDS
        score = min(as_int(data.get('score')), int(game['max_rate'] * max(duration, 1)) + 50)
        goal_met = bool(data.get('goal_met')) and valid and duration >= game['goal_min_s']

        # 1) pickups: only tokens from the server's plan, and only once their time had come
        collected = data.get('collected') if isinstance(data.get('collected'), list) else []
        plan = {t['id']: t for t in session.plan}
        pickup = 0
        for cid in {as_int(c, -1) for c in collected}:
            t = plan.get(cid)
            if t and valid and t['at'] <= duration + CLOCK_TOLERANCE:
                pickup += t['value']

        progress, _ = GameProgress.objects.select_for_update().get_or_create(user=user, game=session.game)
        stats = _today_stats(user, today)
        room = stats['room']

        # 2) win reward: the first win of the day pays the big one (once), later wins a small random amount
        goal_coins, goal_note = 0, ''
        if goal_met and room > 0:
            if not stats['first_win_claimed']:
                goal_coins, goal_note = conf('GAME_FIRST_WIN_COINS'), FIRST_WIN_NOTE
            else:
                lo, hi = conf('GAME_WIN_COINS_MIN'), conf('GAME_WIN_COINS_MAX')
                goal_coins, goal_note = random.randint(min(lo, hi), max(lo, hi)), 'win'

        # 3) hidden daily limit: wins first, then pickups, then the play-time bonus
        goal_coins = min(goal_coins, room)
        pickup = min(pickup, room - goal_coins)
        room -= goal_coins + pickup

        session.status = 'finished'
        session.finished_at = now
        session.play_date = today
        session.duration = duration
        session.score = score
        session.goal_met = goal_met
        session.coins_awarded = pickup + goal_coins
        session.save()

        if pickup:
            CoinLedger.objects.create(user=user, amount=pickup, kind='pickup', game=session.game, session=session, date=today)
        if goal_coins:
            CoinLedger.objects.create(user=user, amount=goal_coins, kind='goal', game=session.game, session=session, note=goal_note, date=today)

        # 4) play-time bonus, once a day - also inside the daily limit
        bonus = 0
        played = stats['seconds_played'] + duration
        if room > 0 and not stats['bonus_claimed'] and played >= conf('GAME_PLAYTIME_BONUS_MINUTES') * 60:
            bonus = min(conf('GAME_PLAYTIME_BONUS_COINS'), room)
            if bonus:
                minutes = conf('GAME_PLAYTIME_BONUS_MINUTES')
                CoinLedger.objects.create(user=user, amount=bonus, kind='playtime', session=session, date=today,
                                          note=f'{minutes} min of play')
                room -= bonus

        total = pickup + goal_coins + bonus
        if total:
            wallet.coins += total
            wallet.lifetime_coins += total
            wallet.save(update_fields=['coins', 'lifetime_coins', 'updated_at'])

        new_best = valid and score > progress.best_score
        if valid:
            progress.plays += 1
            progress.last_score = score
            progress.best_score = max(progress.best_score, score)
            progress.total_seconds += duration
            progress.coins_earned += pickup + goal_coins
            progress.last_played = now
            if goal_met and progress.stage == session.stage:
                progress.stage = min(MAX_STAGE, session.stage + 1)
            progress.best_stage = max(progress.best_stage, progress.stage)
            progress.save()

    return Response({
        'coins': {'pickup': pickup, 'goal': goal_coins, 'bonus': bonus, 'total': total},
        'first_win': goal_note == FIRST_WIN_NOTE and goal_coins > 0,
        'daily_cap_reached': room <= 0,  # yes/no only; the limit itself is never sent
        'score': score,
        'best_score': progress.best_score,
        'new_best': new_best,
        'goal_met': goal_met,
        'stage': progress.stage,
        'wallet': _wallet_payload(wallet),
        'today': _public_today(_today_stats(user, today)),
    })


# ── coins → money ────────────────────────────────────────
@api_view(['POST'])
@permission_classes([IsAuthenticated])
def game_convert(request):
    user = request.user
    block = settings.GAME_COINS_PER_BLOCK
    with transaction.atomic():
        wallet = _wallet(user, lock=True)
        blocks = wallet.coins // block
        if blocks < 1:
            return Response({'error': f'You need {block} coins to convert. {block - wallet.coins} to go.'},
                            status=status.HTTP_400_BAD_REQUEST)
        coins = blocks * block
        rupees = settings.GAME_RUPEES_PER_BLOCK * blocks
        wallet.coins -= coins
        wallet.converted_coins += coins
        wallet.save(update_fields=['coins', 'converted_coins', 'updated_at'])
        money = credit_wallet(user, rupees)
        CoinLedger.objects.create(user=user, amount=-coins, kind='convert', note=f'Converted to Rs {rupees}')
    cache.delete(CacheKeys.dashboard(user.id))  # wallet balance shown on the dashboard
    logger.info('user %s converted %s coins to Rs %s', user.pk, coins, rupees)
    return Response({
        'converted_coins': coins,
        'rupees': float(rupees),
        'wallet': _wallet_payload(wallet),
        'money_balance': float(money.available_balance),
    })
