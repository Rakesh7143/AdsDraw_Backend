"""
Presence & visitors.

* POST /api/presence/ping/   (any signed-in user)
  The app calls it with event=open on launch / return from background, event=heartbeat
  every minute while it's on screen, and event=background when the user leaves.
* GET  /api/admin/live-users/?days=30   (admin)
  Active-now list + count, logged-in users count, and daily visitors for the chart.

Definitions (also shown in the admin UI):
* Active now  - app open in the foreground, seen in the last ACTIVE_WINDOW.
* Logged in   - holds an unexpired, not-logged-out session (refresh token, 15 days).
* Visitor     - opened the app at least once that day (one per user per day).
Admin accounts are excluded from every number so testing doesn't skew them.
"""
import logging
from datetime import timedelta

from django.contrib.auth import get_user_model
from django.db.models import Count, F, Sum
from django.db.models.functions import TruncDate
from django.utils import timezone
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework_simplejwt.token_blacklist.models import OutstandingToken

from .admin_users import ADMIN
from .models import AppVisit
from .security import _device

logger = logging.getLogger(__name__)
User = get_user_model()

ACTIVE_WINDOW = timedelta(minutes=3)  # app heartbeats every 60s, so 3 missed beats = gone
RANGE_CHOICES = (7, 30, 90)
ACTIVE_LIST_LIMIT = 200
PING_EVENTS = ('open', 'heartbeat', 'background')


# ── tracking ─────────────────────────────────────────────
@api_view(['POST'])
@permission_classes([IsAuthenticated])
def presence_ping(request):
    from .mail_outbox import maybe_retry
    from .retention import maybe_run_retention
    maybe_run_retention()  # once a day, in the background
    maybe_retry()  # emails that could not be sent, at most once a minute, in the background
    event = request.data.get('event') if isinstance(request.data, dict) else None
    if event not in PING_EVENTS:
        event = 'heartbeat'

    now = timezone.now()
    today = timezone.localdate()
    device = _device(request)

    try:
        visit, created = AppVisit.objects.get_or_create(
            user=request.user, date=today,
            defaults={'first_seen': now, 'last_seen': now, 'opens': 1, 'device': device},
        )
        if not created:
            qs = AppVisit.objects.filter(pk=visit.pk)
            if event == 'background':
                qs.update(left_at=now)
            elif event == 'open':
                qs.update(last_seen=now, left_at=None, opens=F('opens') + 1, device=device)
            else:
                qs.update(last_seen=now, left_at=None, device=device)
        elif event == 'background':
            AppVisit.objects.filter(pk=visit.pk).update(left_at=now)
        if event == 'open':  # refresh the rough (IP) location; cheap no-op when recent
            from .geo import update_ip_location
            from .security import client_ip
            update_ip_location(request.user, client_ip(request))
    except Exception:  # presence must never break the app
        logger.exception('presence ping failed for user %s', request.user.pk)
        return Response({'ok': False})
    return Response({'ok': True})


# ── queries ──────────────────────────────────────────────
def _visits():
    return AppVisit.objects.filter(user__is_superuser=False, user__is_active=True)


def _active_qs(now=None):
    now = now or timezone.now()
    return _visits().filter(last_seen__gte=now - ACTIVE_WINDOW, left_at__isnull=True)


def _sessions_qs(now=None):
    now = now or timezone.now()
    return OutstandingToken.objects.filter(
        expires_at__gt=now, user__isnull=False, user__is_superuser=False, user__is_active=True,
        blacklistedtoken__isnull=True,
    )


def live_counts():
    """Small summary reused by the admin overview."""
    now = timezone.now()
    sessions = _sessions_qs(now)
    return {
        'active_now': _active_qs(now).values('user').distinct().count(),
        'logged_in_users': sessions.values('user').distinct().count(),
        'today_visitors': _visits().filter(date=timezone.localdate()).count(),
    }


def _pic(request, u):
    try:
        return request.build_absolute_uri(u.profile_pic.url) if u.profile_pic else None
    except Exception:
        return None


@api_view(['GET'])
@permission_classes(ADMIN)
def admin_live_users(request):
    try:
        days = int(request.GET.get('days', 30))
    except (TypeError, ValueError):
        days = 30
    if days not in RANGE_CHOICES:
        days = 30

    now = timezone.now()
    today = timezone.localdate()
    start = today - timedelta(days=days - 1)

    # active now (dedupe: around midnight a user can have two day-rows)
    active, seen_users = [], set()
    for v in _active_qs(now).select_related('user').order_by('-last_seen')[: ACTIVE_LIST_LIMIT * 2]:
        if v.user_id in seen_users:
            continue
        seen_users.add(v.user_id)
        u = v.user
        active.append({
            'id': u.id,
            'username': u.username,
            'name': u.get_full_name() or u.username or u.email or f'User {u.id}',
            'email': u.email,
            'profile_pic': _pic(request, u),
            'last_seen': v.last_seen.isoformat(),
            'online_since': v.first_seen.isoformat() if v.date == today else None,
            'opens_today': v.opens if v.date == today else 0,
            'device': v.device,
        })
        if len(active) >= ACTIVE_LIST_LIMIT:
            break
    active_count = _active_qs(now).values('user').distinct().count()

    sessions = _sessions_qs(now)
    logged_in_users = sessions.values('user').distinct().count()
    logged_in_sessions = sessions.count()

    # daily series (zero-filled)
    per_day = {
        r['date']: r for r in
        _visits().filter(date__gte=start, date__lte=today)
        .values('date').annotate(visitors=Count('user', distinct=True), opens=Sum('opens'))
    }
    joined = {
        r['d']: r['n'] for r in
        User.objects.filter(is_superuser=False, date_joined__date__gte=start)
        .annotate(d=TruncDate('date_joined')).values('d').annotate(n=Count('id'))
    }
    series = []
    for i in range(days):
        d = start + timedelta(days=i)
        row = per_day.get(d) or {}
        series.append({
            'date': d.isoformat(),
            'visitors': row.get('visitors') or 0,
            'opens': row.get('opens') or 0,
            'new_users': joined.get(d, 0),
        })

    values = [s['visitors'] for s in series]
    peak = max(series, key=lambda s: s['visitors']) if series else None
    today_row = series[-1] if series else {'visitors': 0, 'opens': 0}
    yesterday_row = series[-2] if len(series) > 1 else {'visitors': 0}

    return Response({
        'generated_at': now.isoformat(),
        'active_window_minutes': int(ACTIVE_WINDOW.total_seconds() // 60),
        'summary': {
            'active_now': active_count,
            'logged_in_users': logged_in_users,
            'logged_in_sessions': logged_in_sessions,
            'today_visitors': today_row['visitors'],
            'today_opens': today_row['opens'],
            'yesterday_visitors': yesterday_row['visitors'],
            'avg_visitors': round(sum(values) / len(values), 1) if values else 0,
            'peak': {'date': peak['date'], 'visitors': peak['visitors']} if peak and peak['visitors'] else None,
            'total_users': User.objects.filter(is_superuser=False, is_active=True).count(),
        },
        'days': days,
        'series': series,
        'active_users': active,
    })
