"""
In-app notifications (inbox + unread badge). Phone push can be layered on later: every
notification goes through _create(), which is the single place to also send a push.

Automatic notices: result announced (everyone), you won (winner), payout approved / paid /
rejected (that user). Admins send their own to an audience from Admin › Notifications.

User:   GET  /api/notifications/?page=1          inbox (newest first) + unread_count
        GET  /api/notifications/unread-count/    for the bell badge
        POST /api/notifications/read/            {ids: [...]} or {all: true}
Admin:  GET  /api/admin/notifications/           sent history (grouped per send) + audience sizes
        GET  /api/admin/notifications/?preview=<audience>&usernames=a,b   recipient count
        POST /api/admin/notifications/           {title, body, audience, usernames?, target?}
"""
import logging
import uuid
from datetime import timedelta

from django.contrib.auth import get_user_model
from django.db import transaction
from django.db.models import Count, Exists, Max, Min, OuterRef, Q
from django.utils import timezone
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from .admin_users import ADMIN
from .models import AppVisit, Notification, NotificationRead, PickedNumber, Winner, WithdrawalRequest
from .security import audit

logger = logging.getLogger(__name__)
User = get_user_model()

TARGETS = ('', 'draw', 'games', 'wallet', 'referral', 'winners', 'payouts', 'events', 'profile')
PAGE = 30
FANOUT_BATCH = 1000

AUDIENCES = {
    'all': ('Everyone', 'Every user (one broadcast).'),
    'active_7d': ('Active this week', 'Opened the app in the last 7 days.'),
    'inactive_7d': ('Inactive 7+ days', 'Have not opened the app for a week — win them back.'),
    'never_picked': ('Never picked', 'Signed up but never picked a number.'),
    'winners': ('Past winners', 'Won at least one draw.'),
    'pending_payout': ('Waiting for payout', 'Have a pending or approved withdrawal.'),
    'users': ('Specific users', 'Usernames you type.'),
}


# ── creating ─────────────────────────────────────────────
def _create(rows):
    """Single write path (hook phone push here later)."""
    Notification.objects.bulk_create(rows, batch_size=FANOUT_BATCH)


def notify_user(user, title, body='', kind='system', target=''):
    """One notification for one user, sent after the current transaction commits."""
    def send():
        try:
            _create([Notification(user=user, title=title[:100], body=body[:500], kind=kind, target=target, audience='user')])
        except Exception:
            logger.exception('notify_user failed')
    transaction.on_commit(send)


def notify_everyone(title, body='', kind='system', target='', by=None):
    def send():
        try:
            _create([Notification(user=None, title=title[:100], body=body[:500], kind=kind, target=target,
                                  audience='all', recipients=_audience_qs('all').count(), created_by=by)])
        except Exception:
            logger.exception('notify_everyone failed')
    transaction.on_commit(send)


def _audience_qs(audience, usernames=None):
    qs = User.objects.filter(is_active=True, is_superuser=False)
    week = timezone.now() - timedelta(days=7)
    recent = AppVisit.objects.filter(user=OuterRef('pk'), last_seen__gte=week)
    if audience == 'active_7d':
        return qs.filter(Exists(recent))
    if audience == 'inactive_7d':
        return qs.exclude(Exists(recent))
    if audience == 'never_picked':
        return qs.exclude(Exists(PickedNumber.objects.filter(user=OuterRef('pk'))))
    if audience == 'winners':
        return qs.filter(Exists(Winner.objects.filter(user=OuterRef('pk'))))
    if audience == 'pending_payout':
        return qs.filter(Exists(WithdrawalRequest.objects.filter(user=OuterRef('pk'), status__in=('pending', 'approved'))))
    if audience == 'users':
        names = [n.strip().lstrip('@') for n in (usernames or []) if n and n.strip()]
        return qs.filter(username__in=names) if names else qs.none()
    return qs


def send_to_audience(title, body, audience, *, usernames=None, target='', by=None):
    """Returns (batch_id, recipients)."""
    batch = uuid.uuid4()
    if audience == 'all':
        n = _audience_qs('all').count()
        _create([Notification(batch=batch, user=None, title=title, body=body, kind='admin', target=target,
                              audience='all', recipients=n, created_by=by)])
        return batch, n
    ids = list(_audience_qs(audience, usernames).values_list('pk', flat=True))
    rows = [Notification(batch=batch, user_id=i, title=title, body=body, kind='admin', target=target,
                         audience=audience, recipients=len(ids), created_by=by) for i in ids]
    _create(rows)
    return batch, len(ids)


# ── reading (user) ───────────────────────────────────────
def _visible(user):
    return Notification.objects.filter(Q(user=user) | Q(user__isnull=True, created_at__gte=user.date_joined - timedelta(minutes=1)))


def unread_count(user):
    return _visible(user).exclude(reads__user=user).count()


@api_view(['GET'])
@permission_classes([IsAuthenticated])
def my_notifications(request):
    try:
        page = max(1, int(request.GET.get('page') or 1))
    except ValueError:
        page = 1
    qs = _visible(request.user).annotate(
        is_read=Exists(NotificationRead.objects.filter(user=request.user, notification=OuterRef('pk')))
    )
    rows = list(qs[(page - 1) * PAGE: page * PAGE + 1])
    return Response({
        'success': True,
        'unread_count': unread_count(request.user),
        'has_more': len(rows) > PAGE,
        'items': [{
            'id': n.id, 'kind': n.kind, 'title': n.title, 'body': n.body, 'target': n.target,
            'created_at': n.created_at.isoformat(), 'read': n.is_read,
        } for n in rows[:PAGE]],
    })


@api_view(['GET'])
@permission_classes([IsAuthenticated])
def my_unread_count(request):
    return Response({'success': True, 'unread_count': unread_count(request.user)})


@api_view(['POST'])
@permission_classes([IsAuthenticated])
def mark_read(request):
    user = request.user
    qs = _visible(user).exclude(reads__user=user)
    if not request.data.get('all'):
        ids = [i for i in (request.data.get('ids') or []) if str(i).isdigit()]
        qs = qs.filter(pk__in=ids)
    NotificationRead.objects.bulk_create([NotificationRead(user=user, notification=n) for n in qs], ignore_conflicts=True)
    return Response({'success': True, 'unread_count': unread_count(user)})


# ── admin ────────────────────────────────────────────────
@api_view(['GET', 'POST'])
@permission_classes(ADMIN)
def admin_notifications(request):
    if request.method == 'POST':
        d = request.data
        title = (d.get('title') or '').strip()
        body = (d.get('body') or '').strip()
        audience = d.get('audience') or 'all'
        target = d.get('target') or ''
        usernames = d.get('usernames') or []
        if isinstance(usernames, str):
            usernames = [u for u in usernames.replace('\n', ',').split(',')]
        errors = {}
        if not title:
            errors['title'] = 'Add a title.'
        elif len(title) > 100:
            errors['title'] = 'Max 100 characters.'
        if len(body) > 500:
            errors['body'] = 'Max 500 characters.'
        if audience not in AUDIENCES:
            errors['audience'] = 'Unknown audience.'
        if target not in TARGETS:
            errors['target'] = 'Unknown screen.'
        if errors:
            return Response({'success': False, 'error': 'Please fix the highlighted fields.', 'errors': errors}, status=400)
        batch, n = send_to_audience(title, body, audience, usernames=usernames, target=target, by=request.user)
        if not n:
            return Response({'success': False, 'error': 'Nobody matches this audience.', 'errors': {'audience': 'No recipients.'}}, status=400)
        audit(request, 'notification.send', summary=f'Sent “{title}” to {AUDIENCES[audience][0]} ({n})', audience=audience, recipients=n)
        return Response({'success': True, 'batch': str(batch), 'recipients': n})

    if request.GET.get('preview'):
        aud = request.GET['preview']
        names = [u for u in (request.GET.get('usernames') or '').split(',') if u]
        found = list(_audience_qs(aud, names).values_list('username', flat=True)[:50]) if aud == 'users' else None
        return Response({'success': True, 'audience': aud, 'recipients': _audience_qs(aud, names).count() if aud in AUDIENCES else 0,
                         'found': found})

    sends = (Notification.objects.filter(kind='admin').values('batch')
             .annotate(at=Max('created_at'), first=Min('id'), rows=Count('id'))
             .order_by('-at')[:40])
    firsts = {n.id: n for n in Notification.objects.filter(id__in=[s['first'] for s in sends]).select_related('created_by')}
    reads = dict(NotificationRead.objects.filter(notification__batch__in=[s['batch'] for s in sends])
                 .values('notification__batch').annotate(c=Count('id')).values_list('notification__batch', 'c'))
    history = []
    for s in sends:
        n = firsts[s['first']]
        history.append({
            'batch': str(s['batch']), 'title': n.title, 'body': n.body, 'target': n.target,
            'audience': n.audience, 'audience_label': AUDIENCES.get(n.audience, (n.audience,))[0],
            'recipients': n.recipients, 'read': reads.get(s['batch'], 0),
            'sent_at': n.created_at.isoformat(), 'by': n.created_by.username if n.created_by else 'system',
        })
    automatic = (Notification.objects.exclude(kind='admin').filter(created_at__gte=timezone.now() - timedelta(days=7))
                 .values('kind').annotate(c=Count('id')))
    return Response({
        'success': True,
        'audiences': [{'key': k, 'label': v[0], 'help': v[1], 'recipients': _audience_qs(k).count() if k != 'users' else None}
                      for k, v in AUDIENCES.items()],
        'history': history,
        'automatic_7d': {r['kind']: r['c'] for r in automatic},
    })
