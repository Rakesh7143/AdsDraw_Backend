"""
Admin: user activity timeline, data clearing (with financial records protected),
platform cleanup and the draw status card.
"""
import logging
from datetime import datetime, time, timedelta

from django.contrib.auth import get_user_model
from django.db import transaction
from django.utils import timezone
from rest_framework.decorators import api_view, permission_classes
from rest_framework.response import Response
from rest_framework_simplejwt.token_blacklist.models import OutstandingToken

from .admin_users import ADMIN
from .draw_service import draw_status, maybe_auto_announce
from .security import audit
from .models import (
    OTP, AdWatch, DailySpin, DeviceFingerprint, ExtraPickChance, PickedNumber, Referral,
    RegistrationOTP, Winner, WinnerAnnouncementSeen, WithdrawalRequest,
)

logger = logging.getLogger(__name__)
User = get_user_model()

ACTIVITY_TYPES = ('pick', 'win', 'ad', 'spin', 'payout', 'referral', 'joined')
SPIN_LABEL = {'none': 'No reward', 'one_chance': '+1 extra pick', 'two_chances': '+2 extra picks', 'fifty_rupees': '₹50'}


def _aware(d, t=time(12, 0)):
    """DateFields have no time: place them at noon local so they sort sensibly."""
    return timezone.make_aware(datetime.combine(d, t), timezone.get_current_timezone())


def _who(u):
    return {'id': u.id, 'username': u.username, 'name': u.get_full_name() or u.username}


def build_activity(user=None, types=None, since=None, limit=60, before=None):
    """Merge events from several tables into one newest-first timeline."""
    types = set(types or ACTIVITY_TYPES)
    per = limit + 1
    events = []

    def scoped(qs, field='user'):
        qs = qs.filter(**{field: user}) if user else qs
        return qs

    if 'pick' in types or 'win' in types:
        qs = scoped(PickedNumber.objects.select_related('user'))
        if since:
            qs = qs.filter(submitted_at__gte=since)
        if before:
            qs = qs.filter(submitted_at__lt=before)
        for p in qs.order_by('-submitted_at')[:per]:
            if 'pick' in types:
                events.append({'type': 'pick', 'at': p.submitted_at, 'user': _who(p.user),
                               'title': f'Picked #{p.picked_number}', 'detail': p.watch_date.strftime('%d %b %Y'),
                               'amount': None, 'tone': 'primary', 'icon': 'locate'})
    if 'win' in types:
        qs = scoped(Winner.objects.select_related('user', 'result'))
        if since:
            qs = qs.filter(created_at__gte=since)
        if before:
            qs = qs.filter(created_at__lt=before)
        for w in qs.order_by('-created_at')[:per]:
            events.append({'type': 'win', 'at': w.created_at, 'user': _who(w.user),
                           'title': f'Won with #{w.winning_number}', 'detail': 'Prize credited' if w.credited else 'Prize pending',
                           'amount': float(w.prize_amount), 'tone': 'success', 'icon': 'trophy'})
    if 'ad' in types:
        qs = scoped(AdWatch.objects.select_related('user'))
        if since:
            qs = qs.filter(watched_at__gte=since)
        if before:
            qs = qs.filter(watched_at__lt=before)
        for a in qs.order_by('-watched_at')[:per]:
            events.append({'type': 'ad', 'at': a.watched_at, 'user': _who(a.user),
                           'title': 'Watched an ad' if a.is_completed else 'Ad started',
                           'detail': f'{a.ad_duration}s' if a.ad_duration else '', 'amount': None,
                           'tone': 'warning', 'icon': 'play-circle'})
    if 'spin' in types:
        qs = scoped(DailySpin.objects.select_related('user'))
        if since:
            qs = qs.filter(created_at__gte=since)
        if before:
            qs = qs.filter(created_at__lt=before)
        for sp in qs.order_by('-created_at')[:per]:
            events.append({'type': 'spin', 'at': sp.created_at, 'user': _who(sp.user),
                           'title': 'Spun the wheel', 'detail': SPIN_LABEL.get(sp.reward, sp.reward),
                           'amount': None, 'tone': 'info', 'icon': 'aperture'})
    if 'payout' in types:
        qs = scoped(WithdrawalRequest.objects.select_related('user'))
        if since:
            qs = qs.filter(updated_at__gte=since)
        if before:
            qs = qs.filter(created_at__lt=before)
        for wr in qs.order_by('-created_at')[:per]:
            events.append({'type': 'payout', 'at': wr.created_at, 'user': _who(wr.user),
                           'title': 'Requested withdrawal', 'detail': wr.status.capitalize(),
                           'amount': float(wr.amount), 'tone': {'paid': 'success', 'rejected': 'danger', 'approved': 'info'}.get(wr.status, 'warning'),
                           'icon': 'card'})
            if wr.paid_at and (not before or wr.paid_at < before):
                events.append({'type': 'payout', 'at': wr.paid_at, 'user': _who(wr.user), 'title': 'Withdrawal paid',
                               'detail': 'Proof uploaded', 'amount': float(wr.amount), 'tone': 'success', 'icon': 'checkmark-done'})
    if 'referral' in types:
        qs = Referral.objects.select_related('referrer', 'referred_user')
        if user:
            qs = qs.filter(referrer=user) | qs.filter(referred_user=user)
        if since:
            qs = qs.filter(created_at__gte=since)
        if before:
            qs = qs.filter(created_at__lt=before)
        for r in qs.order_by('-created_at')[:per]:
            events.append({'type': 'referral', 'at': r.created_at, 'user': _who(r.referrer),
                           'title': f'Invited {r.referred_user.username}', 'detail': 'Bonus earned' if r.activity_reward_paid else f'{r.active_days} active days',
                           'amount': None, 'tone': 'danger', 'icon': 'people'})
    if 'joined' in types:
        qs = User.objects.filter(pk=user.pk) if user else User.objects.all()
        if since:
            qs = qs.filter(date_joined__gte=since)
        if before:
            qs = qs.filter(date_joined__lt=before)
        for u in qs.order_by('-date_joined')[:per]:
            events.append({'type': 'joined', 'at': u.date_joined, 'user': _who(u), 'title': 'Joined Roz Pick',
                           'detail': f'via code {u.refferred_by}' if u.refferred_by else 'Direct sign-up',
                           'amount': None, 'tone': 'default', 'icon': 'person-add'})

    events.sort(key=lambda e: e['at'], reverse=True)
    page = events[:limit]
    has_more = len(events) > limit
    for e in page:
        e['at'] = e['at'].isoformat()
    return page, has_more


@api_view(['GET'])
@permission_classes(ADMIN)
def admin_activity(request):
    """
    GET /api/admin/activity/?user_id=&type=pick,ad&days=7&before=<iso>&limit=60
    """
    user = None
    if request.GET.get('user_id'):
        user = User.objects.filter(pk=request.GET['user_id']).first()
        if not user:
            return Response({'error': 'User not found'}, status=404)
    types = [t for t in (request.GET.get('type') or '').split(',') if t in ACTIVITY_TYPES] or None
    days = request.GET.get('days')
    since = timezone.now() - timedelta(days=int(days)) if days and days.isdigit() and int(days) > 0 else None
    before = None
    if request.GET.get('before'):
        try:
            before = datetime.fromisoformat(request.GET['before'])
        except ValueError:
            return Response({'error': 'Invalid "before" timestamp'}, status=400)
    limit = max(10, min(int(request.GET.get('limit') or 60), 200))

    items, has_more = build_activity(user, types, since, limit, before)

    summary = None
    if user:
        today = timezone.localdate()
        summary = {
            'picks': PickedNumber.objects.filter(user=user).count(),
            'wins': Winner.objects.filter(user=user).count(),
            'ads': AdWatch.objects.filter(user=user, is_completed=True).count(),
            'ads_today': AdWatch.objects.filter(user=user, watch_date=today, is_completed=True).count(),
            'spins': DailySpin.objects.filter(user=user).count(),
            'payouts': WithdrawalRequest.objects.filter(user=user).count(),
            'active_days_30': PickedNumber.objects.filter(user=user, watch_date__gte=today - timedelta(days=30)).values('watch_date').distinct().count(),
        }
    return Response({'success': True, 'items': items, 'has_more': has_more,
                     'next_before': items[-1]['at'] if has_more and items else None, 'summary': summary})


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
    maybe_auto_announce()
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
    from .security import audit, save_settings, settings_payload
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
    return Response({'success': True, 'settings': settings_payload()})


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
