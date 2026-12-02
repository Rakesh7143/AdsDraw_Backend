"""
User account & trust endpoints:
  public app config (maintenance, support, fair-play rules), change password,
  login activity, log out everywhere, download my data, delete my account,
  public result history.
"""
import logging
from datetime import timedelta

from django.conf import settings
from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError as DjangoValidationError
from django.db import transaction
from django.db.models import F

from .cache_sync import invalidate_user
from django.utils import timezone
from rest_framework.decorators import api_view, permission_classes, throttle_classes
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response
from rest_framework.throttling import AnonRateThrottle
from rest_framework_simplejwt.token_blacklist.models import BlacklistedToken, OutstandingToken
from rest_framework_simplejwt.tokens import RefreshToken

from .models import (
    AdWatch, DailySpin, LoginEvent, PickedNumber, Referral, Result, UserLocation, Wallet, Winner, WithdrawalRequest,
)
from . import mail_outbox, mailer
from .auth_tokens import access_for
from .prize_split import tiers_payload
from .security import client_ip, conf, settings_payload

logger = logging.getLogger(__name__)


def _logout_everywhere(user, keep_jti=None):
    for token in OutstandingToken.objects.filter(user=user):
        if keep_jti and token.jti == keep_jti:
            continue
        BlacklistedToken.objects.get_or_create(token=token)


# ── public config ────────────────────────────────────────
@api_view(['GET'])
@permission_classes([AllowAny])
@throttle_classes([AnonRateThrottle])
def app_config(request):
    """Everything the app needs before login: maintenance, min version, support, fair-play rules."""
    cfg = {item['key']: item['value'] for item in settings_payload(public_only=True)}
    auto_at = f"{cfg['RESULT_ANNOUNCE_HOUR']:02d}:{cfg['RESULT_ANNOUNCE_MINUTE']:02d}"
    return Response({
        'success': True,
        'server_time': timezone.now().isoformat(),
        'maintenance': {'enabled': cfg['MAINTENANCE_MODE'], 'message': cfg['MAINTENANCE_MESSAGE']},
        'min_app_version': cfg['MIN_APP_VERSION'],
        'app_version': cfg['APP_VERSION_NAME'],  # display version set by the admin ('' = use the installed one)
        'broadcast': cfg['BROADCAST_MESSAGE'],
        'support': {'email': cfg['SUPPORT_EMAIL_PUBLIC'], 'hours': cfg['SUPPORT_HOURS'],
                    'payout_sla_hours': cfg['PAYOUT_SLA_HOURS']},
        'company': {'name': cfg['COMPANY_NAME'], 'address': cfg['COMPANY_ADDRESS'], 'gstin': cfg['COMPANY_GSTIN'],
                    'grievance_officer': cfg['GRIEVANCE_OFFICER']},
        'ads': {
            'auto_enabled': cfg['AUTO_ADS_ENABLED'],
            'interval_minutes': cfg['AUTO_AD_INTERVAL_MINUTES'],
            'max_per_day': cfg['AUTO_AD_MAX_PER_DAY'],
            'open_delay_seconds': cfg['AUTO_AD_OPEN_DELAY_SECONDS'],
        },
        'rules': {
            'pick_close_hour': cfg['PICK_CLOSE_HOUR'],
            'pick_close_minute': cfg['PICK_CLOSE_MINUTE'],
            'pick_close_time': f"{cfg['PICK_CLOSE_HOUR']:02d}:{cfg['PICK_CLOSE_MINUTE']:02d}",  # HH:MM result time
            'number_range': [settings.PICK_NUMBER_MIN, settings.PICK_NUMBER_MAX],
            # when players can expect the result - never how the number is chosen or whether it is automatic
            'result_time': auto_at,
            'winner_share_percent': cfg['WINNER_SHARE_PERCENT'],
            'prize_tiers': tiers_payload(),  # tiered split by who picked first, see app/prize_split.py
            'min_withdrawal': cfg['MIN_WITHDRAWAL_AMOUNT'],
            'ads_for_daily_pick': cfg['DAILY_AD_LIMIT'],
            'referral': {
                'signup_bonus': cfg['REFERRAL_REGISTRATION_BONUS'],
                'active_bonus': cfg['REFERRAL_ACTIVITY_BONUS'],
                'active_days': cfg['REFERRAL_ACTIVE_DAYS_REQUIRED'],
                'first_withdrawal_bonus': cfg['REFERRAL_FIRST_WITHDRAWAL_BONUS'],
            },
        },
    })


@api_view(['GET'])
@permission_classes([IsAuthenticated])
def result_history(request):
    """Public record of every announced draw (number, winners, amount actually paid)."""
    results = Result.objects.filter(status='announced').order_by('-date')[:60]
    return Response({'success': True, 'results': [{
        'date': r.date.isoformat(),
        'winning_number': r.winning_number,
        'prize_pool': float(r.prize_pool),
        'winners': r.total_winners,
        'paid': float(r.total_distributed),
        'announced_at': r.announced_at.isoformat() if r.announced_at else None,
    } for r in results]})


# ── password ─────────────────────────────────────────────
@api_view(['POST'])
@permission_classes([IsAuthenticated])
def change_password(request):
    """POST {current_password, new_password, logout_others?} -> fresh tokens for this device."""
    user = request.user
    current = request.data.get('current_password') or ''
    new = request.data.get('new_password') or ''
    if user.has_usable_password() and not user.check_password(current):
        return Response({'error': 'Current password is incorrect.', 'errors': {'current_password': ['Incorrect password.']}}, status=400)
    if current and current == new:
        return Response({'error': 'Choose a different password.', 'errors': {'new_password': ['Same as current password.']}}, status=400)
    try:
        validate_password(new, user=user)
    except DjangoValidationError as e:
        return Response({'error': 'Password is not strong enough.', 'errors': {'new_password': list(e.messages)}}, status=400)

    user.set_password(new)
    user.save(update_fields=['password'])
    signed_out = request.data.get('logout_others', True) not in (False, 'false', '0')
    if signed_out:
        _logout_everywhere(user)
    mailer.password_changed(user, request, signed_out=signed_out)
    refresh = RefreshToken.for_user(user)
    return Response({'success': True, 'message': 'Password changed.', 'access': str(access_for(refresh)), 'refresh': str(refresh)})


# ── location (phone) ─────────────────────────────────────
@api_view(['POST'])
@permission_classes([IsAuthenticated])
def my_location(request):
    """POST {city, region, country, country_code} — place names from the phone, only when the user
    allowed location access. Coordinates are never sent or stored."""
    from .geo import save_gps_location
    data = request.data if isinstance(request.data, dict) else {}
    saved = save_gps_location(request.user, data)
    if not saved:
        return Response({'error': 'No location details were sent.'}, status=400)
    return Response({'success': True, 'location': saved})


# ── sessions ─────────────────────────────────────────────
@api_view(['GET'])
@permission_classes([IsAuthenticated])
def login_activity(request):
    events = LoginEvent.objects.filter(user=request.user)[:20]
    here = client_ip(request)
    return Response({'success': True, 'events': [{
        'id': e.id, 'at': e.created_at.isoformat(), 'method': e.method, 'device': e.device or 'Unknown device',
        'ip': e.ip, 'this_network': bool(here and e.ip == here),
    } for e in events]})


@api_view(['POST'])
@permission_classes([IsAuthenticated])
def logout_all(request):
    """Sign out every device. The caller gets fresh tokens so this device stays signed in."""
    _logout_everywhere(request.user)
    mailer.signed_out_everywhere(request.user, request)
    refresh = RefreshToken.for_user(request.user)
    return Response({'success': True, 'message': 'Signed out of all other devices.',
                     'access': str(access_for(refresh)), 'refresh': str(refresh)})


# ── my data ──────────────────────────────────────────────
@api_view(['GET'])
@permission_classes([IsAuthenticated])
def export_my_data(request):
    u = request.user
    wallet = Wallet.objects.filter(user=u).first()
    return Response({
        'exported_at': timezone.now().isoformat(),
        'profile': {'username': u.username, 'first_name': u.first_name, 'last_name': u.last_name, 'email': u.email,
                    'phone_number': u.phone_number, 'referral_code': u.referral_id, 'referred_by': u.refferred_by,
                    'joined': u.date_joined.isoformat()},
        'wallet': {'balance': str(wallet.available_balance), 'total_earned': str(wallet.total_earned),
                   'total_withdrawn': str(wallet.total_withdrawn), 'upi_id': wallet.upi_id} if wallet else None,
        'picks': [{'date': p.watch_date.isoformat(), 'number': p.picked_number, 'won': p.is_winner, 'prize': str(p.prize_amount)}
                  for p in PickedNumber.objects.filter(user=u).order_by('-watch_date')],
        'wins': [{'date': w.result.date.isoformat(), 'number': w.winning_number, 'prize': str(w.prize_amount)}
                 for w in Winner.objects.filter(user=u).select_related('result')],
        'withdrawals': [{'date': w.created_at.isoformat(), 'amount': str(w.amount), 'status': w.status}
                        for w in WithdrawalRequest.objects.filter(user=u).order_by('-created_at')],
        'referrals': [{'username': r.referred_user.username, 'joined': r.created_at.isoformat()}
                      for r in Referral.objects.filter(referrer=u).select_related('referred_user')],
        'ads_watched': AdWatch.objects.filter(user=u, is_completed=True).count(),
        'spins': DailySpin.objects.filter(user=u).count(),
        'logins': [{'at': e.created_at.isoformat(), 'device': e.device, 'ip': e.ip} for e in LoginEvent.objects.filter(user=u)[:20]],
    })


@api_view(['POST'])
@permission_classes([IsAuthenticated])
def delete_account(request):
    """
    POST {password?, confirm: "DELETE"}
    Anonymises the account and blocks login. Financial records (wallet history,
    withdrawals, prizes) are kept as required for accounting, without personal details.
    """
    user = request.user
    if (request.data.get('confirm') or '').strip().upper() != 'DELETE':
        return Response({'error': 'Type DELETE to confirm.'}, status=400)
    if user.has_usable_password() and not user.check_password(request.data.get('password') or ''):
        return Response({'error': 'Password is incorrect.', 'errors': {'password': ['Incorrect password.']}}, status=400)
    if user.is_superuser:
        return Response({'error': 'Admins delete their account from Admin › Admins › My account.'}, status=403)
    if WithdrawalRequest.objects.filter(user=user, status__in=('pending', 'approved')).exists():
        return Response({'error': 'You have a withdrawal in progress. Wait until it is paid or rejected.'}, status=400)

    email, name = user.email, (user.first_name or user.username)
    wallet = Wallet.objects.filter(user=user).first()
    balance = wallet.available_balance if wallet else 0
    uid = anonymise_account(user)
    mailer.account_deleted(email, name, balance)
    logger.info('User %s deleted their account', uid)
    return Response({'success': True, 'message': 'Your account has been deleted.'})


def anonymise_account(user):
    """
    Deletes an account the way the app does it: personal details removed, login blocked,
    signed out everywhere. Financial records stay (without personal details). Returns the id.
    """
    with transaction.atomic():
        uid = user.pk
        mail_outbox.forget(user.email)  # unsent mail holds personal details
        if user.profile_pic:
            user.profile_pic.delete(save=False)
        user.username = f'deleted_{uid}'
        user.first_name = ''
        user.last_name = ''
        user.email = None
        user.phone_number = None
        user.profile_pic = None
        user.is_active = False
        user.is_staff = False
        user.is_superuser = False
        user.set_unusable_password()
        user.save()
        wallet = Wallet.objects.filter(user=user).first()
        if wallet and wallet.upi_scanner:
            wallet.upi_scanner.delete(save=False)  # the QR image itself, not only the reference to it
        Wallet.objects.filter(user=user).update(upi_id=None, upi_scanner=None)
        invalidate_user(uid)  # .update() skips signals - drop the cached profile (it holds the UPI ID) ourselves
        LoginEvent.objects.filter(user=user).delete()
        UserLocation.objects.filter(user=user).delete()
        _logout_everywhere(user)
    return uid



@api_view(['GET'])
@permission_classes([IsAuthenticated])
def winners_day(request):
    """
    GET /api/winners/day/?date=YYYY-MM-DD

    Returns:
    1. Genuine winners first.
    2. Generated winners after genuine winners.
    3. Combined prize amount in paid_to_players.
    4. Separate genuine and generated prize totals.

    Generated winners are displayed but never receive actual wallet credits.
    """

    from datetime import datetime
    from decimal import Decimal
    from django.db.models import F
    from .models import FakeWinner

    date_str = request.GET.get('date')

    try:
        day = (
            datetime.strptime(date_str, '%Y-%m-%d').date()
            if date_str else timezone.localdate()
        )
    except ValueError:
        return Response(
            {'error': 'Invalid date. Use YYYY-MM-DD.'},
            status=400
        )

    result = Result.objects.filter(date=day).first()

    if not result or result.status != 'announced':
        return Response({
            'success': True,
            'date': day.isoformat(),
            'announced': False,
            'winning_number': None,
            'prize_pool': None,
            'winners': [],
            'totals': {
                'real_winners': 0,
                'paid_to_players': 0.00,
                'generated_entries': 0,
                'real_paid': 0.00,
                'generated_paid': 0.00
            }
        })

    winners = []

    # 1. Fetch genuine winners
    real_winners = list(
        Winner.objects.filter(result=result)
        .select_related('user')
        .order_by(
            F('rank').asc(nulls_last=True),
            '-prize_amount',
            'created_at'
        )
    )

    # 2. Count genuine winners
    real_count = len(real_winners)

    # 3. Fetch generated winners
    fake_winners = []

    if conf('SHOW_GENERATED_WINNERS'):
        fake_winners = list(
            FakeWinner.objects.filter(result=result)
            .order_by('rank')
        )

    # 4. Calculate prize amounts
    real_paid = sum(
        (w.prize_amount for w in real_winners),
        Decimal('0.00')
    )

    generated_paid = sum(
        (f.prize_amount for f in fake_winners),
        Decimal('0.00')
    )

    # Combined amount for display
    paid = real_paid + generated_paid

    # 5. Add genuine winners first
    for w in real_winners:

        name = w.user.get_full_name() or w.user.username

        winners.append({
            'key': f'real_{w.id}',
            'kind': 'real',
            'name': name,
            'initials': name[:2].upper(),
            'prize_amount': float(w.prize_amount),
            'rank': w.rank,
            'credited': w.credited,
            'is_you': w.user_id == request.user.id
        })

    # 6. Add generated winners after genuine winners
    for f in fake_winners:

        winners.append({
            'key': f'generated_{f.id}',
            'kind': 'generated',
            'name': f.name,
            'initials': f.name[:2].upper(),
            'prize_amount': float(f.prize_amount),
            'rank': f.rank,
            'credited': False,
            'is_you': False
        })

    # 7. Return response
    return Response({
        'success': True,
        'date': day.isoformat(),
        'announced': True,
        'winning_number': result.winning_number,
        'prize_pool': float(result.prize_pool),
        'winners': winners,
        'totals': {
            # 'real_winners': real_count,
            'paid_to_players': round(float(paid), 2),
            'generated_entries': len(fake_winners),
            # 'real_paid': round(float(real_paid), 2),
            # 'generated_paid': round(float(generated_paid), 2)
        }
    })


