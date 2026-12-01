import hashlib
import json
import logging
import os
import random
import re
import secrets
import threading
import uuid
from datetime import datetime, time, timedelta
from decimal import Decimal, InvalidOperation

from django.conf import settings
from django.contrib.auth import get_user_model
from django.contrib.auth.hashers import make_password
from django.contrib.auth.password_validation import validate_password
from django.core.cache import cache
from django.core.exceptions import ValidationError as DjangoValidationError
from django.core.paginator import Paginator
from django.db import IntegrityError, transaction
from django.db.models import Count, F, Max, Min, Q, Sum
from django.http import JsonResponse
from django.utils import timezone
from faker import Faker
from rest_framework import status
from rest_framework.decorators import api_view, permission_classes, throttle_classes
from rest_framework.pagination import PageNumberPagination
from rest_framework.permissions import AllowAny, BasePermission, IsAuthenticated
from rest_framework.response import Response
from rest_framework_simplejwt.token_blacklist.models import BlacklistedToken, OutstandingToken
from rest_framework_simplejwt.tokens import RefreshToken
from google.auth.transport import requests as google_requests
from google.oauth2 import id_token as google_id_token

from . import mail_outbox, mailer
from .auth_tokens import access_for
from .cache_keys import CacheKeys
from .draw_service import DrawError, maybe_auto_announce, pick_close_time, publish_result
from .models import *
from .serializers import *
from .services import (
    ServiceError,
    approve_withdrawal,
    create_withdrawal_request,
    mark_withdrawal_paid,
    process_referral_bonus,
    record_referral_activity,
    referral_earnings_total,
    referral_link_window_open,
    reject_withdrawal_request,
)
from .security import audit, conf, record_login
from .throttles import (
    clear_failed_logins,
    is_locked_out,
    register_failed_login,
    LoginRateThrottle,
    OTPRateThrottle,
    PasswordResetRateThrottle,
    RegisterRateThrottle,
    SupportRateThrottle,
)


logger = logging.getLogger(__name__)

User = get_user_model()

# Business constants (configured in settings.py)
REGISTRATION_BONUS = conf('REFERRAL_REGISTRATION_BONUS')
ACTIVITY_BONUS = conf('REFERRAL_ACTIVITY_BONUS')
ACTIVE_DAYS_REQUIRED = conf('REFERRAL_ACTIVE_DAYS_REQUIRED')

GENERIC_ERROR = 'Something went wrong. Please try again later.'
UPI_ID_PATTERN = re.compile(r'^[a-zA-Z0-9.\-_]{2,256}@[a-zA-Z]{2,64}$')
ALLOWED_IMAGE_EXTENSIONS = {'.jpg', '.jpeg', '.png', '.webp'}
MAX_UPI_IMAGE_SIZE = 5 * 1024 * 1024  # 5MB
MAX_SUPPORT_MESSAGE_LENGTH = 5000


# ===== Small helpers =====

def service_error_response(exc):
    return Response({'success': False, 'error': exc.message}, status=exc.status_code)


def generate_otp():
    """Cryptographically secure 6-digit code."""
    return f"{secrets.randbelow(10 ** 6):06d}"


def parse_int(value):
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def parse_amount(value):
    """Parse a positive money amount with at most 2 decimal places, else None."""
    try:
        amount = Decimal(str(value).strip())
        # quantize() raises for absurdly large numbers such as 1e40
        if not amount.is_finite() or amount <= 0 or amount != amount.quantize(Decimal('0.01')):
            return None
    except (InvalidOperation, TypeError, ValueError):
        return None
    return amount


def bounded_int(value, default, minimum, maximum):
    number = parse_int(value)
    if number is None:
        return default
    return max(minimum, min(number, maximum))


def daily_ad_limit(extra):
    """Normal daily ads plus any ads required to unlock spin-wheel extra picks."""
    return conf('DAILY_AD_LIMIT') + (extra.ads_required if extra else 0)


def user_initials(user):
    if user.first_name and user.last_name:
        return (user.first_name[0] + user.last_name[0]).upper()
    return (user.username or '??')[:2].upper()


def device_registration_error(fingerprint):
    """Return an error message if this device may not create another account, else None."""
    fingerprint = (fingerprint or '').strip()
    if not fingerprint:
        if conf('REQUIRE_DEVICE_FINGERPRINT'):
            return 'Device verification failed. Please update the app and try again.'
        return None
    if len(fingerprint) > 500:
        return 'Invalid device fingerprint.'

    device = DeviceFingerprint.objects.filter(fingerprint=fingerprint).first()
    if not device:
        return None
    if device.registration_count >= conf('DEVICE_MAX_ACCOUNTS'):
        return 'Too many accounts from this device.'
    cooldown = timedelta(hours=conf('DEVICE_REGISTRATION_COOLDOWN_HOURS'))
    if device.last_registered_at and timezone.now() - device.last_registered_at < cooldown:
        return 'An account was created from this device recently. Please try again later.'
    return None


def lock_device(fingerprint):
    """
    Lock the device's row and check its limits again. Call inside the transaction that creates the
    account (and record_device_registration in the same one), so parallel sign-ups from one device
    can't all pass the check before any of them is counted. Returns an error message or None.
    """
    fingerprint = (fingerprint or '').strip()
    if fingerprint and len(fingerprint) <= 500:
        DeviceFingerprint.objects.get_or_create(fingerprint=fingerprint, defaults={'registration_count': 0})
        DeviceFingerprint.objects.select_for_update().get(fingerprint=fingerprint)
    return device_registration_error(fingerprint)


def record_device_registration(fingerprint, user):
    fingerprint = (fingerprint or '').strip()
    if not fingerprint or len(fingerprint) > 500:
        return
    now = timezone.now()
    device, created = DeviceFingerprint.objects.get_or_create(
        fingerprint=fingerprint,
        defaults={'user': user, 'registration_count': 1, 'last_registered_at': now},
    )
    if not created:
        DeviceFingerprint.objects.filter(pk=device.pk).update(
            user=user,
            registration_count=F('registration_count') + 1,
            last_registered_at=now,
        )


def token_response(user, message, status_code):
    refresh = RefreshToken.for_user(user)
    return Response({
        'status': 'success',
        'message': message,
        'user': {
            'id': user.id,
            'username': user.username,
            'email': user.email,
            'first_name': user.first_name,
            'referral_id': user.referral_id,
        },
        'access': str(access_for(refresh)),
        'refresh': str(refresh),
    }, status=status_code)


def blacklist_user_tokens(user):
    """Log the user out everywhere (used after a password reset)."""
    for token in OutstandingToken.objects.filter(user=user):
        BlacklistedToken.objects.get_or_create(token=token)


# Per email address, whatever IP the requests come from
OTP_SENDS_PER_HOUR = 5
OTP_WRONG_PER_DAY = 20


def otp_limit_reached(model, email):
    """True when this address has had too many codes sent, or too many wrong guesses (old codes are kept for this)."""
    now = timezone.now()
    codes = model.objects.filter(email__iexact=email)
    if codes.filter(created_at__gte=now - timedelta(hours=1)).count() >= OTP_SENDS_PER_HOUR:
        return True
    wrong = codes.filter(created_at__gte=now - timedelta(hours=24)).aggregate(n=Sum('attempts'))['n'] or 0
    return wrong >= OTP_WRONG_PER_DAY


def _registration_key(registration_id):
    return hashlib.sha256(str(registration_id or '').encode()).hexdigest()


def consume_otp(model, email, code, registration_id=None):
    """
    Validate an OTP for `email`. Wrong codes count as attempts; after
    OTP_MAX_ATTEMPTS the code is dead. Returns (otp, error_message).
    With `registration_id`, only the sign-up started with that id is considered.
    Must be called inside transaction.atomic().
    """
    codes = (
        model.objects.select_for_update()
        .filter(email__iexact=email, is_used=False)
        .order_by('-created_at')
    )
    if registration_id is None:
        otp = codes.first()
    else:
        wanted = _registration_key(registration_id)
        otp = next((o for o in codes if secrets.compare_digest(json.loads(o.user_data).get('registration_key') or '', wanted)), None)
    if not otp:
        return None, 'Invalid OTP'
    if not otp.is_valid():
        return None, 'OTP expired or too many attempts. Please request a new one.'
    if not secrets.compare_digest(otp.code, code):
        otp.attempts += 1
        otp.save(update_fields=['attempts'])
        return None, 'Invalid OTP'
    return otp, None



@api_view(['POST'])
@permission_classes([AllowAny])
@throttle_classes([RegisterRateThrottle])
def register_view(request):
    """
    Legacy one-step registration (no email verification).
    Disabled unless ALLOW_DIRECT_REGISTRATION=True; clients should use
    /api/auth/register/initiate/ + /api/auth/register/verify-otp/.
    POST /api/auth/register/
    """
    if not settings.ALLOW_DIRECT_REGISTRATION:
        return Response({
            'status': 'error',
            'message': 'Please register with email verification (OTP).',
        }, status=status.HTTP_410_GONE)

    fingerprint = request.data.get('device_fingerprint')
    device_error = device_registration_error(fingerprint)
    if device_error:
        return Response({'status': 'error', 'message': device_error}, status=status.HTTP_403_FORBIDDEN)

    serializer = RegisterSerializer(data=request.data)
    if not serializer.is_valid():
        return Response({
            'status': 'error',
            'message': 'Registration failed.',
            'errors': serializer.errors
        }, status=status.HTTP_400_BAD_REQUEST)

    referral_code = serializer.validated_data.get('referral_code')
    try:
        with transaction.atomic():
            device_error = lock_device(fingerprint)
            if device_error:
                return Response({'status': 'error', 'message': device_error}, status=status.HTTP_403_FORBIDDEN)
            user = serializer.save()
            record_device_registration(fingerprint, user)
    except IntegrityError:
        return Response({'status': 'error', 'message': 'Username, email or mobile number already exists.'},
                        status=status.HTTP_400_BAD_REQUEST)

    if referral_code:
        process_referral_bonus(user, referral_code)

    return token_response(user, 'Account created successfully.', status.HTTP_201_CREATED)

@api_view(['POST'])
@permission_classes([AllowAny])
@throttle_classes([RegisterRateThrottle])
def initiate_registration(request):
    """
    Step 1: Validate user details, store them (password hashed) and email an OTP.
    """
    serializer = RegisterSerializer(data=request.data)
    if not serializer.is_valid():
        return Response({'errors': serializer.errors}, status=400)

    data = serializer.validated_data
    email = data.get('email')
    if not email:
        return Response({'error': 'Email is required for registration.'}, status=400)

    device_error = device_registration_error(request.data.get('device_fingerprint'))
    if device_error:
        return Response({'error': device_error}, status=403)

    if otp_limit_reached(RegistrationOTP, email):
        return Response({'error': 'Too many codes were requested for this email. Please try again later.'}, status=429)

    # Only whoever started this sign-up can finish it: the id goes to this app, not into the email. Someone
    # else starting a sign-up with the same email gets their own entry and can't replace this one.
    registration_id = secrets.token_urlsafe(32)

    pending_user = {
        'first_name': data.get('first_name') or '',
        'last_name': data.get('last_name') or '',
        'username': data['username'],
        'email': email,
        'phone_number': data.get('phone_number') or '',
        'referral_code': data.get('referral_code') or '',
        # Never store the raw password
        'password_hash': make_password(data['password']),
        'registration_key': _registration_key(registration_id),
    }

    otp_code = generate_otp()
    reg_otp = RegistrationOTP.objects.create(
        email=email,
        code=otp_code,
        user_data=json.dumps(pending_user)
    )

    try:
        mailer.send_code(email, 'signup', otp_code)
    except Exception:
        logger.exception("Failed to send registration OTP")
        RegistrationOTP.objects.filter(pk=reg_otp.pk).update(is_used=True)
        return Response({'error': 'Failed to send OTP. Please try again.'}, status=500)

    return Response({'success': True, 'message': 'OTP sent to your email.', 'registration_id': registration_id})

@api_view(['POST'])
@permission_classes([AllowAny])
def check_device_fingerprint(request):
    error = device_registration_error(request.data.get('device_fingerprint'))
    if error:
        return Response({'allowed': False, 'error': error}, status=403)
    return Response({'allowed': True})


@api_view(['POST'])
@permission_classes([AllowAny])
@throttle_classes([OTPRateThrottle])
def verify_registration_otp(request):
    """
    Step 2: Verify OTP, create the user account, apply referral and link device fingerprint.
    """
    email = (request.data.get('email') or '').strip().lower()
    code = str(request.data.get('code') or '').strip()
    fingerprint = request.data.get('device_fingerprint')
    registration_id = str(request.data.get('registration_id') or '')

    if not email or not code:
        return Response({'error': 'Email and OTP are required'}, status=400)
    if not registration_id:
        return Response({'error': 'Please update the app, or go back and request a new code.'}, status=400)

    device_error = device_registration_error(fingerprint)
    if device_error:
        return Response({'error': device_error}, status=403)

    try:
        with transaction.atomic():
            reg_otp, error = consume_otp(RegistrationOTP, email, code, registration_id)
            if error:
                return Response({'error': error}, status=400)

            device_error = lock_device(fingerprint)
            if device_error:
                return Response({'error': device_error}, status=403)

            pending = json.loads(reg_otp.user_data)
            password_hash = pending.get('password_hash')
            if not password_hash and pending.get('password'):
                # OTP created before passwords were hashed at step 1
                password_hash = make_password(pending['password'])

            # Details may have been taken by someone else since step 1
            if User.objects.filter(username__iexact=pending['username']).exists():
                return Response({'errors': {'username': ['Username already exists.']}}, status=400)
            if User.objects.filter(email__iexact=pending['email']).exists():
                return Response({'errors': {'email': ['Email already exists.']}}, status=400)
            if pending.get('phone_number') and User.objects.filter(phone_number=pending['phone_number']).exists():
                return Response({'errors': {'phone_number': ['Mobile number already exists.']}}, status=400)

            user = create_user_account(pending, password_hash=password_hash)
            record_device_registration(fingerprint, user)

            reg_otp.is_used = True
            reg_otp.save(update_fields=['is_used'])
    except IntegrityError:
        return Response({'error': 'Username, email or mobile number already exists.'}, status=400)

    referral_code = pending.get('referral_code')
    if referral_code:
        process_referral_bonus(user, referral_code)

    return token_response(user, 'Account created successfully.', status.HTTP_201_CREATED)


@api_view(['GET'])
@permission_classes([IsAuthenticated])
def referred_users_list(request):
    referrals = (
        Referral.objects
        .filter(referrer=request.user)
        .select_related('referred_user')
        .annotate(total_earned=Sum('referralreward__amount'))
        .order_by('-created_at')
    )

    data = []
    for referral in referrals:
        referred_user = referral.referred_user
        data.append({
            'id': referral.id,
            'name': referred_user.get_full_name() or referred_user.username,
            'username': referred_user.username,
            # no 'email': a referrer must not collect the emails of the people they invited
            'earned': float(referral.total_earned or 0),
            'registration_reward_paid': referral.registration_reward_paid,
            'active_days': referral.active_days,
            'required_days': ACTIVE_DAYS_REQUIRED,
            'activity_reward_paid': referral.activity_reward_paid,
            'joined_date': referral.created_at.strftime('%d %b %Y')
        })

    return Response({
        'success': True,
        'count': len(data),
        'referral_code': request.user.referral_id,
        'referred_users': data
    })


@api_view(['POST'])
@permission_classes([AllowAny])
@throttle_classes([LoginRateThrottle])
def login_view(request):
    """
    Login user with username or email
    POST /api/auth/login/
    Locks an account for 15 minutes after 5 wrong passwords (independent of IP).
    """
    identifier = str(request.data.get('login_input') or '')
    if is_locked_out(identifier):
        return Response({
            'status': 'error',
            'message': 'Too many failed attempts. Try again in 15 minutes or reset your password.',
        }, status=status.HTTP_429_TOO_MANY_REQUESTS)

    serializer = LoginSerializer(data=request.data, context={"request": request})

    if serializer.is_valid():
        user = serializer.validated_data['user']
        clear_failed_logins(identifier)
        record_login(request, user, 'password')
        
        # Generate tokens
        refresh = RefreshToken.for_user(user)

        # No Django session here: the app authenticates with JWT only.

        return Response({
            'status': 'success',
            'message': 'Logged in successfully.',
            'user': {
                'id': user.id,
                'username': user.username,
                'email': user.email,
                'first_name': user.first_name,
                'referral_id': user.referral_id,
                'is_staff': user.is_staff, 
                'is_admin': user.is_superuser, 
            },
            'access': str(access_for(refresh)),
            'refresh': str(refresh),
        }, status=status.HTTP_200_OK)
    
    register_failed_login(identifier)
    return Response({
        'status': 'error',
        'message': 'Login failed.',
        'errors': serializer.errors
    }, status=status.HTTP_401_UNAUTHORIZED)

def _unique_username_from_email(email):
    """Build a unique username (max 30 chars) from the email's local part."""
    base = re.sub(r'[^\w.@+-]', '', email.split('@')[0])[:20] or 'user'
    candidate = base
    while User.objects.filter(username__iexact=candidate).exists():
        candidate = f"{base}{secrets.randbelow(10**6):06d}"
    return candidate


def _auth_success_response(user, message, status_code, **extra):
    refresh = RefreshToken.for_user(user)
    return Response({
        'status': 'success',
        'message': message,
        'user': {
            'id': user.id,
            'username': user.username,
            'email': user.email,
            'first_name': user.first_name,
            'referral_id': user.referral_id,
            'is_staff': user.is_staff,
            'is_admin': user.is_superuser,
        },
        'access': str(access_for(refresh)),
        'refresh': str(refresh),
        **extra,
    }, status=status_code)


@api_view(['POST'])
@permission_classes([AllowAny])
@throttle_classes([LoginRateThrottle])
def google_auth_view(request):
    """
    Sign in (or sign up) with a Google ID token from the mobile app.
    POST /api/auth/google/  {id_token, device_fingerprint?, referral_code?}
    """
    token = (request.data.get('id_token') or '').strip()
    if not token:
        return Response({'status': 'error', 'message': 'Google ID token is required.'},
                        status=status.HTTP_400_BAD_REQUEST)

    if not settings.GOOGLE_CLIENT_IDS:
        logger.error('GOOGLE_CLIENT_IDS is not configured; Google sign-in disabled.')
        return Response({'status': 'error', 'message': 'Google sign-in is not available right now.'},
                        status=status.HTTP_503_SERVICE_UNAVAILABLE)

    try:
        # Verifies signature, expiry and issuer; audience is checked below
        # because the app may use several client IDs.
        info = google_id_token.verify_oauth2_token(token, google_requests.Request(), audience=None)
    except ValueError:
        return Response({'status': 'error', 'message': 'Invalid Google sign-in. Please try again.'},
                        status=status.HTTP_401_UNAUTHORIZED)

    if info.get('aud') not in settings.GOOGLE_CLIENT_IDS:
        return Response({'status': 'error', 'message': 'Invalid Google sign-in. Please try again.'},
                        status=status.HTTP_401_UNAUTHORIZED)

    email = (info.get('email') or '').strip().lower()
    if not email or not info.get('email_verified'):
        return Response({'status': 'error', 'message': 'Your Google account email is not verified.'},
                        status=status.HTTP_400_BAD_REQUEST)

    user = User.objects.filter(email__iexact=email).first()
    if user:
        if not user.is_active:
            return Response({'status': 'error', 'message': 'This account has been disabled.'},
                            status=status.HTTP_403_FORBIDDEN)
        if user.is_superuser:
            # Access to a mailbox must not be enough to open the admin console.
            return Response({'status': 'error', 'message': 'Admin accounts sign in with their password.'},
                            status=status.HTTP_403_FORBIDDEN)
        record_login(request, user, 'google')
        return _auth_success_response(user, 'Logged in successfully.', status.HTTP_200_OK,
                                      is_new_user=False)

    # New account: same anti-abuse rules as OTP registration
    fingerprint = request.data.get('device_fingerprint')
    device_error = device_registration_error(fingerprint)
    if device_error:
        return Response({'status': 'error', 'message': device_error}, status=status.HTTP_403_FORBIDDEN)

    try:
        with transaction.atomic():
            device_error = lock_device(fingerprint)
            if device_error:
                return Response({'status': 'error', 'message': device_error}, status=status.HTTP_403_FORBIDDEN)
            user = create_user_account(
                {
                    'username': _unique_username_from_email(email),
                    'email': email,
                    'first_name': (info.get('given_name') or '')[:30],
                    'last_name': (info.get('family_name') or '')[:30],
                },
                raw_password=None,  # Google-only account; set_password(None) makes it unusable
            )
            record_device_registration(fingerprint, user)
    except IntegrityError:
        # Created concurrently by a parallel request: just log that user in
        user = User.objects.filter(email__iexact=email, is_active=True, is_superuser=False).first()
        if not user:
            return Response({'status': 'error', 'message': 'Could not create account. Please try again.'},
                            status=status.HTTP_400_BAD_REQUEST)
        return _auth_success_response(user, 'Logged in successfully.', status.HTTP_200_OK,
                                      is_new_user=False)

    referral_code = (request.data.get('referral_code') or '').strip()
    if referral_code:
        process_referral_bonus(user, referral_code)

    record_login(request, user, 'google')

    return _auth_success_response(user, 'Account created successfully.', status.HTTP_201_CREATED,
                                  is_new_user=True)

# ===== Custom Permission Class =====
class IsSuperUser(BasePermission):
    """
    Allow access only to superusers
    """
    def has_permission(self, request, view):
        return bool(request.user and request.user.is_authenticated and request.user.is_superuser)

# ===== Admin Dashboard Summary =====
@api_view(['GET'])
@permission_classes([IsAuthenticated, IsSuperUser])
def admin_dashboard_api(request):
    total_users = User.objects.count()
    total_picks = PickedNumber.objects.count()
    today = timezone.localdate()
    today_picks = PickedNumber.objects.filter(watch_date=today).count()
    total_winners = Winner.objects.count()
    total_prize_distributed = Winner.objects.aggregate(total=Sum('prize_amount'))['total'] or 0.0
    data = {
        'total_users': total_users,
        'total_picks': total_picks,
        'today_picks': today_picks,
        'total_winners': total_winners,
        'total_prize_distributed': float(total_prize_distributed),
    }
    from .presence import live_counts  # local import: presence imports admin_users
    try:
        data.update(live_counts())  # active_now, logged_in_users, today_visitors
    except Exception:
        logger.exception('live_counts failed')
    return Response(data, status=status.HTTP_200_OK)


# ===== List / delete users: moved to admin_users.manage_users_api =====

# ===== Get All Picked Numbers (admin) =====
@api_view(['GET'])
@permission_classes([IsAuthenticated, IsSuperUser])
def admin_all_picks_api(request):

    date_str = request.GET.get("date")

    if date_str:
        try:
            selected_date = datetime.strptime(
                date_str,
                "%Y-%m-%d"
            ).date()
        except ValueError:
            return Response(
                {"error": "Use YYYY-MM-DD"},
                status=400
            )
    else:
        selected_date = timezone.localdate()

    picks = PickedNumber.objects.filter(
        watch_date=selected_date
    ).select_related("user")

    grouped_numbers = (
        picks.values("picked_number")
        .annotate(users_count=Count("id"))
        .order_by("-users_count", "picked_number")
    )

    numbers_data = []

    for item in grouped_numbers:

        users = picks.filter(
            picked_number=item["picked_number"]
        )

        numbers_data.append({
            "picked_number": item["picked_number"],
            "users_count": item["users_count"],
            "users": [
                {
                    "id": u.user.id,
                    "pick_id": u.id,
                    "username": u.user.username,
                    "picked_number": u.picked_number,
                    "is_winner": u.is_winner,
                    "prize_amount": float(u.prize_amount),
                    "submitted_at": u.submitted_at.strftime(
                        "%d %b %Y %I:%M %p"
                    )
                }
                for u in users
            ]
        })

    all_users = []

    for pick in picks.order_by("picked_number", "user__username"):

        all_users.append({
            "id": pick.user.id,
            "pick_id": pick.id,
            "username": pick.user.username,
            "picked_number": pick.picked_number,
            "is_winner": pick.is_winner,
            "prize_amount": float(pick.prize_amount),
            "submitted_at": pick.submitted_at.strftime(
                "%d %b %Y %I:%M %p"
            )
        })

    return Response({
        "date": selected_date.strftime("%d %b %Y"),
        "total_picks": picks.count(),
        "total_numbers": grouped_numbers.count(),
        "number_summary": numbers_data,
        "user_picks": all_users
    })


# ===== Least Picked Number Today =====
@api_view(['GET'])
@permission_classes([IsAuthenticated, IsSuperUser])
def least_picked_number_api(request):
    today = timezone.localdate()
    count_dict = dict(
        PickedNumber.objects.filter(watch_date=today)
        .values('picked_number')
        .annotate(total=Count('id'))
        .values_list('picked_number', 'total')
    )

    min_count = None
    least_numbers = []
    for number in range(settings.PICK_NUMBER_MIN, settings.PICK_NUMBER_MAX + 1):
        cnt = count_dict.get(number, 0)
        if min_count is None or cnt < min_count:
            min_count = cnt
            least_numbers = [number]
        elif cnt == min_count:
            least_numbers.append(number)

    return Response({
        'least_count': min_count,
        'numbers': least_numbers,
    }, status=200)


# ===== Set Winning Number (Admin) =====
@api_view(['POST'])
@permission_classes([IsAuthenticated, IsSuperUser])
def set_winning_number_api(request):
    """
    Save today's winning number. It can be changed until the result is announced.
    Wallets are credited only once, when the result is announced
    (POST /api/admin/announce-winners/).
    """
    winning_number = parse_int(request.data.get('winning_number'))
    if winning_number is None or not (settings.PICK_NUMBER_MIN <= winning_number <= settings.PICK_NUMBER_MAX):
        return Response(
            {'error': f'Winning number must be between {settings.PICK_NUMBER_MIN} and {settings.PICK_NUMBER_MAX}'},
            status=400
        )

    today = timezone.localdate()

    with transaction.atomic():
        result, created = Result.objects.select_for_update().get_or_create(
            date=today,
            defaults={
                'winning_number': winning_number,
                'source': 'admin',
                'status': 'pending',
                'prize_pool': conf('DEFAULT_PRIZE_POOL'),
            }
        )
        if not created:
            if result.status == 'announced':
                return Response({'error': 'Cannot change winning number after announcement'}, status=400)
            result.winning_number = winning_number
            result.save(update_fields=['winning_number'])

    audit(request, 'draw.set_number', result, f'Set lucky number #{winning_number} for {today}', number=winning_number)
    matching_picks = PickedNumber.objects.filter(watch_date=today, picked_number=winning_number).count()

    return Response({
        'success': True,
        'winning_number': result.winning_number,
        'status': result.status,
        'total_winners': matching_picks,
        'prize_pool': float(result.prize_pool),
        'prize_per_winner': 0,
        'total_distributed': 0,
        'message': 'Winning number saved. Winners are credited when you announce the result.',
    }, status=200)

# ---------- Daily Winners ----------
@api_view(['GET'])
@permission_classes([IsAuthenticated, IsSuperUser])
def admin_daily_winners(request):
    date_str = request.GET.get('date')
    search = request.GET.get('search', '')
    status_filter = request.GET.get('status', '')  # credited / pending

    winners = Winner.objects.select_related('user', 'result').all()
    if date_str:
        try:
            from datetime import datetime
            date_obj = datetime.strptime(date_str, '%Y-%m-%d').date()
            winners = winners.filter(result__date=date_obj)
        except ValueError:
            return Response({'error': 'Invalid date format. Use YYYY-MM-DD.'}, status=400)
    if search:
        winners = winners.filter(
            Q(user__username__icontains=search) |
            Q(user__first_name__icontains=search) |
            Q(user__last_name__icontains=search)
        )
    if status_filter == 'paid':
        winners = winners.filter(credited=True)
    elif status_filter == 'pending':
        winners = winners.filter(credited=False)

    total_prize = winners.aggregate(Sum('prize_amount'))['prize_amount__sum'] or 0.0

    paginator = PageNumberPagination()
    paginator.page_size = 20
    result_page = paginator.paginate_queryset(winners, request)
    serializer = DailyWinnerSerializer(result_page, many=True)
    return paginator.get_paginated_response({
        'total_winners': winners.count(),
        'total_prize_distributed': float(total_prize),
        'winners': serializer.data,
    })

# ---------- Users & Wallets: moved to admin_wallets.admin_users_wallets ----------

# ---------- Prize Configuration ----------
@api_view(['GET', 'POST'])
@permission_classes([IsAuthenticated, IsSuperUser])
def admin_prize_config(request):
    today = timezone.localdate()

    if request.method == 'GET':
        result = Result.objects.filter(date=today).first()
        prize_pool = result.prize_pool if result else conf('DEFAULT_PRIZE_POOL')
        return Response({'today_prize_pool': float(prize_pool)})

    amount = request.data.get('amount')
    if amount is None or amount == '':
        return Response({'error': 'Prize pool amount is required.'}, status=400)

    amount_decimal = parse_amount(amount)
    if amount_decimal is None:
        return Response({'error': 'Prize pool must be a positive amount with at most 2 decimals.'}, status=400)

    with transaction.atomic():
        result, created = Result.objects.select_for_update().get_or_create(
            date=today,
            defaults={
                'prize_pool': amount_decimal,
                'source': 'admin',
                'status': 'pending',
                'winning_number': None,
            }
        )
        if not created:
            if result.status == 'announced':
                return Response({'error': 'Cannot change prize pool after winner announcement.'}, status=400)
            result.prize_pool = amount_decimal
            result.save(update_fields=['prize_pool'])

    invalidate_prize_pool_cache(today)
    audit(request, 'draw.prize_pool', result, f'Prize pool for {today} set to {amount_decimal}', amount=str(amount_decimal))

    return Response({
        'success': True,
        'prize_pool': float(result.prize_pool),
        'message': f'Prize pool updated to ₹{amount_decimal}'
    }, status=200)

# ---------- get prize pool money ------------

def invalidate_prize_pool_cache(date_obj=None):
    date_obj = date_obj or timezone.localdate()
    try:
        cache.delete(CacheKeys.prize_pool(date_obj.isoformat()))
    except Exception as e:
        logger.warning(f"Cache invalidation failed for prize_pool:{date_obj}: {e}")


@api_view(['GET'])
@permission_classes([IsAuthenticated])
def today_prize_pool_api(request):
    today = timezone.localdate()
    cache_key = CacheKeys.prize_pool(today.isoformat())

    try:
        cached_data = cache.get(cache_key)
        if cached_data is not None:
            return Response(cached_data)
    except Exception as e:
        logger.warning(f"Cache read failed for {cache_key}: {e}")

    result = Result.objects.filter(date=today).first()
    prize_pool = result.prize_pool if result else conf('DEFAULT_PRIZE_POOL')
    response_data = {'prize_pool': float(prize_pool)}

    try:
        cache.set(cache_key, response_data, CacheKeys.TTL_LONG)
    except Exception as e:
        logger.warning(f"Cache write failed for {cache_key}: {e}")

    return Response(response_data)


# ---------- Lucky Number History ----------
@api_view(['GET'])
@permission_classes([IsAuthenticated, IsSuperUser])
def admin_lucky_number_history(request):
    results = Result.objects.filter(status='announced').order_by('-date')[:30]
    data = [{
        'date': r.date.strftime('%d %b %Y'),
        'winning_number': r.winning_number,
        'prize_pool': float(r.prize_pool),
        'total_winners': r.total_winners,
    } for r in results]
    return Response(data)

# ---------- Announce Winners (separate action) ----------
@api_view(['POST'])
@permission_classes([IsAuthenticated, IsSuperUser])
def admin_announce_winners(request):
    """
    Announce today's result (manual). Same code path as the automatic 5 PM job,
    so a result can only ever be published - and paid - once.
    """
    try:
        outcome = publish_result(auto=False)
    except DrawError as e:
        return Response({'error': e.message}, status=e.status)
    r = outcome.result
    audit(request, 'draw.announce', r, f'Announced #{r.winning_number} for {r.date}: {r.total_winners} winner(s), paid {r.total_distributed}')
    return Response({
        'success': True,
        'winning_number': r.winning_number,
        'total_winners': r.total_winners,
        'prize_per_winner': float(outcome.prize_per_winner),
        'total_distributed': float(r.total_distributed),
        'announced_by': r.announced_by,
    }, status=200)


@api_view(['GET', 'POST'])
@permission_classes([IsAuthenticated, IsSuperUser])
def admin_payment_requests(request):

    if request.method == 'GET':
        search = request.GET.get('search', '').strip()
        status_filter = request.GET.get('status', '').strip()

        withdrawals = (
            WithdrawalRequest.objects
            .select_related('user', 'user__wallet')
            .order_by('-created_at')
        )

        if search:
            withdrawals = withdrawals.filter(
                Q(user__username__icontains=search) |
                Q(user__first_name__icontains=search) |
                Q(user__last_name__icontains=search)
            )
        if status_filter in {'pending', 'approved', 'paid', 'rejected'}:
            withdrawals = withdrawals.filter(status=status_filter)

        paginator = PageNumberPagination()
        paginator.page_size = 20
        result_page = paginator.paginate_queryset(withdrawals, request)

        serializer = WithdrawalRequestSerializer(
            result_page,
            many=True,
            context={'request': request}
        )
        data = serializer.data
        # risk summary for open requests (advisory; full detail at /api/admin/withdrawal/<id>/risk/)
        from .payout_risk import payout_risk
        for row, obj in zip(data, result_page):
            if obj.status in ('pending', 'approved'):
                r = payout_risk(obj)
                row['risk'] = {'score': r['score'], 'level': r['level'], 'top': [s['title'] for s in r['signals'] if s['level'] != 'info'][:2],
                               'signals': len(r['signals'])}
        return paginator.get_paginated_response(data)

    action = request.data.get('action')
    withdrawal_id = parse_int(request.data.get('id'))

    if not withdrawal_id:
        return Response({'success': False, 'error': 'Withdrawal ID is required'}, status=400)

    try:
        if action == 'approve':
            withdrawal = approve_withdrawal(withdrawal_id, request.user)
        elif action == 'reject':
            withdrawal = reject_withdrawal_request(withdrawal_id)
        elif action == 'pay':
            withdrawal, _ = mark_withdrawal_paid(withdrawal_id, request.user)
        else:
            return Response({'success': False, 'error': 'Invalid action'}, status=400)
    except ServiceError as exc:
        return service_error_response(exc)

    audit(request, f'payout.{action}', withdrawal, f'Payout #{withdrawal.id} {action} ({withdrawal.amount})', amount=str(withdrawal.amount))
    return Response({
        'success': True,
        'message': f'Withdrawal {action} successful',
        'withdrawal_id': withdrawal.id,
        'status': withdrawal.status
    })

@api_view(['POST'])
@permission_classes([IsAuthenticated])
def logout_view(request):
    refresh_token = request.data.get('refresh')

    if refresh_token:
        try:
            token = RefreshToken(refresh_token)
            if str(token.get('user_id')) != str(request.user.pk):
                return Response({'status': 'error', 'message': 'Invalid refresh token.'},
                                status=status.HTTP_400_BAD_REQUEST)
            token.blacklist()
        except Exception:
            return Response({'status': 'error', 'message': 'Invalid refresh token.'},
                            status=status.HTTP_400_BAD_REQUEST)

    return Response({
        'status': 'success',
        'message': 'Logged out successfully.'
    }, status=status.HTTP_200_OK)



def invalidate_profile_cache(user_id):
    try:
        cache.delete(CacheKeys.profile(user_id))
    except Exception as e:
        logger.warning(f"Cache invalidation failed for profile:{user_id}: {e}")


@api_view(['GET', 'PUT'])
@permission_classes([IsAuthenticated])
def user_profile_view(request):
    user = request.user
    cache_key = CacheKeys.profile(user.id)

    if request.method == 'GET':
        try:
            cached_data = cache.get(cache_key)
            if cached_data is not None:
                return Response({'status': 'success', 'user': cached_data}, status=status.HTTP_200_OK)
        except Exception as e:
            logger.warning(f"Cache read failed for {cache_key}: {e}")

        serializer = UserProfileSerializer(user, context={'request': request})
        data = serializer.data

        try:
            cache.set(cache_key, data, CacheKeys.TTL_PROFILE)
        except Exception as e:
            logger.warning(f"Cache write failed for {cache_key}: {e}")

        return Response({'status': 'success', 'user': data}, status=status.HTTP_200_OK)

    serializer = UserProfileSerializer(user, data=request.data, partial=True, context={'request': request})
    if serializer.is_valid():
        try:
            serializer.save()
        except IntegrityError:
            return Response({
                'status': 'error',
                'message': 'Update failed.',
                'errors': {'username': ['Username already exists.']},
            }, status=status.HTTP_400_BAD_REQUEST)
        invalidate_profile_cache(user.id)
        invalidate_dashboard_cache(user.id)
        return Response({
            'status': 'success',
            'message': 'Profile updated successfully.',
            'user': serializer.data
        }, status=status.HTTP_200_OK)

    return Response({
        'status': 'error',
        'message': 'Update failed.',
        'errors': serializer.errors
    }, status=status.HTTP_400_BAD_REQUEST)


@api_view(['POST'])
@permission_classes([AllowAny])
def refresh_token_view(request):
    """
    Refresh access token
    POST /api/auth/refresh/
    """
    refresh = request.data.get('refresh')
    
    if not refresh:
        return Response({
            'status': 'error',
            'message': 'Refresh token required.'
        }, status=status.HTTP_400_BAD_REQUEST)
    
    try:
        refresh_token = RefreshToken(refresh)
        return Response({
            'status': 'success',
            'access': str(access_for(refresh_token)),
        }, status=status.HTTP_200_OK)
    except Exception:
        return Response({
            'status': 'error',
            'message': 'Invalid refresh token.'
        }, status=status.HTTP_401_UNAUTHORIZED)
    

@api_view(['GET'])
@permission_classes([IsAuthenticated])
def pick_number_status_api(request):
    """
    Return JSON data for the pick number screen:
    - ads_watched_today
    - daily_ad_limit
    - can_pick (true if ads_watched >= limit)
    - today_pick (number if already submitted, else null)
    - entry_submitted (bool)
    - previous_winning_number (can be null)
    """
    user = request.user
    today = timezone.localdate()

    ads_watched = AdWatch.objects.filter(
        user=user,
        watch_date=today,
        is_completed=True
    ).count()
    daily_limit = conf('DAILY_AD_LIMIT')

    todays_picks = list(
        PickedNumber.objects.filter(user=user, watch_date=today)
        .order_by('submitted_at').values_list('picked_number', flat=True)
    )

    latest_result = Result.objects.filter(
        date__lt=today,
        status='announced'
    ).order_by('-date').first()

    # Same rule as pick_number_api: 1 normal pick + spin-wheel extra picks once their ads are watched.
    extra = ExtraPickChance.objects.filter(user=user, earned_date=today).first()
    # each extra pick unlocks after its own ads (ExtraPickChance.unlocked_chances)
    allowed_picks = 1 + (extra.unlocked_chances if extra else 0)

    data = {
        'ads_watched_today': ads_watched,
        'daily_ad_limit': daily_limit,
        'can_pick': ads_watched >= daily_limit,
        'entry_submitted': bool(todays_picks),
        'today_pick': todays_picks[0] if todays_picks else None,
        # every number picked today, so the app greys them out and refuses repeats
        'submitted_numbers': todays_picks,
        'picks_used': len(todays_picks),
        'allowed_picks': allowed_picks,
        'extra_total': extra.total_chances if extra else 0,
        'extra_ads_required': extra.ads_required if extra else 0,
        'extra_ads_watched': extra.ads_watched if extra else 0,
        'extra_unlocked': extra.unlocked_chances if extra else 0,
        'extra_ads_to_next': extra.ads_to_next_unlock if extra else 0,
        'previous_winning_number': latest_result.winning_number if latest_result else None,
        'picking_closed': is_picking_closed(today),
    }

    return JsonResponse(data, status=200)

def is_picking_time_open():
    """Picking is open from midnight until PICK_CLOSE_HOUR (local time)."""
    current_time = timezone.localtime().time()
    from .draw_service import pick_close_time
    return time(0, 0) <= current_time < pick_close_time()


def is_picking_closed(day=None):
    """Closed after the cut-off time, or once the day's result is announced."""
    day = day or timezone.localdate()
    if not is_picking_time_open():
        return True
    return Result.objects.filter(date=day, status='announced').exists()

@api_view(['POST'])
@permission_classes([IsAuthenticated])
def pick_number_api(request):
    """
    Submit a number for today's draw.
    The normal pick needs DAILY_AD_LIMIT ads. Extra picks come from the spin
    wheel and are unlocked once their extra ads have been watched.
    """
    user = request.user
    today = timezone.localdate()

    if is_picking_closed(today):
        return JsonResponse(
            {
                'success': False,
                'error': (
                    '🎉 Winners are being announced. '
                    'Number selection is closed for today. '
                    'Please wait until tomorrow.'
                ),
                'picking_closed': True
            },
            status=403
        )

    picked_num = parse_int(request.data.get('picked_number'))
    if picked_num is None or not (settings.PICK_NUMBER_MIN <= picked_num <= settings.PICK_NUMBER_MAX):
        return JsonResponse(
            {'error': f'Number must be between {settings.PICK_NUMBER_MIN} and {settings.PICK_NUMBER_MAX}'},
            status=400
        )

    try:
        with transaction.atomic():
            # Lock the user row so parallel requests cannot exceed the pick limit
            User.objects.select_for_update().filter(pk=user.pk).first()

            ads_today = AdWatch.objects.filter(
                user=user,
                watch_date=today,
                is_completed=True
            ).count()

            if ads_today < conf('DAILY_AD_LIMIT'):
                return JsonResponse(
                    {
                        'error': (
                            f'You must watch {conf('DAILY_AD_LIMIT')} ads today. '
                            f'You have watched {ads_today}.'
                        )
                    },
                    status=403
                )

            extra = ExtraPickChance.objects.select_for_update().filter(
                user=user,
                earned_date=today
            ).first()

            picks_used_today = PickedNumber.objects.filter(
                user=user,
                watch_date=today
            ).count()

            # 1 normal pick + each extra chance whose own ads have been watched
            allowed_picks = 1 + (extra.unlocked_chances if extra else 0)

            # Extra picks are for different numbers. Picking the same number twice adds no
            # chance of winning, but would take an extra share of the prize from other winners.
            if PickedNumber.objects.filter(user=user, watch_date=today, picked_number=picked_num).exists():
                return JsonResponse(
                    {'error': f'You already picked #{picked_num} today. Choose a different number.'},
                    status=400
                )

            if picks_used_today >= allowed_picks:
                if extra and extra.ads_to_next_unlock > 0:
                    message = (
                        f'Watch {extra.ads_to_next_unlock} more ad(s) '
                        f'to unlock your next extra pick.'
                    )
                else:
                    message = 'No pick chances remaining today.'
                return JsonResponse({'error': message}, status=400)

            entry = PickedNumber.objects.create(
                user=user,
                picked_number=picked_num,
                watch_date=today
            )

            # First pick is the normal pick; later picks consume extra chances
            if extra and picks_used_today >= 1:
                extra.used_chances += 1
                extra.save(update_fields=['used_chances'])

    except Exception:
        logger.exception("Pick number failed for user %s", user.pk)
        return JsonResponse({'error': GENERIC_ERROR}, status=500)

    try:
        record_referral_activity(user, today)
    except Exception:
        logger.exception("Referral activity update failed for user %s", user.pk)

    invalidate_dashboard_cache(user.pk)

    return JsonResponse(
        {
            'success': True,
            'id': entry.id,
            'picked_number': picked_num,
            'remaining_extra_picks': extra.remaining if extra else 0,
        }
    )


def _announced_result_dates():
    return list(
        Result.objects.filter(status='announced')
        .order_by('-date')
        .values_list('date', flat=True)
    )


def _winning_dates(user):
    return set(Winner.objects.filter(user=user).values_list('result__date', flat=True))


def calculate_user_streak(user):
    """Number of consecutive announced draws (most recent first) the user has won."""
    wins = _winning_dates(user)
    if not wins:
        return 0
    streak = 0
    for draw_date in _announced_result_dates():
        if draw_date not in wins:
            break
        streak += 1
    return streak



    

    
    
def get_wallet_data(user):
    """Wallet figures. Wallet.available_balance is the single source of truth."""
    wallet, _ = Wallet.objects.get_or_create(user=user)

    prize_earnings = (
        Winner.objects.filter(user=user).aggregate(total=Sum('prize_amount'))['total']
        or Decimal('0.00')
    )
    pending_withdrawal = (
        WithdrawalRequest.objects.filter(user=user, status='pending')
        .aggregate(total=Sum('amount'))['total']
        or Decimal('0.00')
    )

    return {
        'available_balance': float(wallet.available_balance),
        'total_earnings': float(prize_earnings),
        'total_withdrawn': float(wallet.total_withdrawn),
        'referral_earnings': float(referral_earnings_total(user)),
        'pending_withdrawal': float(pending_withdrawal),
        'updated_at': wallet.updated_at.isoformat(),
    }


def get_wallet_statistics(user):
    """
    Get wallet statistics:
    - Total wins / losses (only for days whose result is announced)
    - Win rate percentage
    - Current streak / best streak
    - Total picks
    """
    all_picks = PickedNumber.objects.filter(user=user)
    total_picks = all_picks.count()

    announced_dates = Result.objects.filter(status='announced').values('date')
    decided_picks = all_picks.filter(watch_date__in=announced_dates)
    total_wins = decided_picks.filter(is_winner=True).count()
    total_losses = decided_picks.filter(is_winner=False).count()
    decided = total_wins + total_losses

    win_rate = (total_wins / decided * 100) if decided else 0

    return {
        'total_wins': total_wins,
        'total_losses': total_losses,
        'win_rate': round(win_rate, 1),
        'current_streak': calculate_user_streak(user),
        'best_streak': calculate_best_streak(user),
        'total_picks': total_picks,
    }



def calculate_best_streak(user):
    """Longest run of consecutive announced draws the user has won."""
    wins = _winning_dates(user)
    if not wins:
        return 0
    best = current = 0
    for draw_date in reversed(_announced_result_dates()):
        if draw_date in wins:
            current += 1
            best = max(best, current)
        else:
            current = 0
    return best



def get_referral_info(user):
    """
    Get user's referral information
    """
    return {
        'referral_code': user.referral_id or 'N/A',
        'referral_count': Referral.objects.filter(referrer=user).count(),
        'referral_earnings': float(referral_earnings_total(user)),
        'earnings_per_referral': float(REGISTRATION_BONUS),
        'activity_bonus': float(ACTIVITY_BONUS),
        'active_days_required': ACTIVE_DAYS_REQUIRED,
        'first_withdrawal_bonus': float(conf('REFERRAL_FIRST_WITHDRAWAL_BONUS')),
    }



# ===== WITHDRAWAL REQUEST API =====
@api_view(['POST'])
@permission_classes([IsAuthenticated])
def request_withdrawal(request):
    amount = parse_amount(request.data.get('amount'))
    if amount is None:
        return Response({'error': 'Please enter a valid amount.'}, status=400)

    try:
        withdrawal = create_withdrawal_request(request.user, amount)
    except ServiceError as exc:
        return Response({'error': exc.message}, status=exc.status_code)

    invalidate_dashboard_cache(request.user.pk)

    return Response({
        'success': True,
        'message': 'Withdrawal request submitted successfully',
        'withdrawal_id': withdrawal.id,
        'status': withdrawal.status
    })


# ===== GET WALLET DATA API (AJAX) =====
@api_view(['GET'])
@permission_classes([IsAuthenticated])
def wallet_data_api(request):
    """
    Wallet data and statistics (for real-time updates)
    """
    try:
        return JsonResponse({
            'success': True,
            'wallet': get_wallet_data(request.user),
            'stats': get_wallet_statistics(request.user),
        })
    except Exception:
        logger.exception("Error fetching wallet data for user %s", request.user.pk)
        return JsonResponse({'error': 'Failed to fetch data'}, status=500)


# ===== REFERRAL API =====
@api_view(['GET'])
@permission_classes([IsAuthenticated])
def referral_stats(request):
    """
    Get user's referral statistics
    """
    return Response({
        'success': True,
        'referral': get_referral_info(request.user),
    })
    
def get_referral_statistics(user):
    """
    Get user's referral statistics:
    - Total referrals
    - Total referral earnings (rewards actually credited)
    - Active referrals (activity bonus not reached yet)
    - Completed referrals (activity bonus paid)
    """
    referrals = Referral.objects.filter(referrer=user)
    total_referrals = referrals.count()
    completed_referrals = referrals.filter(activity_reward_paid=True).count()

    return {
        'total_referrals': total_referrals,
        'total_earnings': float(referral_earnings_total(user)),
        'active_referrals': total_referrals - completed_referrals,
        'completed_referrals': completed_referrals,
    }



def get_top_referrers(limit=10):
    """
    Get top referrers in the system (leaderboard)
    """
    top_users = list(
        User.objects.annotate(ref_count=Count('referrals_made'))
        .filter(ref_count__gt=0)
        .order_by('-ref_count', 'id')[:limit]
    )

    earnings = dict(
        ReferralReward.objects
        .filter(referral__referrer__in=top_users)
        .values('referral__referrer')
        .annotate(total=Sum('amount'))
        .values_list('referral__referrer', 'total')
    )

    return [
        {
            'rank': rank,
            'username': user.username,
            'referral_count': user.ref_count,
            'earnings': float(earnings.get(user.pk) or 0),
        }
        for rank, user in enumerate(top_users, 1)
    ]



def get_earnings_breakdown(user):
    """
    Breakdown of the user's referral earnings.
    paid    = rewards already credited to the wallet
    pending = activity bonuses that referred users can still unlock
    """
    paid = referral_earnings_total(user)
    pending = (
        Referral.objects.filter(referrer=user, activity_reward_paid=False)
        .aggregate(total=Sum('activity_bonus'))['total']
        or Decimal('0.00')
    )
    total = pending + paid

    return {
        'pending': float(pending),
        'approved': 0.0,
        'paid': float(paid),
        'lifetime': float(paid),
        'total': float(total),
        'paid_percent': int(paid / total * 100) if total > 0 else 0,
    }



# ===== PROCESS REFERRAL REGISTRATION =====
@api_view(['POST'])
@permission_classes([IsAuthenticated])
def process_referral_registration(request):
    """
    Apply a referral code to the logged-in user's account (only shortly after signup).
    """
    user = request.user
    referrer_code = (request.data.get('referrer_code') or '').strip()

    if not referrer_code:
        return Response({'error': 'Invalid referrer code'}, status=400)

    referrer = User.objects.filter(referral_id=referrer_code).first()
    if not referrer:
        return Response({'error': 'Referrer not found'}, status=404)

    if referrer.pk == user.pk:
        return Response({'error': 'Cannot refer yourself'}, status=400)

    if Referral.objects.filter(referred_user=user).exists():
        return Response({'error': 'A referral code is already applied to this account'}, status=400)

    if not referral_link_window_open(user):
        return Response(
            {'error': f'Referral codes can only be applied within {settings.REFERRAL_LINK_WINDOW_HOURS} hours of signing up'},
            status=400
        )

    if not process_referral_bonus(user, referrer_code):
        return Response({'error': 'Could not apply referral code'}, status=400)

    logger.info("Referral created: %s -> %s", referrer.pk, user.pk)

    return Response({
        'success': True,
        'message': 'Referral registered successfully',
        'bonus': float(REGISTRATION_BONUS),
    })


# ===== UPDATE REFERRAL ACTIVITY =====
@api_view(['POST'])
@permission_classes([IsAuthenticated])
def update_referral_activity(request):
    """
    Count today as an active day for the user's referral (once per day, and only
    if the user picked a number today). Also done automatically on every pick.
    """
    referral = record_referral_activity(request.user)

    return Response({
        'success': True,
        'message': 'Activity updated',
        'active_days': referral.active_days if referral else 0,
        'required_days': ACTIVE_DAYS_REQUIRED,
        'activity_reward_paid': referral.activity_reward_paid if referral else False,
    })


# ===== REFERRAL STATS API =====
@api_view(['GET'])
@permission_classes([IsAuthenticated])
def referral_stats_api(request):
    """
    Real-time referral stats
    """
    return Response({
        'success': True,
        'stats': get_referral_statistics(request.user),
        'earnings': get_earnings_breakdown(request.user),
    })


# ===== LEADERBOARD API =====
@api_view(['GET'])
@permission_classes([IsAuthenticated])
def leaderboard_api(request):
    """
    Get top referrers leaderboard (Redis-cached, 5 min TTL)
    """
    cache_key = CacheKeys.leaderboard()

    try:
        cached_data = cache.get(cache_key)
        if cached_data is not None:
            return Response(cached_data)
    except Exception as e:
        logger.warning(f"Cache read failed for {cache_key}: {e}")

    response_data = {'success': True, 'leaderboard': get_top_referrers(limit=20)}

    try:
        cache.set(cache_key, response_data, CacheKeys.TTL_MEDIUM)
    except Exception as e:
        logger.warning(f"Cache write failed for {cache_key}: {e}")

    return Response(response_data)


# ===== CHECK REFERRER STATUS =====



def get_today_winners(date, limit=20):
    """
    Get winners for the given date.

    Display order:
    1. Demo winners
    2. Genuine winners

    Both are ordered by their combined rank.
    """

    try:
        result = Result.objects.filter(
            date=date,
            status='announced'
        ).first()

        if not result:
            return []

        winners_list = []

        # =====================================
        # 1. DEMO WINNERS (FIRST)
        # =====================================
        fake_winners = FakeWinner.objects.filter(
            result=result
        ).order_by('rank', 'id')

        for fake in fake_winners:

            winners_list.append({
                'id': f'{fake.id}',
                'user_id': None,
                'username': fake.name,
                'user_first_name': fake.name,
                'user_initials': fake.name[:2].upper(),
                'winning_number': result.winning_number,
                'prize_amount': float(fake.prize_amount),

                # Demo winners are simulated.
                'credited': True,
                'credited_at': None,

                'created_at': (
                    fake.created_at.strftime('%d %b %Y')
                    if fake.created_at
                    else None
                ),

                'source': result.source,
                'status': 'Credited',
                'type': 'genuine',
                'rank': fake.rank,
            })

        # =====================================
        # 2. GENUINE WINNERS (AFTER DEMO)
        # =====================================
        real_winners = Winner.objects.filter(
            result=result
        ).select_related(
            'user'
        ).order_by('rank', 'id')

        for winner in real_winners:

            winners_list.append({
                'id': winner.id,
                'user_id': winner.user.id,
                'username': winner.user.username,

                'user_first_name': (
                    winner.user.first_name
                    or winner.user.username
                ),

                'user_initials': (
                    (
                        winner.user.first_name[0]
                        + winner.user.last_name[0]
                    ).upper()
                    if winner.user.first_name
                    and winner.user.last_name
                    else winner.user.username[:2].upper()
                ),

                'winning_number': winner.winning_number,
                'prize_amount': float(winner.prize_amount),

                'credited': winner.credited,

                'credited_at': (
                    winner.credited_at.strftime(
                        '%d %b %Y %H:%M'
                    )
                    if winner.credited_at
                    else None
                ),

                'created_at': (
                    winner.created_at.strftime('%d %b %Y')
                    if winner.created_at
                    else None
                ),

                'source': result.source,

                'status': (
                    'Credited'
                    if winner.credited
                    else 'Pending'
                ),

                'type': 'genuine',
                'rank': winner.rank,
            })

        # =====================================
        # 3. RETURN COMBINED WINNERS
        # =====================================
        # Do not sort by prize_amount.
        # The list is already arranged by combined rank:
        # Demo winners first, genuine winners next.

        return winners_list[:limit]

    except Exception as e:

        logger.exception(
            f"Error getting today's winners: {str(e)}"
        )

        return []


def get_top_winners(limit=10):
    """
    Get leaderboard winners.

    Display order:
    1. Demo winners
    2. Genuine winners

    Winners are ordered by their combined rank.
    """

    try:
        winners_list = []

        # =====================================
        # 1. DEMO WINNERS
        # =====================================
        fake_winners = FakeWinner.objects.filter(
            result__status='announced'
        ).select_related(
            'result'
        ).order_by(
            '-result__date',
            'rank',
            'id'
        )

        for fake in fake_winners:

            winners_list.append({
                'id': f'{fake.id}',
                'user_id': None,
                'username': fake.name,
                'user_first_name': fake.name,
                'user_initials': fake.name[:2].upper(),

                'winning_number': fake.result.winning_number,
                'prize_amount': float(fake.prize_amount),

                'credited': True,
                'credited_at': None,

                'created_at': (
                    fake.created_at.strftime('%d %b %Y')
                    if fake.created_at
                    else None
                ),

                'draw_date': fake.result.date.strftime('%d %b %Y'),
                'source': fake.result.source,

                'status': 'Credited',
                'type': 'genuine',
                'rank': fake.rank,
            })

        # =====================================
        # 2. GENUINE WINNERS
        # =====================================
        real_winners = Winner.objects.filter(
            result__status='announced'
        ).select_related(
            'user',
            'result'
        ).order_by(
            '-result__date',
            'rank',
            'id'
        )

        for winner in real_winners:

            winners_list.append({
                'id': winner.id,
                'user_id': winner.user.id,
                'username': winner.user.username,

                'user_first_name': (
                    winner.user.first_name
                    or winner.user.username
                ),

                'user_initials': (
                    (
                        winner.user.first_name[0]
                        + winner.user.last_name[0]
                    ).upper()
                    if winner.user.first_name
                    and winner.user.last_name
                    else winner.user.username[:2].upper()
                ),

                'winning_number': winner.winning_number,
                'prize_amount': float(winner.prize_amount),

                'credited': winner.credited,

                'credited_at': (
                    winner.credited_at.strftime(
                        '%d %b %Y %H:%M'
                    )
                    if winner.credited_at
                    else None
                ),

                'created_at': (
                    winner.created_at.strftime('%d %b %Y')
                    if winner.created_at
                    else None
                ),

                'draw_date': winner.result.date.strftime('%d %b %Y'),
                'source': winner.result.source,

                'status': (
                    'Credited'
                    if winner.credited
                    else 'Pending'
                ),

                'type': 'genuine',
                'rank': winner.rank,
            })

        # =====================================
        # 3. RETURN COMBINED LEADERBOARD
        # =====================================
        return winners_list[:limit]

    except Exception as e:

        logger.exception(
            f"Error getting top winners: {str(e)}"
        )

        return []



def get_winning_number_history(limit=30):
    """
    Get recent winning numbers history
    """
    try:
        results = Result.objects.filter(
            status='announced'
        ).order_by('-date')[:limit]
        
        history = []
        
        for result in results:
            history.append({
                'winning_number': result.winning_number,
                'date': result.date.strftime('%d %b'),
                'full_date': result.date.strftime('%d %b %Y'),
                'prize_pool': float(result.prize_pool),
                'total_winners': result.total_winners,
            })
        
        return history
    
    except Exception as e:
        logger.error(f"Error getting winning number history: {str(e)}")
        return []



# ===== WINNERS SEARCH & FILTER API =====
@api_view(['GET'])
@permission_classes([IsAuthenticated])
def search_winners_api(request):

    try:

        today = timezone.localdate()

        search_query = request.GET.get('search', '').strip()
        source_filter = request.GET.get('source', '').strip()
        status_filter = request.GET.get('status', '').strip()
        page = request.GET.get('page', 1)

        result = Result.objects.filter(
            date=today,
            status='announced'
        ).first()

        if not result:
            return JsonResponse({
                'error': 'No results announced today',
                'winners': [],
            }, status=404)

        winners_list = []

        # Demo winners
        fake_qs = FakeWinner.objects.filter(
            result=result
        ).order_by('rank')

        for f in fake_qs:

            winners_list.append({
                'username': f.name,
                'winning_number': result.winning_number,
                'prize_amount': float(f.prize_amount),
                'credited': True,
                'created_at': f.created_at.strftime('%d %b %Y'),
                'initials': f.name[:2].upper(),
                'rank': f.rank,
                'type': 'genuine',
                'source': result.source,
                'status': 'Credited',
            })

        # Genuine winners
        real_qs = Winner.objects.filter(
            result=result
        ).select_related('user').order_by('rank')

        for w in real_qs:

            winners_list.append({
                'username': w.user.username,
                'winning_number': w.winning_number,
                'prize_amount': float(w.prize_amount),
                'credited': w.credited,
                'created_at': w.created_at.strftime('%d %b %Y'),
                'initials': (
                    w.user.first_name[0] + w.user.last_name[0]
                ).upper()
                if w.user.first_name and w.user.last_name
                else w.user.username[:2].upper(),
                'rank': w.rank,
                'type': 'genuine',
                'source': result.source,
                'status': 'Credited' if w.credited else 'Pending',
            })

        # Search
        if search_query:

            winners_list = [
                w for w in winners_list
                if search_query.lower() in w['username'].lower()
            ]

        # Source filter
        if source_filter:

            winners_list = [
                w for w in winners_list
                if w['source'] == source_filter
            ]

        # Status filter
        if status_filter:

            winners_list = [
                w for w in winners_list
                if w['status'].lower() == status_filter.lower()
            ]

        # Pagination
        paginator = Paginator(winners_list, 10)
        winners_page = paginator.get_page(page)

        return JsonResponse({
            'success': True,
            'winners': list(winners_page),
            'total_count': paginator.count,
            'has_next': winners_page.has_next(),
            'page': winners_page.number,
        })

    except Exception as e:

        logger.error(
            f"Error searching winners: {str(e)}"
        )

        return JsonResponse({
            'error': 'Failed to search winners'
        }, status=500)


# ===== WINNER DETAILS API =====
@api_view(['GET'])
@permission_classes([IsAuthenticated])
def winner_details_api(request, winner_id):
    """
    Get detailed information about a specific winner
    """
    try:
        winner = Winner.objects.select_related('user', 'result').get(id=winner_id)
        
        # Get user's win statistics
        user_wins = Winner.objects.filter(user=winner.user).count()
        user_total_earned = Winner.objects.filter(user=winner.user).aggregate(Sum('prize_amount'))['prize_amount__sum'] or Decimal('0.00')
        
        return JsonResponse({
            'success': True,
            'winner': {
                'username': winner.user.username,
                'winning_number': winner.winning_number,
                'prize_amount': float(winner.prize_amount),
                'credited': winner.credited,
                'credited_at': winner.credited_at.strftime('%d %b %Y %H:%M') if winner.credited_at else None,
                'created_at': winner.created_at.strftime('%d %b %Y %H:%M'),
                'result_date': winner.result.date.strftime('%d %b %Y'),
                'user_total_wins': user_wins,
                'user_total_earned': float(user_total_earned),
            }
        })
    
    except Winner.DoesNotExist:
        return JsonResponse({'error': 'Winner not found'}, status=404)
    except Exception as e:
        logger.error(f"Error getting winner details: {str(e)}")
        return JsonResponse({'error': 'Failed to get winner details'}, status=500)


# ===== TOP WINNERS API =====
@api_view(['GET'])
@permission_classes([IsAuthenticated])
def top_winners_api(request):
    """
    Get top winners for leaderboard
    """
    try:
        limit = bounded_int(request.GET.get('limit'), default=10, minimum=1, maximum=100)
        
        leaderboard = get_top_winners(limit=limit)
        
        return JsonResponse({
            'success': True,
            'leaderboard': leaderboard,
        })
    
    except Exception as e:
        logger.error(f"Error fetching top winners: {str(e)}")
        return JsonResponse({'error': 'Failed to fetch leaderboard'}, status=500)


# ===== WINNING NUMBER HISTORY API =====
@api_view(['GET'])
@permission_classes([IsAuthenticated])
def number_history_api(request):
    """
    Get winning number history
    """
    try:
        days = bounded_int(request.GET.get('days'), default=30, minimum=1, maximum=365)
        
        history = get_winning_number_history(limit=days)
        
        return JsonResponse({
            'success': True,
            'history': history,
        })
    
    except Exception as e:
        logger.error(f"Error fetching number history: {str(e)}")
        return JsonResponse({'error': 'Failed to fetch history'}, status=500)

# ============ CONFIGURATION ============


# ============ CHECK AD LIMIT ENDPOINT ============
@api_view(['GET'])
@permission_classes([IsAuthenticated])
def check_ad_limit(request):
    user = request.user
    today = timezone.localdate()

    ads_today = AdWatch.objects.filter(
        user=user,
        watch_date=today,
        is_completed=True
    ).count()

    extra = ExtraPickChance.objects.filter(
        user=user,
        earned_date=today
    ).first()

    # Normal limit + 2 ads per spin-wheel extra chance
    daily_limit = daily_ad_limit(extra)
    can_watch = ads_today < daily_limit
    remaining_ads = max(0, daily_limit - ads_today)

    response_data = {
        'can_watch_ad': can_watch,
        'ads_watched_today': ads_today,
        'daily_limit': daily_limit,
        'remaining_ads': remaining_ads,
        'extra_picks_remaining': extra.remaining if extra else 0,
        'extra_ready_picks': extra.ready_chances if extra else 0,
        'extra_ads_to_next': extra.ads_to_next_unlock if extra else 0,
        'extra_ads_required': extra.ads_required if extra else 0,
        'extra_ads_watched': extra.ads_watched if extra else 0,
    }

    if not can_watch:
        response_data['next_available_at'] = (today + timedelta(days=1)).isoformat()
        response_data['message'] = "Daily limit reached."
    else:
        response_data['message'] = f"You can watch {remaining_ads} more ad(s) today"

    return Response(response_data, status=status.HTTP_200_OK)



# ============ RECORD AD WATCH ENDPOINT ============
@api_view(['POST'])
@permission_classes([IsAuthenticated])
def record_ad_watch(request):
    user = request.user

    serializer = RecordAdWatchSerializer(data=request.data)
    if not serializer.is_valid():
        return Response(
            {
                'success': False,
                'message': 'Invalid request data',
                'errors': serializer.errors
            },
            status=status.HTTP_400_BAD_REQUEST
        )

    ad_duration = serializer.validated_data.get('ad_duration', 60)
    is_completed = serializer.validated_data.get('is_completed', True)

    # Server-side check (AdMob SSV): only reward an ad Google has confirmed was watched.
    from .ad_ssv import add_pending_claim, claim_verification, pop_claim_result, take_pending_claim
    if is_completed and conf('ADS_REQUIRE_SERVER_CHECK'):
        retry = str(request.data.get('retry', '')).lower() in ('1', 'true')
        with transaction.atomic():
            verification = claim_verification(user)
            if verification is None:
                # Google's confirmation already arrived and gave the reward: report it.
                done = pop_claim_result(user.pk) if retry else None
                if done:
                    return Response(done[1], status=done[0])
                # Google's confirmation usually lands within seconds of the app's call.
                # Remember the claim: the reward is given when the confirmation arrives.
                if not retry:
                    add_pending_claim(user.pk)
                return Response({
                    'success': False,
                    'pending_verification': True,
                    'message': 'Checking your ad with Google…',
                }, status=status.HTTP_202_ACCEPTED)
            take_pending_claim(user.pk)  # this call is the claim; don't let Google's call grant it again
            code, payload = grant_ad_reward(user, ad_duration, is_completed, verification=verification)
        return Response(payload, status=code)

    code, payload = grant_ad_reward(user, ad_duration, is_completed)
    return Response(payload, status=code)


def grant_ad_reward(user, ad_duration=60, is_completed=True, verification=None):
    """
    Counts one watched ad for `user` (daily limit, extra picks, streak). Returns (http_status, payload).
    `verification` = the AdMob SSV confirmation behind this reward; it is marked used only if the
    reward is actually given, so a refused one (e.g. daily limit) isn't wasted.
    """
    today = timezone.localdate()
    try:
        with transaction.atomic():
            # Serialise this user's ad requests so limits cannot be raced
            User.objects.select_for_update().filter(pk=user.pk).first()

            ads_today = AdWatch.objects.filter(
                user=user,
                watch_date=today,
                is_completed=True
            ).count()

            extra = ExtraPickChance.objects.select_for_update().filter(
                user=user,
                earned_date=today
            ).first()

            daily_limit = daily_ad_limit(extra)

            if ads_today >= daily_limit:
                return status.HTTP_403_FORBIDDEN, {
                    'success': False,
                    'message': f'Daily ad limit reached ({daily_limit} ads/day)',
                    'ads_watched_today': ads_today,
                    'daily_limit': daily_limit,
                    'can_watch_ad': False
                }

            # An ad cannot finish faster than the minimum ad length
            last_watch = (
                AdWatch.objects.filter(user=user)
                .order_by('-watched_at')
                .values_list('watched_at', flat=True)
                .first()
            )
            # (A Google-confirmed ad is proof enough; the timing guard is for unverified calls.)
            if verification is None and last_watch and (timezone.now() - last_watch).total_seconds() < settings.MIN_SECONDS_BETWEEN_ADS:
                return status.HTTP_429_TOO_MANY_REQUESTS, {
                    'success': False,
                    'message': 'Please watch the full ad before continuing.',
                    'ads_watched_today': ads_today,
                    'daily_limit': daily_limit,
                    'can_watch_ad': True
                }

            watch = AdWatch.objects.create(
                user=user,
                ad_duration=ad_duration,
                is_completed=is_completed,
                watch_date=today,
                ad_url="ADMOB" if verification else "ADSTERRA",
                ssv_verified=verification is not None,
            )
            if verification is not None:
                verification.consumed_at = timezone.now()
                verification.ad_watch = watch
                verification.save(update_fields=['consumed_at', 'ad_watch'])

            new_ads_watched = ads_today + (1 if is_completed else 0)

            # Ads beyond the normal daily ads count towards unlocking extra picks
            if (
                extra and is_completed
                and ads_today >= conf('DAILY_AD_LIMIT')
                and extra.ads_watched < extra.ads_required
            ):
                extra.ads_watched += 1
                extra.save(update_fields=['ads_watched'])

            user_stats, _ = UserStats.objects.select_for_update().get_or_create(user=user)
            if is_completed:
                user_stats.update_streak()
                user_stats.total_plays = (user_stats.total_plays or 0) + 1
                user_stats.save()

    except Exception:
        logger.exception("record_ad_watch failed for user %s", user.pk)
        return status.HTTP_500_INTERNAL_SERVER_ERROR, {
            'success': False, 'message': 'Failed to record ad watch. Please try again.'
        }

    invalidate_dashboard_cache(user.pk)

    return status.HTTP_201_CREATED, {
            'success': True,
            'verified': verification is not None,
            'message': 'Ad watched successfully! 🎉',
            'ads_watched_today': new_ads_watched,
            'remaining_ads': max(0, daily_limit - new_ads_watched),
            'streak_days': user_stats.current_streak,
            'total_plays': user_stats.total_plays,
            'extra_ads_watched': extra.ads_watched if extra else 0,
            'extra_ads_required': extra.ads_required if extra else 0,
            'extra_picks_remaining': extra.remaining if extra else 0,
            'extra_ready_picks': extra.ready_chances if extra else 0,
            'extra_ads_to_next': extra.ads_to_next_unlock if extra else 0,
        }


# ============ DASHBOARD & STATS ENDPOINTS ============

def invalidate_dashboard_cache(user_id):
    """Call this any time an action changes a user's dashboard data."""
    try:
        cache.delete(CacheKeys.dashboard(user_id))
    except Exception as e:
        logger.warning(f"Cache invalidation failed for dashboard:{user_id}: {e}")


@api_view(['GET'])
@permission_classes([IsAuthenticated])
def get_dashboard_stats(request):
    """
    Get all dashboard stats for user (Redis-cached, 30s TTL)
    """
    maybe_auto_announce()  # publishes today's result if it is past the auto time
    user = request.user
    cache_key = CacheKeys.dashboard(user.id)

    try:
        cached_data = cache.get(cache_key)
        if cached_data is not None:
            return Response(cached_data, status=status.HTTP_200_OK)
    except Exception as e:
        logger.warning(f"Cache read failed for {cache_key}: {e}")

    try:
        today = timezone.localdate()

        user_stats, _ = UserStats.objects.get_or_create(user=user)
        wallet, _ = Wallet.objects.get_or_create(user=user)

        today_pick = PickedNumber.objects.filter(
            user=user, watch_date=today
        ).order_by('submitted_at').first()

        ads_watched = AdWatch.objects.filter(
            user=user, watch_date=today, is_completed=True
        ).count()

        extra = ExtraPickChance.objects.filter(user=user, earned_date=today).first()

        previous_result = Result.objects.filter(
            status='announced'
        ).order_by('-date').first()

        winnings = Winner.objects.filter(user=user).aggregate(
            total=Sum('prize_amount'), count=Count('id')
        )

        data = {
            'user_id': user.id,
            'username': user.username or '',
            'first_name': user.first_name or user.username or 'User',
            'email': user.email or '',
            'profile_pic': request.build_absolute_uri(user.profile_pic.url) if user.profile_pic else None,
            'is_admin': bool(user.is_superuser),
            'referral_id': user.referral_id or '',
            'wallet_balance': wallet.available_balance,
            'total_earnings': winnings['total'] or Decimal('0.00'),
            'current_streak': user_stats.current_streak,
            'longest_streak': user_stats.longest_streak,
            'total_plays': user_stats.total_plays,
            'total_wins': winnings['count'] or 0,
            'today_pick': today_pick.picked_number if today_pick else None,
            'today_pick_status': 'submitted' if today_pick else 'not_played',
            'ads_watched_today': ads_watched,
            'can_watch_ad': ads_watched < daily_ad_limit(extra),
            'referral_count': user.referral_count or 0,
            'referral_bonus': user.referral_bonus or 0,
            'previous_winning_number': previous_result.winning_number if previous_result else None,
        }

        response_data = DashboardStatsSerializer(data).data

        try:
            cache.set(cache_key, response_data, CacheKeys.TTL_SHORT)
        except Exception as e:
            logger.warning(f"Cache write failed for {cache_key}: {e}")

        return Response(response_data, status=status.HTTP_200_OK)

    except Exception:
        logger.exception("Dashboard stats failed for user %s", user.pk)
        return Response({'error': GENERIC_ERROR}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)


@api_view(['GET'])
@permission_classes([IsAuthenticated])
def get_user_stats(request):
    """
    Get detailed user stats
    """
    user_stats, _ = UserStats.objects.get_or_create(user=request.user)
    data = UserStatsSerializer(user_stats).data
    data['total_wins'] = Winner.objects.filter(user=request.user).count()
    return Response(data, status=status.HTTP_200_OK)


@api_view(['GET'])
@permission_classes([IsAuthenticated])
def get_recent_winners(request):
    """
    Get recent winners for dashboard display.

    Display order:
    1. Demo winners
    2. Genuine winners

    Both use their combined rank order.
    """

    try:
        data = []

        # =====================================
        # 1. DEMO WINNERS (FIRST)
        # =====================================
        fake_winners = (
            FakeWinner.objects
            .filter(result__status='announced')
            .select_related('result')
            .order_by(
                '-result__date',
                'rank',
                'id'
            )[:10]
        )

        for f in fake_winners:

            data.append({
                'id': f'{f.id}',
                'user_id': None,
                'user_initials': f.name[:2].upper(),
                'user_name': f.name,
                'winning_number': f.result.winning_number,
                'prize_amount': float(f.prize_amount),
                'rank': f.rank,
                'type': 'genuine',
                'status': 'Credited',
                'credited': True,
                'created_at': (
                    f.created_at.strftime('%d %b %Y')
                    if f.created_at
                    else None
                ),
                'draw_date': f.result.date.strftime('%d %b %Y'),
            })

        # =====================================
        # 2. GENUINE WINNERS (AFTER DEMO)
        # =====================================
        real_winners = (
            Winner.objects
            .filter(result__status='announced')
            .select_related('user', 'result')
            .order_by(
                '-result__date',
                'rank',
                'id'
            )[:10]
        )

        for w in real_winners:

            if w.user.first_name and w.user.last_name:
                user_initials = (
                    f"{w.user.first_name[0]}"
                    f"{w.user.last_name[0]}"
                ).upper()
            else:
                user_initials = w.user.username[:2].upper()

            data.append({
                'id': w.id,
                'user_id': w.user.id,
                'user_initials': user_initials,
                'user_name': (
                    w.user.first_name or w.user.username
                ),
                'winning_number': w.winning_number,
                'prize_amount': float(w.prize_amount),
                'rank': w.rank,
                'type': 'genuine',
                'status': (
                    'Credited'
                    if w.credited
                    else 'Pending'
                ),
                'credited': w.credited,
                'created_at': (
                    w.created_at.strftime('%d %b %Y')
                    if w.created_at
                    else None
                ),
                'draw_date': w.result.date.strftime('%d %b %Y'),
            })

        # =====================================
        # 3. RETURN COMBINED WINNERS
        # =====================================
        # Demo winners are first, genuine winners follow.
        # Do not sort by prize_amount because that would
        # change the combined rank order.

        return Response(
            data[:10],
            status=status.HTTP_200_OK
        )

    except Exception:
        logger.exception('get_recent_winners failed')

        return Response(
            {
                'error': (
                    'Could not load recent winners. '
                    'Please try again.'
                )
            },
            status=status.HTTP_500_INTERNAL_SERVER_ERROR
        )


@api_view(['GET'])
@permission_classes([IsAuthenticated])
def pick_history_api(request):
    picks = list(
        PickedNumber.objects.filter(user=request.user)
        .order_by('-watch_date', '-submitted_at')[:10]
    )
    # Only reveal winning numbers once the result is announced
    results = dict(
        Result.objects.filter(
            date__in={pick.watch_date for pick in picks},
            status='announced'
        ).values_list('date', 'winning_number')
    )

    data = [{
        'date': pick.watch_date.strftime('%d %b %Y'),
        'picked_number': pick.picked_number,
        'winning_number': results.get(pick.watch_date) or 'N/A',
        'is_winner': pick.is_winner,
        'prize_amount': float(pick.prize_amount),
    } for pick in picks]
    return Response(data)

@api_view(['GET'])
@permission_classes([IsAuthenticated])
def withdrawal_history_api(request):
    user = request.user
    limit = 50 if request.GET.get('all') else 5
    withdrawals = (
        WithdrawalRequest.objects.filter(user=user).select_related('payment_proof').order_by('-created_at')[:limit]
    )
    data = []
    for w in withdrawals:
        proof = getattr(w, 'payment_proof', None)
        data.append({
            'id': w.id,
            'amount': float(w.amount),
            'status': w.status.capitalize(),
            'date': w.created_at.strftime('%d %b %Y'),
            'paid_at': w.paid_at.isoformat() if w.paid_at else None,
            # transparency: users can open the payment proof the admin uploaded
            'proof_url': request.build_absolute_uri(proof.proof_file.url) if proof and proof.proof_file else None,
        })
    return Response(data)


@api_view(['GET'])
@permission_classes([IsAuthenticated])
def daily_winners_by_date_api(request):

    date_str = request.GET.get('date', '')

    if date_str:
        try:
            target_date = datetime.strptime(
                date_str,
                '%Y-%m-%d'
            ).date()

        except ValueError:
            return Response({
                'error': 'Invalid date format. Use YYYY-MM-DD.'
            }, status=400)

    else:
        target_date = timezone.localdate()

    result = Result.objects.filter(
        date=target_date,
        status='announced'
    ).first()

    if not result:
        return Response({
            'success': True,
            'date': target_date.strftime('%Y-%m-%d'),
            'winning_number': None,
            'prize_pool': None,
            'total_winners': 0,
            'winners': []
        })

    winners_data = []

    # Demo winners FIRST
    fake_qs = FakeWinner.objects.filter(
        result=result
    ).order_by('rank')

    for f in fake_qs:

        winners_data.append({
            'id': f'{f.id}',
            'user_name': f.name,
            'user_initials': f.name[:2].upper(),
            'winning_number': result.winning_number,
            'prize_amount': float(f.prize_amount),
            'credited': True,
            'rank': f.rank,
            'type': 'genuine',
        })

    # Genuine winners SECOND
    real_qs = Winner.objects.filter(
        result=result
    ).select_related('user').order_by('rank')

    for w in real_qs:

        winners_data.append({
            'id': w.id,
            'user_name': w.user.get_full_name() or w.user.username,

            'user_initials': (
                w.user.first_name[0] + w.user.last_name[0]
            ).upper()
            if w.user.first_name and w.user.last_name
            else w.user.username[:2].upper(),

            'winning_number': w.winning_number,
            'prize_amount': float(w.prize_amount),
            'credited': w.credited,
            'rank': w.rank,
            'type': 'genuine',
        })

    return Response({
        'success': True,
        'date': target_date.strftime('%Y-%m-%d'),
        'winning_number': result.winning_number,
        'prize_pool': float(result.prize_pool),
        'total_winners': result.total_winners,
        'winners': winners_data,
    })


@api_view(['GET', 'PUT'])
@permission_classes([IsAuthenticated])
def upi_profile_api(request):
    """
    GET:  Return user's UPI details (upi_id, upi_scanner_url)
    PUT:  Update UPI details. Accepts JSON or multipart/form-data.
          Fields: upi_id (string), upi_scanner (image upload optional)
    """
    wallet, _ = Wallet.objects.get_or_create(user=request.user)

    if request.method == 'GET':
        upi_scanner_url = request.build_absolute_uri(wallet.upi_scanner.url) if wallet.upi_scanner else None
        return Response({
            'upi_id': wallet.upi_id or '',
            'upi_scanner_url': upi_scanner_url,
        })

    upi_id = str(request.data.get('upi_id') or '').strip()
    if not upi_id:
        return Response({'error': 'UPI ID cannot be empty.'}, status=status.HTTP_400_BAD_REQUEST)
    if not UPI_ID_PATTERN.match(upi_id):
        return Response({'error': 'Please enter a valid UPI ID (e.g. name@bank).'},
                        status=status.HTTP_400_BAD_REQUEST)

    scanner = request.FILES.get('upi_scanner')
    if scanner:
        ext = os.path.splitext(scanner.name)[1].lower()
        if ext not in ALLOWED_IMAGE_EXTENSIONS:
            return Response({'error': 'QR code must be a JPG, PNG or WEBP image.'},
                            status=status.HTTP_400_BAD_REQUEST)
        if scanner.size > MAX_UPI_IMAGE_SIZE:
            return Response({'error': 'QR code image must be 5MB or smaller.'},
                            status=status.HTTP_400_BAD_REQUEST)
        try:
            from PIL import Image
            img = Image.open(scanner)
            too_large = img.width * img.height > IMAGE_MAX_PIXELS
            img.verify()
            scanner.seek(0)
        except Exception:
            return Response({'error': 'Uploaded file is not a valid image.'},
                            status=status.HTTP_400_BAD_REQUEST)
        if too_large:
            return Response({'error': 'That image is too large. Choose a smaller one.'},
                            status=status.HTTP_400_BAD_REQUEST)
        scanner.name = f'{uuid.uuid4().hex}{ext}'  # /media/ needs no login: the name must not be guessable

    # Re-read under a lock and save only the UPI fields, so a payout or prize credited while this request
    # was running is never overwritten. (create_withdrawal_request takes the same lock.)
    with transaction.atomic():
        wallet = Wallet.objects.select_for_update().get(user=request.user)
        changed = bool(scanner) or (wallet.upi_id or '') != upi_id
        if changed and WithdrawalRequest.objects.filter(user=request.user, status__in=('pending', 'approved')).exists():
            return Response({'error': 'You have a withdrawal in progress. You can change your UPI details once it is paid or rejected.'},
                            status=status.HTTP_409_CONFLICT)
        old_scanner = wallet.upi_scanner.name if wallet.upi_scanner else None
        wallet.upi_id = upi_id
        fields = ['upi_id', 'updated_at']
        if scanner:
            wallet.upi_scanner = scanner
            fields.append('upi_scanner')
        wallet.save(update_fields=fields)
        if changed:
            mailer.upi_changed(request.user, upi_id, request)
    if scanner and old_scanner and old_scanner != wallet.upi_scanner.name:
        try:
            wallet.upi_scanner.storage.delete(old_scanner)
        except Exception:
            logger.warning('Could not delete old UPI QR %s', old_scanner)
    invalidate_profile_cache(request.user.pk)

    scanner_url = request.build_absolute_uri(wallet.upi_scanner.url) if wallet.upi_scanner else None

    return Response({
        'success': True,
        'upi_id': wallet.upi_id,
        'upi_scanner_url': scanner_url,
        'message': 'UPI details updated successfully.'
    })
    
@api_view(['GET'])
@permission_classes([IsAuthenticated, IsSuperUser])
def withdrawal_risk(request, withdrawal_id):
    """Full payout risk report (score, level, every signal with linked accounts)."""
    from .payout_risk import payout_risk
    w = WithdrawalRequest.objects.select_related('user').filter(pk=withdrawal_id).first()
    if not w:
        return Response({'error': 'Withdrawal request not found'}, status=404)
    return Response({'success': True, 'withdrawal_id': w.id, 'user': {'id': w.user_id, 'username': w.user.username},
                     'amount': float(w.amount), 'status': w.status, **payout_risk(w)})

def _proof_content_ok(file, ext):
    """The file really is what its name says (a PDF, or an image)."""
    try:
        if ext == '.pdf':
            return file.read(5) == b'%PDF-'
        from PIL import Image
        Image.open(file).verify()
        return True
    except Exception:
        return False
    finally:
        file.seek(0)


# Email sending functions

@api_view(['GET'])
@permission_classes([IsAuthenticated, IsSuperUser])
def get_withdrawal_detail(request, withdrawal_id):
    """Get withdrawal details including user's UPI info"""
    try:
        withdrawal = WithdrawalRequest.objects.select_related('user', 'user__wallet').get(id=withdrawal_id)
        serializer = WithdrawalRequestDetailSerializer(
            withdrawal,
            context={'request': request}
        )
        return Response(serializer.data)
    except WithdrawalRequest.DoesNotExist:
        return Response(
            {'error': 'Withdrawal request not found'},
            status=status.HTTP_404_NOT_FOUND
        )


# âœ… NEW: Upload Payment Proof
@api_view(['POST'])
@permission_classes([IsAuthenticated, IsSuperUser])
def upload_payment_proof(request, withdrawal_id):
    """
    Upload payment proof and mark the withdrawal as paid.
    A pending request is approved first, so the wallet is always debited.
    """
    file = request.FILES.get('proof_file')
    if not file:
        return Response(
            {'error': 'No file provided. Please select a file to upload.'},
            status=status.HTTP_400_BAD_REQUEST
        )

    file_type = request.data.get('file_type', 'screenshot')
    if file_type not in {'screenshot', 'receipt', 'pdf', 'other'}:
        file_type = 'other'
    notes = request.data.get('notes', '')

    max_size = 10 * 1024 * 1024
    if file.size > max_size:
        size_mb = file.size / (1024 * 1024)
        return Response(
            {'error': f'File size ({size_mb:.2f}MB) exceeds 10MB limit'},
            status=status.HTTP_400_BAD_REQUEST
        )

    allowed_extensions = ['.pdf', '.jpg', '.jpeg', '.png', '.gif', '.webp']
    ext = os.path.splitext(file.name)[1].lower()
    if ext not in allowed_extensions:
        return Response(
            {'error': f'File type "{ext}" not allowed. Allowed: {", ".join(allowed_extensions)}'},
            status=status.HTTP_400_BAD_REQUEST
        )
    if not _proof_content_ok(file, ext):
        return Response({'error': 'That file is not a valid image or PDF.'}, status=status.HTTP_400_BAD_REQUEST)

    try:
        with transaction.atomic():
            withdrawal, newly_paid = mark_withdrawal_paid(withdrawal_id, request.user)
            audit(request, 'payout.paid', withdrawal, f'Uploaded proof, payout #{withdrawal.id} paid ({withdrawal.amount})')
            payment_proof, _ = PaymentProof.objects.update_or_create(
                withdrawal=withdrawal,
                defaults={
                    'proof_file': file,
                    'file_type': file_type,
                    'notes': notes,
                    'uploaded_by': request.user,
                }
            )
    except ServiceError as exc:
        return Response({'error': exc.message}, status=exc.status_code)
    except Exception:
        logger.exception("Payment proof upload failed for withdrawal %s", withdrawal_id)
        return Response({'error': 'Upload failed. Please try again.'},
                        status=status.HTTP_500_INTERNAL_SERVER_ERROR)

    # Email only the first time the withdrawal becomes paid. Sent in the background: email_sent means queued.
    email_sent = mailer.withdrawal_paid(withdrawal, payment_proof) if newly_paid else False

    invalidate_dashboard_cache(withdrawal.user_id)

    return Response({
        'success': True,
        'message': 'Payment proof uploaded successfully',
        'payment_proof': PaymentProofSerializer(payment_proof).data,
        'withdrawal_status': withdrawal.status,
        'email_sent': email_sent,
    }, status=status.HTTP_201_CREATED)
    


# âœ… UPDATED: Reject Withdrawal with Email
@api_view(['POST'])
@permission_classes([IsAuthenticated, IsSuperUser])
def reject_withdrawal(request, withdrawal_id):
    """
    Reject a withdrawal (refunding the wallet if it was approved) and email the user.
    """
    reason = (request.data.get('reason') or '').strip()

    try:
        withdrawal = reject_withdrawal_request(withdrawal_id, reason=reason)
        audit(request, 'payout.reject', withdrawal, f'Rejected payout #{withdrawal.id} ({withdrawal.amount})', reason=request.data.get('reason', ''))
    except ServiceError as exc:
        return service_error_response(exc)

    email_sent = mailer.withdrawal_rejected(withdrawal, reason)  # sent in the background: True means queued

    invalidate_dashboard_cache(withdrawal.user_id)

    return Response(
        {
            'success': True,
            'message': 'Withdrawal rejected successfully',
            'email_sent': email_sent,
            'withdrawal_id': withdrawal.id,
            'status': withdrawal.status
        },
        status=status.HTTP_200_OK
    )

# ===== SPIN ENDPOINT =====
@api_view(['POST'])
@permission_classes([IsAuthenticated])
def spin_wheel(request):
    user = request.user
    today = timezone.localdate()
    per_chance = conf('ADS_PER_EXTRA_CHANCE')

    # Reward probabilities: 70% nothing, 25% one chance, 5% two chances
    rand = random.random()
    if rand < 0.70:
        reward, chances = 'none', 0
    elif rand < 0.95:
        reward, chances = 'one_chance', 1
    else:
        reward, chances = 'two_chances', 2

    try:
        with transaction.atomic():
            User.objects.select_for_update().filter(pk=user.pk).first()

            if DailySpin.objects.filter(user=user, spin_date=today).exists():
                return Response({'error': 'You already spun today. Come back tomorrow!'}, status=400)

            DailySpin.objects.create(user=user, reward=reward, spin_date=today)

            extra = None
            if chances:
                extra, _ = ExtraPickChance.objects.select_for_update().get_or_create(
                    user=user,
                    earned_date=today,
                )
                extra.total_chances += chances
                extra.ads_required += chances * per_chance
                extra.save()
    except IntegrityError:
        return Response({'error': 'You already spun today. Come back tomorrow!'}, status=400)

    if chances == 1:
        message = f'You won 1 extra pick! Watch {per_chance} ads to unlock it.'
    elif chances == 2:
        message = f'You won 2 extra picks! Each one unlocks after {per_chance} ads.'
    else:
        message = 'Better luck next time!'

    invalidate_dashboard_cache(user.pk)

    return Response({
        'success': True,
        'reward': reward,
        'message': message,
        'remaining_extra_picks': extra.remaining if extra else 0,
        'total_chances': extra.total_chances if extra else 0,
        'ads_required': extra.ads_required if extra else 0,
        'ads_watched': extra.ads_watched if extra else 0,
    })

# ===== GET EXTRA CHANCES =====
@api_view(['GET'])
@permission_classes([IsAuthenticated])
def extra_chances_status(request):
    today = timezone.localdate()
    extra = ExtraPickChance.objects.filter(user=request.user, earned_date=today).first()
    return Response({
        'remaining_extra_picks': extra.remaining if extra else 0,
        'ads_required': extra.ads_required if extra else 0,
        'ads_watched': extra.ads_watched if extra else 0,
        'unlocked': bool(extra) and extra.unlocked_chances > 0,
        'unlocked_picks': extra.unlocked_chances if extra else 0,
        'ready_picks': extra.ready_chances if extra else 0,
        'ads_to_next_unlock': extra.ads_to_next_unlock if extra else 0,
    })


# Password reset and otp

@api_view(['POST'])
@permission_classes([AllowAny])
@throttle_classes([PasswordResetRateThrottle])
def forgot_password(request):
    email = (request.data.get('email') or '').strip().lower()
    if not email:
        return Response({'error': 'Email is required'}, status=400)

    generic_response = Response({'success': True, 'message': 'If the email is registered, an OTP has been sent.'})

    # Don't reveal whether the email exists: same answer, same speed (the mail goes out in the background).
    # Admins can't reset by email code; on the server: python manage.py changepassword <username>
    if not User.objects.filter(email__iexact=email, is_active=True, is_superuser=False).exists():
        return generic_response
    if otp_limit_reached(OTP, email):
        logger.warning('Password reset code limit reached for %s', email)
        return generic_response

    otp_code = generate_otp()
    with transaction.atomic():
        # Older codes stop working but are kept: they count towards otp_limit_reached().
        OTP.objects.filter(email__iexact=email, is_used=False).update(is_used=True)
        otp = OTP.objects.create(email=email, code=otp_code)

    if getattr(settings, 'EMAIL_ASYNC', True):
        threading.Thread(target=mail_outbox._in_thread, args=(_send_reset_code, email, otp_code, otp.pk), daemon=True).start()
    else:
        _send_reset_code(email, otp_code, otp.pk)

    return generic_response


def _send_reset_code(email, otp_code, otp_pk):
    try:
        mailer.send_code(email, 'reset', otp_code)
    except Exception:
        logger.exception("Failed to send password reset OTP")
        OTP.objects.filter(pk=otp_pk).update(is_used=True)  # a code nobody received must not stay valid

@api_view(['POST'])
@permission_classes([AllowAny])
@throttle_classes([OTPRateThrottle])
def verify_otp(request):
    email = (request.data.get('email') or '').strip().lower()
    code = str(request.data.get('code') or '').strip()
    if not email or not code:
        return Response({'error': 'Email and OTP are required'}, status=400)

    with transaction.atomic():
        otp, error = consume_otp(OTP, email, code)
    if error:
        return Response({'error': error}, status=400)

    # OTP is valid; it is marked used only after the password is reset
    return Response({'success': True, 'message': 'OTP verified'})

@api_view(['POST'])
@permission_classes([AllowAny])
@throttle_classes([PasswordResetRateThrottle])
def reset_password(request):
    email = (request.data.get('email') or '').strip().lower()
    code = str(request.data.get('code') or '').strip()
    new_password = request.data.get('new_password') or ''

    if not email or not code or not new_password:
        return Response({'error': 'Email, OTP, and new password are required'}, status=400)

    user = User.objects.filter(email__iexact=email, is_active=True, is_superuser=False).first()

    with transaction.atomic():
        otp, error = consume_otp(OTP, email, code)
        if error:
            return Response({'error': error}, status=400)
        if not user:
            return Response({'error': 'Invalid OTP'}, status=400)

        try:
            validate_password(new_password, user=user)
        except DjangoValidationError as exc:
            return Response({'error': ' '.join(exc.messages)}, status=400)

        user.set_password(new_password)
        user.save(update_fields=['password'])

        otp.is_used = True
        otp.save(update_fields=['is_used'])

    # Log out all existing sessions/devices
    blacklist_user_tokens(user)
    invalidate_profile_cache(user.pk)
    mailer.password_changed(user, request, how='reset')

    return Response({'success': True, 'message': 'Password has been reset successfully.'})


@api_view(['POST'])
@permission_classes([IsAuthenticated])
@throttle_classes([SupportRateThrottle])
def support_request(request):
    """Send user's message to the support email addresses."""
    user = request.user
    email = (request.data.get('email') or user.email or '').strip()
    message = (request.data.get('message') or '').strip()

    if not message:
        return Response({'error': 'Message cannot be empty.'}, status=400)
    if len(message) > MAX_SUPPORT_MESSAGE_LENGTH:
        return Response({'error': f'Message is too long (max {MAX_SUPPORT_MESSAGE_LENGTH} characters).'}, status=400)
    if not settings.SUPPORT_EMAILS:
        logger.error("SUPPORT_EMAILS is not configured")
        return Response({'error': 'Support is temporarily unavailable. Please try again later.'}, status=503)

    try:
        mailer.support_message(user, email, message)
    except Exception:
        logger.exception("Support email failed")
        return Response({'error': 'Failed to send email. Please try again later.'}, status=500)

    return Response({'success': True, 'message': 'Your message has been sent. We will get back to you soon.'})

@api_view(['GET'])
@permission_classes([IsAuthenticated])
def winner_popup(request):
    maybe_auto_announce()  # publishes today's result if it is past the auto time

    announcement = WinnerAnnouncement.objects.filter(
        is_active=True
    ).order_by('-created_at').first()

    if not announcement:
        return Response({
            "show_popup": False
        })

    already_seen = WinnerAnnouncementSeen.objects.filter(
        user=request.user,
        announcement=announcement
    ).exists()

    return Response({
        "show_popup": not already_seen,
        "announcement_id": announcement.id,
        "title": announcement.title,
        "message": announcement.message
    })

@api_view(['POST'])
@permission_classes([IsAuthenticated])
def mark_popup_seen(request):
    announcement_id = parse_int(request.data.get("announcement_id"))
    announcement = WinnerAnnouncement.objects.filter(id=announcement_id).first() if announcement_id else None
    if not announcement:
        return Response({"success": False, "error": "Announcement not found"}, status=404)

    WinnerAnnouncementSeen.objects.get_or_create(
        user=request.user,
        announcement=announcement
    )

    return Response({"success": True})

@api_view(['GET'])
@permission_classes([IsAuthenticated])
def leaderboard_status(request):
    maybe_auto_announce()  # publishes today's result if it is past the auto time
    return Response({
        "show_leaderboard": timezone.localtime().time() >= pick_close_time()
    })

@api_view(['GET'])
@permission_classes([IsAuthenticated])
def today_winners_api(request):

    maybe_auto_announce()

    today = timezone.localdate()

    result = Result.objects.filter(
        date=today,
        status='announced'
    ).first()

    if not result:
        return Response({
            'success': False,
            'message': 'Winners not announced yet'
        })

    data = []

    # Demo winners FIRST
    fake_winners = FakeWinner.objects.filter(
        result=result
    ).order_by('rank')

    for fake in fake_winners:

        data.append({
            'id': f'fake_{fake.id}',
            'name': fake.name,
            'amount': float(fake.prize_amount),
            'rank': fake.rank,
            'type': 'generated',
            'credited': False,
        })

    # Genuine winners SECOND
    real_winners = Winner.objects.filter(
        result=result
    ).select_related('user').order_by('rank')

    for winner in real_winners:

        data.append({
            'id': f'real_{winner.id}',
            'name': winner.user.username,
            'amount': float(winner.prize_amount),
            'rank': winner.rank,
            'type': 'genuine',
            'credited': winner.credited,
        })

    return Response({
        'success': True,
        'date': result.date,
        'winning_number': result.winning_number,
        'prize_pool': float(result.prize_pool),
        'total_winners': result.total_winners,

        # Actual amount credited to genuine players
        'paid_to_players': float(result.total_distributed),

        'winners': data
    })

def winners_history_api(request):

    results = Result.objects.filter(
        status='announced'
    ).order_by('-date')

    data = []

    for result in results:

        data.append({
            'date': result.date,
            'winning_number': result.winning_number,
            'prize_pool': float(result.prize_pool),
            'total_winners': result.total_winners
        })

    return Response(data)


@api_view(['GET'])
@permission_classes([IsAuthenticated])
def daily_winners_details(request, result_id):

    result = Result.objects.filter(
        id=result_id,
        status='announced'
    ).first()

    if not result:
        return Response(
            {'error': 'Result not found'},
            status=status.HTTP_404_NOT_FOUND
        )

    data = []

    # Demo winners FIRST
    fake_winners = FakeWinner.objects.filter(
        result=result
    ).order_by('rank')

    for fake in fake_winners:
        
        data.append({
            'id': f'{fake.id}',
            'name': fake.name,
            'amount': float(fake.prize_amount),
            'rank': fake.rank,
            'type': 'genuine',
            'credited': True,
        })

    # Genuine winners SECOND
    real_winners = Winner.objects.filter(
        result=result
    ).select_related('user').order_by('rank')

    for winner in real_winners:

        data.append({
            'id': winner.id,
            'name': winner.user.username,
            'amount': float(winner.prize_amount),
            'rank': winner.rank,
            'type': 'genuine',
            'credited': winner.credited,
        })

    return Response({
        'date': result.date,
        'winning_number': result.winning_number,
        'total_winners': result.total_winners,
        'winners': data
    })
