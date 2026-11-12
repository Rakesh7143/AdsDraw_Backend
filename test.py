from flask import request
from rest_framework import status
from rest_framework.decorators import api_view, permission_classes, throttle_classes
from rest_framework.response import Response
from rest_framework.permissions import AllowAny, IsAuthenticated, IsAdminUser, BasePermission
from rest_framework_simplejwt.tokens import RefreshToken
from django.contrib.auth import get_user_model
from .serializers import *
from django.contrib.auth.decorators import login_required
from django.shortcuts import render
from django.contrib.auth import login, logout
from .models import *
from django.utils import timezone
from django.views.decorators.csrf import ensure_csrf_cookie
from django.http import JsonResponse
import json
from django.views.decorators.csrf import csrf_protect
from django.db.models import Count, Q, Sum, F, Case, When, DecimalField, CharField, Value, Avg, Max, Min
import logging
from django.views.decorators.http import require_http_methods, require_POST, require_GET
from datetime import timedelta, datetime, date, time
from django.db import transaction
from django.core.paginator import Paginator
from decimal import Decimal
from django.conf import settings
from rest_framework.pagination import PageNumberPagination
from django.db.models.functions import Coalesce
from .email_service import *
import random
from django.core.mail import send_mail
import string
from django.db.models import F
from faker import Faker
from decimal import Decimal
from django.db import transaction
from django.core.cache import cache
from .cache_keys import CacheKeys
from .throttles import LoginRateThrottle, RegisterRateThrottle, OTPRateThrottle, PasswordResetRateThrottle




logger = logging.getLogger(__name__)

User = get_user_model()

# Constants
REGISTRATION_BONUS = Decimal('10.00')
ACTIVITY_BONUS = Decimal('40.00')
TOTAL_REWARD = REGISTRATION_BONUS + ACTIVITY_BONUS
ACTIVE_DAYS_REQUIRED = 10
MIN_REFERRALS_FOR_BADGES = {
    'first': 1,
    'fire': 10,
    'diamond': 50,
    'crown': 100,
    'master': 200,
}

def process_referral_bonus(new_user, referral_code):
    """
    Process referral when a new user registers.

    1. Store referral code in CustomUser.refferred_by
    2. Create Referral record
    3. Increase referrer's referral_count
    4. Increase referrer's referral_bonus
    5. Credit referrer's wallet
    """

    try:
        referrer = User.objects.get(
            referral_id=referral_code
        )

        # Prevent self referral
        if referrer.id == new_user.id:
            return False

        with transaction.atomic():

            # Store referral code in CustomUser
            new_user.refferred_by = referral_code
            new_user.save(update_fields=['refferred_by'])

            # Create referral relationship
            referral, created = Referral.objects.get_or_create(
                referred_user=new_user,
                defaults={
                    'referrer': referrer,
                    'registration_bonus': REGISTRATION_BONUS,
                    'registration_reward_paid': True,
                }
            )

            if not created:
                return False

            # Update referrer stats
            referrer.referral_count += 1
            referrer.referral_bonus += REGISTRATION_BONUS
            referrer.save()

            # Credit wallet
            wallet, _ = Wallet.objects.get_or_create(
                user=referrer
            )

            wallet.available_balance += REGISTRATION_BONUS
            wallet.total_earned += REGISTRATION_BONUS
            wallet.save()

            # Optional reward history
            ReferralReward.objects.create(
                referral=referral,
                amount=REGISTRATION_BONUS,
                reward_type='signup'
            )

            return True

    except User.DoesNotExist:
        return False

    except Exception as e:
        print("Referral Error:", str(e))
        return False


@api_view(['POST'])
@permission_classes([AllowAny])
@throttle_classes([RegisterRateThrottle])
def register_view(request):
    """
    Register a new user
    POST /api/auth/register/
    """
    serializer = RegisterSerializer(data=request.data)

    if serializer.is_valid():

        user = serializer.save()

        # ==========================
        # Referral Bonus Logic
        # ==========================
        referral_code = request.data.get('referral_code')

        if referral_code:
            process_referral_bonus(
                user,
                referral_code
            )

        # Generate tokens
        refresh = RefreshToken.for_user(user)

        return Response({
            'status': 'success',
            'message': 'Account created successfully.',
            'user': {
                'id': user.id,
                'username': user.username,
                'email': user.email,
                'first_name': user.first_name,
                'referral_id': user.referral_id,
            },
            'access': str(refresh.access_token),
            'refresh': str(refresh),
        }, status=status.HTTP_201_CREATED)

    return Response({
        'status': 'error',
        'message': 'Registration failed.',
        'errors': serializer.errors
    }, status=status.HTTP_400_BAD_REQUEST)

@api_view(['POST'])
@permission_classes([AllowAny])
@throttle_classes([RegisterRateThrottle])
def initiate_registration(request):
    """
    Step 1: Validate user details, store temporarily, send OTP
    """
    serializer = RegisterSerializer(data=request.data)
    if not serializer.is_valid():
        return Response({'errors': serializer.errors}, status=400)

    email = serializer.validated_data.get('email')
    if not email:
        return Response({'error': 'Email is required for registration.'}, status=400)

    # Check if email already exists
    if User.objects.filter(email__iexact=email).exists():
        return Response({'error': 'This email is already registered.'}, status=400)

    # Generate OTP
    otp_code = ''.join(random.choices(string.digits, k=6))

    # Store user data and OTP
    RegistrationOTP.objects.filter(email=email, is_used=False).delete()
    RegistrationOTP.objects.create(
        email=email,
        code=otp_code,
        user_data=json.dumps(request.data)
    )

    # Send OTP via email
    subject = 'AdDraw - Verify Your Email'
    message = f'Your OTP for registration is: {otp_code}. Valid for 10 minutes.'
    try:
        send_mail(subject, message, settings.DEFAULT_FROM_EMAIL, [email])
    except Exception as e:
        return Response({'error': 'Failed to send OTP. Please try again.'}, status=500)

    return Response({'success': True, 'message': 'OTP sent to your email.'})

@api_view(['POST'])
@permission_classes([AllowAny])
def check_device_fingerprint(request):
    fingerprint = request.data.get('device_fingerprint')
    if not fingerprint:
        return Response({'allowed': True})  # if not provided, allow

    # Check how many accounts already use this fingerprint
    existing = DeviceFingerprint.objects.filter(fingerprint=fingerprint).count()
    # Also check recent registrations (last 24 hours) to block rapid account creation
    recent = DeviceFingerprint.objects.filter(
        fingerprint=fingerprint,
        created_at__gte=timezone.now() - timedelta(hours=24)
    ).count()

    if existing > 2 or recent > 1:   # you can tune these limits
        return Response({'allowed': False, 'error': 'Too many accounts from this device.'}, status=403)

    return Response({'allowed': True})


@api_view(['POST'])
@permission_classes([AllowAny])
@throttle_classes([OTPRateThrottle])
def verify_registration_otp(request):
    """
    Step 2: Verify OTP, create user account, and link device fingerprint.
    """
    email = request.data.get('email')
    code = request.data.get('code')
    if not email or not code:
        return Response({'error': 'Email and OTP are required'}, status=400)

    try:
        reg_otp = RegistrationOTP.objects.filter(
            email=email, code=code, is_used=False
        ).latest('created_at')
    except RegistrationOTP.DoesNotExist:
        return Response({'error': 'Invalid OTP'}, status=400)

    if not reg_otp.is_valid():
        return Response({'error': 'OTP expired. Please request a new one.'}, status=400)

    # Create user from stored data
    user_data = json.loads(reg_otp.user_data)
    serializer = RegisterSerializer(data=user_data)
    if not serializer.is_valid():
        return Response({'errors': serializer.errors}, status=400)

    user = serializer.save()

    # Process referral if code present
    referral_code = user_data.get('referral_code')
    if referral_code:
        process_referral_bonus(user, referral_code)

    # Mark OTP as used
    reg_otp.is_used = True
    reg_otp.save()

    # ---------- NEW: Save device fingerprint ----------
    fingerprint = request.data.get('device_fingerprint')
    if fingerprint:
    	device_obj, created = DeviceFingerprint.objects.get_or_create(
        	fingerprint=fingerprint,
        	defaults={
        	    'user': user,
        	    'registration_count': 1,
        	},
    	)
    	if not created:
        	device_obj.user = user
        	device_obj.registration_count = F('registration_count') + 1
        	device_obj.save(update_fields=['user', 'registration_count'])
    # -------------------------------------------------

    # Generate tokens
    refresh = RefreshToken.for_user(user)

    return Response({
        'status': 'success',
        'message': 'Account created successfully.',
        'user': {
            'id': user.id,
            'username': user.username,
            'email': user.email,
            'first_name': user.first_name,
            'referral_id': user.referral_id,
        },
        'access': str(refresh.access_token),
        'refresh': str(refresh),
    }, status=201)


@api_view(['GET'])
@permission_classes([IsAuthenticated])
def referred_users_list(request):
    try:

        referrals = Referral.objects.filter(
            referrer=request.user
        ).select_related('referred_user')

        data = []

        for referral in referrals:

            referred_user = referral.referred_user

            data.append({
                'id': referral.id,
                'name': referred_user.get_full_name() or referred_user.username,
                'username': referred_user.username,
                'email': referred_user.email,
                'earned': float(referral.registration_bonus),
                'registration_reward_paid': referral.registration_reward_paid,
                'joined_date': referral.created_at.strftime('%d %b %Y')
            })

        return Response({
            'success': True,
            'count': len(data),
            'referral_code': request.user.referral_id,
            'referred_users': data
        })

    except Exception as e:
        return Response({
            'success': False,
            'error': str(e)
        }, status=500)


@api_view(['POST'])
@permission_classes([AllowAny])
@throttle_classes([LoginRateThrottle])
def login_view(request):
    """
    Login user with username or email
    POST /api/auth/login/
    """
    serializer = LoginSerializer(data=request.data)
    
    if serializer.is_valid():
        user = serializer.validated_data['user']
        
        # Generate tokens
        refresh = RefreshToken.for_user(user)

        # Create secure Django session
        login(request, user)
        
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
            'access': str(refresh.access_token),
            'refresh': str(refresh),
        }, status=status.HTTP_200_OK)
    
    return Response({
        'status': 'error',
        'message': 'Login failed.',
        'errors': serializer.errors
    }, status=status.HTTP_401_UNAUTHORIZED)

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
    today = timezone.now().date()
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
    return Response(data, status=status.HTTP_200_OK)


# ===== List Users (with delete) =====
@api_view(['GET', 'DELETE'])
@permission_classes([IsAuthenticated, IsSuperUser])
def manage_users_api(request):
    if request.method == 'GET':
        users = User.objects.all().order_by('-date_joined')
        data = [{
            'id': user.id,
            'username': user.username,
            'email': user.email,
            'first_name': user.first_name,
            'is_staff': user.is_staff,
            'date_joined': user.date_joined.strftime('%d %b %Y'),
            'referral_id': user.referral_id,
        } for user in users]
        return Response(data, status=status.HTTP_200_OK)
    
    elif request.method == 'DELETE':
        user_id = request.data.get('user_id')
        if not user_id:
            return Response({'error': 'user_id required'}, status=400)
        try:
            user = User.objects.get(id=user_id)
            if user.is_superuser:
                return Response({'error': 'Cannot delete superuser'}, status=403)
            user.delete()
            return Response({'success': True, 'message': 'User deleted'}, status=200)
        except User.DoesNotExist:
            return Response({'error': 'User not found'}, status=404)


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
    today = timezone.now().date()
    picks_today = PickedNumber.objects.filter(watch_date=today)
    count_dict = {}
    for pick in picks_today:
        num = pick.picked_number
        count_dict[num] = count_dict.get(num, 0) + 1
    
    min_count = None
    least_numbers = []
    for i in range(1, 100):
        cnt = count_dict.get(i, 0)
        if min_count is None or cnt < min_count:
            min_count = cnt
            least_numbers = [i]
        elif cnt == min_count:
            least_numbers.append(i)
    
    return Response({
        'least_count': min_count,
        'numbers': least_numbers,
    }, status=200)


# ===== Set Winning Number (Admin) =====
@api_view(['POST'])
@permission_classes([IsAuthenticated, IsSuperUser])
def set_winning_number_api(request):
    winning_number = request.data.get('winning_number')
    
    if not winning_number or not (1 <= int(winning_number) <= 99):
        return Response({'error': 'Winning number must be between 1 and 99'}, status=400)
    
    try:
        winning_number = int(winning_number)
    except ValueError:
        return Response({'error': 'Invalid number'}, status=400)
    
    today = timezone.now().date()
    
    # âœ… Get or create result
    result, created = Result.objects.get_or_create(
        date=today,
        defaults={
            'winning_number': winning_number,
            'source': 'admin',
            'status': 'pending',
            'prize_pool': Decimal('15.00'),
        }
    )
    
    # âœ… If exists, update winning number
    if not created:
        if result.status == 'announced':
            return Response({'error': 'Cannot change winning number after announcement'}, status=400)
        result.winning_number = winning_number
        result.save()
    
    # Calculate winners
    result.calculate_winners()
    
    return Response({
        'success': True,
        'winning_number': result.winning_number,
        'total_winners': result.total_winners,
        'prize_per_winner': float(result.total_distributed / result.total_winners) if result.total_winners > 0 else 0,
        'total_distributed': float(result.total_distributed),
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

# ---------- Users & Wallets ----------
@api_view(['GET'])
@permission_classes([IsAuthenticated, IsSuperUser])
def admin_users_wallets(request):
    search = request.GET.get('search', '')
    sort = request.GET.get('sort', '-date_joined')  # default newest

    users = User.objects.all().prefetch_related('wallet')
    if search:
        users = users.filter(
            Q(username__icontains=search) |
            Q(first_name__icontains=search) |
            Q(email__icontains=search)
        )
    users = users.order_by(sort)

    paginator = PageNumberPagination()
    paginator.page_size = 20
    result_page = paginator.paginate_queryset(users, request)

    data = []
    for user in result_page:
        wallet = getattr(user, 'wallet', None)
        data.append({
            'id': user.id,
            'first_name': user.first_name,
            'username': user.username,
            'email': user.email,
            'wallet_balance': float(wallet.available_balance) if wallet else 0.0,
            'total_earnings': float(wallet.total_earned) if wallet else 0.0,
            'total_withdrawn': float(wallet.total_withdrawn) if wallet else 0.0,
            'date_joined': user.date_joined.strftime('%d %b %Y'),
            'referral_count': user.referral_count,
        })

    total_wallet_amount = Wallet.objects.aggregate(Sum('available_balance'))['available_balance__sum'] or 0.0

    return Response({
        'total_users': users.count(),
        'total_wallet_amount': float(total_wallet_amount),
        'users': data,
        'next': paginator.get_next_link(),
        'previous': paginator.get_previous_link(),
    })

# ---------- Prize Configuration ----------
@api_view(['GET', 'POST'])
@permission_classes([IsAuthenticated, IsSuperUser])
def admin_prize_config(request):
    if request.method == 'GET':
        today = timezone.now().date()
        result = Result.objects.filter(date=today).first()
        
        # âœ… Return default if no result exists yet
        if result:
            prize_pool = float(result.prize_pool)
        else:
            prize_pool = 150.00
        
        return Response({'today_prize_pool': prize_pool})

    elif request.method == 'POST':
        amount = request.data.get('amount')
        
        if amount is None or amount == '':
            return Response({'error': 'Prize pool amount is required.'}, status=400)
        
        try:
            amount_decimal = Decimal(str(amount))
        except (ValueError, TypeError):
            return Response({'error': 'Invalid amount format.'}, status=400)
        
        if amount_decimal <= 0:
            return Response({'error': 'Prize pool amount must be greater than 0.'}, status=400)
        
        today = timezone.now().date()
        
        # âœ… Try to get existing, or create new
        result = Result.objects.filter(date=today).first()
        
        if result:
            # Update existing
            if result.status == 'announced':
                return Response({'error': 'Cannot change prize pool after winner announcement.'}, status=400)
            result.prize_pool = amount_decimal
            result.save()
        else:
            # Create new with just prize pool (winning_number is optional now)
            result = Result.objects.create(
                date=today,
                prize_pool=amount_decimal,
                source='admin',
                status='pending',
                winning_number=None  # âœ… Explicitly set to None
            )
        
        return Response({
            'success': True,
            'prize_pool': float(result.prize_pool),
            'message': f'Prize pool updated to â‚¹{float(amount_decimal)}'
        }, status=200)

# ---------- get prize pool money ------------

def invalidate_prize_pool_cache(date_obj=None):
    date_obj = date_obj or timezone.now().date()
    try:
        cache.delete(CacheKeys.prize_pool(date_obj.isoformat()))
    except Exception as e:
        logger.warning(f"Cache invalidation failed for prize_pool:{date_obj}: {e}")


@api_view(['GET'])
@permission_classes([IsAuthenticated])
def today_prize_pool_api(request):
    today = timezone.now().date()
    cache_key = CacheKeys.prize_pool(today.isoformat())

    try:
        cached_data = cache.get(cache_key)
        if cached_data is not None:
            return Response(cached_data)
    except Exception as e:
        logger.warning(f"Cache read failed for {cache_key}: {e}")

    result = Result.objects.filter(date=today).first()
    response_data = {'prize_pool': float(result.prize_pool) if result else 150.00}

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
    today = timezone.now().date()
    result = Result.objects.filter(date=today, status='pending').first()
    if not result:
        return Response({'error': 'No pending result for today.'}, status=400)

    # Double-check winning number has been set
    if not result.winning_number:
        return Response({'error': 'Winning number not set yet.'}, status=400)

    # Announce
    result.status = 'announced'
    result.save()  # This triggers calculate_winners() inside save()

    WinnerAnnouncement.objects.create(
        result=result,
        title="ðŸŽ‰ Winners Announced",
        message=f"Winners for {today.strftime('%d %b %Y')} have been announced. Check the leaderboard now."
    )

    return Response({
        'success': True,
        'winning_number': result.winning_number,
        'total_winners': result.total_winners,
        'prize_per_winner': float(
            result.prize_pool / result.total_winners
        ) if result.total_winners > 0 else 0,
        'total_distributed': float(result.total_distributed),
    }, status=200)

@api_view(['GET', 'POST'])
@permission_classes([IsAuthenticated, IsSuperUser])
def admin_payment_requests(request):

    # =====================================
    # GET ALL WITHDRAWAL REQUESTS
    # =====================================
    if request.method == 'GET':

        search = request.GET.get('search', '')

        withdrawals = WithdrawalRequest.objects.select_related(
            'user'
        ).all().order_by('-created_at')

        # Search only
        if search:
            withdrawals = withdrawals.filter(
                Q(user__username__icontains=search) |
                Q(user__first_name__icontains=search) |
                Q(user__last_name__icontains=search)
            )

        print("TOTAL WITHDRAWALS:", withdrawals.count())

        paginator = PageNumberPagination()
        paginator.page_size = 20

        print("TOTAL WITHDRAWALS:", withdrawals.count())
        print("ALL RECORDS:", list(withdrawals.values('id', 'status', 'amount')))

        result_page = paginator.paginate_queryset(
            withdrawals,
            request
        )

        serializer = WithdrawalRequestSerializer(
            result_page,
            many=True,
            context={'request': request}
        )

        return paginator.get_paginated_response(
            serializer.data
        )

    # =====================================
    # POST ACTIONS
    # =====================================
    action = request.data.get('action')
    withdrawal_id = request.data.get('id')

    if not withdrawal_id:
        return Response({
            'success': False,
            'error': 'Withdrawal ID is required'
        }, status=400)

    try:
        withdrawal = WithdrawalRequest.objects.select_related(
            'user'
        ).get(id=withdrawal_id)

    except WithdrawalRequest.DoesNotExist:
        return Response({
            'success': False,
            'error': 'Withdrawal request not found'
        }, status=404)

    # =====================================
    # APPROVE
    # =====================================
    if action == 'approve':

        if withdrawal.status != 'pending':
            return Response({
                'success': False,
                'error': 'Only pending requests can be approved'
            }, status=400)

        wallet = getattr(withdrawal.user, 'wallet', None)

        if not wallet:
            return Response({
                'success': False,
                'error': 'Wallet not found'
            }, status=400)

        if wallet.available_balance < withdrawal.amount:
            return Response({
                'success': False,
                'error': 'Insufficient wallet balance'
            }, status=400)

        # Deduct withdrawal amount
        wallet.available_balance -= withdrawal.amount
        wallet.total_withdrawn += withdrawal.amount
        wallet.save()

        # =====================================
        # FIRST WITHDRAWAL REFERRAL BONUS
        # =====================================

        previous_withdrawals = WithdrawalRequest.objects.filter(
            user=withdrawal.user,
            status__in=['approved', 'paid']
        ).exclude(
            id=withdrawal.id
        ).exists()

        if not previous_withdrawals and withdrawal.user.refferred_by:

            try:
                referrer = User.objects.get(
                    referral_id=withdrawal.user.refferred_by
                )

                referrer_wallet, created = Wallet.objects.get_or_create(
                    user=referrer
                )

                BONUS_AMOUNT = Decimal('500.00')

                referrer_wallet.available_balance += BONUS_AMOUNT
                referrer_wallet.total_earned += BONUS_AMOUNT
                referrer_wallet.save()

                referrer.referral_bonus += BONUS_AMOUNT
                referrer.save()

                ReferralReward.objects.create(
                    referral=Referral.objects.get(
                        referred_user=withdrawal.user
                    ),
                    amount=BONUS_AMOUNT,
                    reward_type='activity'
                )

                print(
                    f"â‚¹500 First Withdrawal Bonus credited to {referrer.username}"
                )

            except User.DoesNotExist:
                pass

            except Referral.DoesNotExist:
                pass

        withdrawal.status = 'approved'
        withdrawal.approved_by = request.user
        withdrawal.approved_at = timezone.now()
        withdrawal.save()

    # =====================================
    # REJECT
    # =====================================
    elif action == 'reject':

        if withdrawal.status == 'paid':
            return Response({
                'success': False,
                'error': 'Paid request cannot be rejected'
            }, status=400)

        withdrawal.status = 'rejected'
        withdrawal.save()

    # =====================================
    # MARK AS PAID
    # =====================================
    elif action == 'pay':

        if withdrawal.status != 'approved':
            return Response({
                'success': False,
                'error': 'Only approved requests can be marked as paid'
            }, status=400)

        wallet = getattr(withdrawal.user, 'wallet', None)

        if not wallet:
            return Response({
                'success': False,
                'error': 'Wallet not found'
            }, status=400)

        if wallet.available_balance < withdrawal.amount:
            return Response({
                'success': False,
                'error': 'Insufficient wallet balance'
            }, status=400)

        wallet.save()

        withdrawal.status = 'paid'
        withdrawal.paid_at = timezone.now()
        withdrawal.save()

    else:
        return Response({
            'success': False,
            'error': 'Invalid action'
        }, status=400)

    return Response({
        'success': True,
        'message': f'Withdrawal {action} successful',
        'withdrawal_id': withdrawal.id,
        'status': withdrawal.status
    })

@api_view(['POST'])
@permission_classes([IsAuthenticated])
def logout_view(request):
    try:
        refresh_token = request.data.get('refresh')

        if refresh_token:
            token = RefreshToken(refresh_token)
            token.blacklist()

        return Response({
            'status': 'success',
            'message': 'Logged out successfully.'
        }, status=status.HTTP_200_OK)

    except Exception as e:
        return Response({
            'status': 'error',
            'message': str(e)
        }, status=status.HTTP_400_BAD_REQUEST)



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

    elif request.method == 'PUT':
        serializer = UserProfileSerializer(user, data=request.data, partial=True, context={'request': request})
        if serializer.is_valid():
            serializer.save()
            invalidate_profile_cache(user.id)   # bust stale cache immediately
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
            'access': str(refresh_token.access_token),
        }, status=status.HTTP_200_OK)
    except Exception as e:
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
    today = timezone.now().date()

    # Ads watched today
    ads_watched = AdWatch.objects.filter(
        user=user,
        watch_date=today,
        is_completed=True
    ).count()
    daily_limit = 2
    can_pick = ads_watched >= daily_limit

    # Today's pick status
    today_entry = PickedNumber.objects.filter(
        user=user,
        watch_date=today
    ).first()

    # Previous winning number (most recent announced result before today)
    previous_winning = None
    latest_result = Result.objects.filter(
        date__lt=today,
        status='announced'
    ).order_by('-date').first()
    if latest_result:
        previous_winning = latest_result.winning_number

    print('==========================')

    print("USER:", request.user)
    print("AUTH:", request.user.is_authenticated)
    print("TODAY:", today)
    print("ADS WATCHED:", ads_watched)
    print("CAN PICK:", can_pick)

    print('==========================')
    data = {
        'ads_watched_today': ads_watched,
        'daily_ad_limit': daily_limit,
        'can_pick': can_pick,
        'entry_submitted': today_entry is not None,
        'today_pick': today_entry.picked_number if today_entry else None,
        'previous_winning_number': previous_winning,
        'picking_closed': not is_picking_time_open(),
    }

    return JsonResponse(data, status=200)

def is_picking_time_open():
    current_time = timezone.localtime().time()

    start_time = time(0, 0)   # 12:00 AM
    end_time = time(17, 0)    # 5:00 PM

    return start_time <= current_time < end_time

@api_view(['POST'])
@permission_classes([IsAuthenticated])
def pick_number_api(request):


    print("==========================")
    print("USER:", request.user)
    print("AUTH:", request.user.is_authenticated)
    print("==========================")

    # =====================================
    # PICKING TIME VALIDATION
    # =====================================

    if not is_picking_time_open():

        return JsonResponse(
            {
                'success': False,
                'error': (
                    'ðŸŽ‰ Winners are being announced. '
                    'Number selection is closed for today. '
                    'Please wait until tomorrow.'
                ),
                'picking_closed': True
            },
            status=403
        )

    try:

        data = json.loads(request.body)
        picked_num = data.get('picked_number')

        # Validate number
        if not picked_num or not (1 <= int(picked_num) <= 99):
            return JsonResponse(
                {'error': 'Number must be between 1 and 99'},
                status=400
            )

        today = timezone.now().date()

        # =====================================
        # TOTAL ADS WATCHED TODAY
        # =====================================
        ads_today = AdWatch.objects.filter(
            user=request.user,
            watch_date=today,
            is_completed=True
        ).count()

        # =====================================
        # EXTRA PICK RECORD
        # =====================================
        extra = ExtraPickChance.objects.filter(
            user=request.user,
            earned_date=today
        ).first()

        # =====================================
        # NORMAL PICK REQUIRES 2 ADS
        # =====================================
        if ads_today < 2:
            return JsonResponse(
                {
                    'error': (
                        f'You must watch 2 ads today. '
                        f'You have watched {ads_today}.'
                    )
                },
                status=403
            )

        # =====================================
        # HOW MANY PICKS ALREADY USED TODAY
        # =====================================
        picks_used_today = PickedNumber.objects.filter(
            user=request.user,
            watch_date=today
        ).count()

        # =====================================
        # ALLOWED PICKS
        # Normal = 1
        # Extra = remaining chances
        # =====================================
        allowed_picks = 1

        if extra:

            # User must complete required ads
            if extra.ads_watched >= extra.ads_required:

                allowed_picks += extra.remaining

        # =====================================
        # LIMIT REACHED
        # =====================================
        if picks_used_today >= allowed_picks:

            return JsonResponse(
                {
                    'error': 'No pick chances remaining today.'
                },
                status=400
            )

        # =====================================
        # SAVE PICK
        # =====================================
        entry = PickedNumber.objects.create(
            user=request.user,
            picked_number=picked_num,
            watch_date=today
        )

        # =====================================
        # USE EXTRA CHANCE
        # First pick is normal pick
        # Remaining picks consume extra chances
        # =====================================
        if extra and picks_used_today >= 1:

            extra.used_chances += 1
            extra.save()

        return JsonResponse(
            {
                'success': True,
                'id': entry.id,
                'picked_number': picked_num,
                'remaining_extra_picks': (
                    extra.remaining if extra else 0
                )
            }
        )

    except json.JSONDecodeError:
        return JsonResponse(
            {'error': 'Invalid JSON'},
            status=400
        )

    except Exception as e:
        print("Pick Number Error:", str(e))
     
        return JsonResponse(
            {'error': str(e)},
            status=500
        )


def calculate_user_streak(user):
    """
    Calculate user's current winning streak
    Counts consecutive days where user picked and won
    """
    from datetime import timedelta
    
    today = timezone.now().date()
    streak = 0
    current_date = today
    
    try:
        while True:
            # Check if user picked on this date
            picked = PickedNumber.objects.filter(
                user=user,
                watch_date=current_date
            ).first()
            
            if not picked:
                break
            
            # Check if that number was winning
            result = Result.objects.filter(date=current_date).first()
            if result and result.winning_number == picked.picked_number:
                streak += 1
                current_date -= timedelta(days=1)
            else:
                break
    
    except Exception as e:
        logger.warning(f"Error calculating streak for user {user.id}: {str(e)}")
        streak = 0
    
    return streak


def get_most_picked_numbers(date, limit=3):
    """
    Get the most frequently picked numbers for a specific date
    """
    try:
        from django.db.models import Count
        
        most_picked = PickedNumber.objects.filter(
            watch_date=date
        ).values('picked_number').annotate(
            count=Count('id')
        ).order_by('-count')[:limit]
        
        return [item['picked_number'] for item in most_picked]
    
    except Exception as e:
        logger.warning(f"Error getting most picked numbers: {str(e)}")
        return []


def get_recent_winners(limit=5):
    """
    Get recent winners with their prize amounts
    Returns data for displaying in template
    """
    try:
        winners = PickedNumber.objects.filter(
            is_winner=True
        ).select_related('user').order_by(
            '-submitted_at'
        )[:limit].values(
            'user__username',
            'picked_number',
            'prize_amount',
            'submitted_at'
        )
        
        return list(winners)
    
    except Exception as e:
        logger.warning(f"Error getting recent winners: {str(e)}")
        return []
    

def check_ad_completed(user):
    """
    Check if user has completed ad for today
    Implement based on your AdWatch model
    """
    try:
        today = timezone.now().date()
        # Implement your ad checking logic here
        # For now, returning True as placeholder
        return True
    
    except Exception as e:
        logger.warning(f"Error checking ad completion: {str(e)}")
        return False
    
    
def get_wallet_data(user):
    try:
        winning_picks = PickedNumber.objects.filter(
            user=user,
            is_winner=True
        )

        total_earnings = winning_picks.aggregate(
            total=Sum('prize_amount')
        )['total'] or Decimal('0.00')

        wallet = getattr(user, 'wallet', None)

        total_withdrawn = (
            wallet.total_withdrawn
            if wallet
            else Decimal('0.00')
        )

        referral_earnings = user.referral_bonus or Decimal('0.00')

        available_balance = (
            total_earnings +
            referral_earnings -
            total_withdrawn
        )

        return {
            'available_balance': float(available_balance),
            'total_earnings': float(total_earnings),
            'total_withdrawn': float(total_withdrawn),
            'referral_earnings': float(referral_earnings),
            'updated_at': timezone.now().isoformat(),
        }

    except Exception as e:
        logger.error(f"Error getting wallet data: {str(e)}")
        return {
            'available_balance': 0,
            'total_earnings': 0,
            'total_withdrawn': 0,
            'referral_earnings': 0,
            'updated_at': timezone.now().isoformat(),
        }


def get_wallet_statistics(user):
    """
    Get wallet statistics:
    - Total wins
    - Total losses
    - Win rate percentage
    - Current streak
    - Best streak
    - Total picks
    """
    try:
        all_picks = PickedNumber.objects.filter(user=user)
        total_picks = all_picks.count()
        
        # Total wins
        total_wins = all_picks.filter(is_winner=True).count()
        
        # Total losses
        total_losses = all_picks.filter(is_winner=False).count()
        
        # Win rate
        win_rate = (total_wins / total_picks * 100) if total_picks > 0 else 0
        
        # Current streak
        current_streak = calculate_user_streak(user)
        
        # Best streak (all time)
        best_streak = calculate_best_streak(user)
        
        return {
            'total_wins': total_wins,
            'total_losses': total_losses,
            'win_rate': round(win_rate, 1),
            'current_streak': current_streak,
            'best_streak': best_streak,
            'total_picks': total_picks,
        }
    
    except Exception as e:
        logger.error(f"Error getting wallet statistics: {str(e)}")
        return {
            'total_wins': 0,
            'total_losses': 0,
            'win_rate': 0,
            'current_streak': 0,
            'best_streak': 0,
            'total_picks': 0,
        }


def calculate_user_streak(user):
    """
    Calculate current consecutive winning streak
    """
    try:
        today = timezone.now().date()
        streak = 0
        current_date = today
        
        while True:
            picked = PickedNumber.objects.filter(
                user=user,
                watch_date=current_date
            ).first()
            
            if not picked:
                break
            
            result = Result.objects.filter(date=current_date).first()
            if result and result.winning_number == picked.picked_number:
                streak += 1
                current_date -= timedelta(days=1)
            else:
                break
        
        return streak
    
    except Exception as e:
        logger.warning(f"Error calculating current streak: {str(e)}")
        return 0


def calculate_best_streak(user):
    """
    Calculate best (all-time) streak
    """
    try:
        all_picks = PickedNumber.objects.filter(
            user=user
        ).select_related('picked_number').order_by('-watch_date')
        
        best_streak = 0
        current_streak = 0
        
        for pick in all_picks:
            result = Result.objects.filter(date=pick.watch_date).first()
            if result and result.winning_number == pick.picked_number:
                current_streak += 1
                best_streak = max(best_streak, current_streak)
            else:
                current_streak = 0
        
        return best_streak
    
    except Exception as e:
        logger.warning(f"Error calculating best streak: {str(e)}")
        return 0


def get_pick_history(user, limit=10):
    """
    Get user's recent pick history with results
    """
    try:
        picks = PickedNumber.objects.filter(
            user=user
        ).order_by('-watch_date')[:limit]
        
        history = []
        for pick in picks:
            result = Result.objects.filter(date=pick.watch_date).first()
            
            history.append({
                'date': pick.watch_date.strftime('%d %b %Y'),
                'picked_number': pick.picked_number,
                'winning_number': result.winning_number if result else 'N/A',
                'is_winner': pick.is_winner,
                'prize_amount': float(pick.prize_amount),
                'status': 'ðŸ† Won' if pick.is_winner else 'âŒ Lost',
            })
        
        return history
    
    except Exception as e:
        logger.error(f"Error getting pick history: {str(e)}")
        return []


def get_withdrawal_history(user, limit=5):
    """
    Get user's withdrawal history
    Note: Implement with actual Withdrawal model
    """
    try:
        # Mock data - replace with actual Withdrawal model queries
        withdrawals = [
            {
                'amount': 3500.00,
                'status': 'Pending',
                'date': (timezone.now() - timedelta(days=2)).strftime('%d %b %Y'),
                'status_color': 'pending',
            },
            {
                'amount': 5000.00,
                'status': 'Approved',
                'date': (timezone.now() - timedelta(days=8)).strftime('%d %b %Y'),
                'status_color': 'approved',
            },
            {
                'amount': 1000.00,
                'status': 'Rejected',
                'date': (timezone.now() - timedelta(days=14)).strftime('%d %b %Y'),
                'status_color': 'rejected',
            },
        ]
        return withdrawals
    
    except Exception as e:
        logger.error(f"Error getting withdrawal history: {str(e)}")
        return []


def get_referral_info(user):
    """
    Get user's referral information
    """
    try:
        referral_info = {
            'referral_code': user.referral_id or 'N/A',
            'referral_count': user.referral_count,
            'referral_earnings': float(user.referral_bonus or 0),
            'earnings_per_referral': 5.00,  # â‚¹5 per referral
        }
        return referral_info
    
    except Exception as e:
        logger.error(f"Error getting referral info: {str(e)}")
        return {
            'referral_code': 'N/A',
            'referral_count': 0,
            'referral_earnings': 0,
            'earnings_per_referral': 5.00,
        }


def get_lucky_number_insights(user):
    """
    Get insights about user's lucky numbers
    """
    try:
        # Most picked number
        most_picked = PickedNumber.objects.filter(
            user=user
        ).values('picked_number').annotate(
            count=Count('id')
        ).order_by('-count').first()
        
        # Most successful number (won with)
        most_successful = PickedNumber.objects.filter(
            user=user,
            is_winner=True
        ).values('picked_number').annotate(
            count=Count('id')
        ).order_by('-count').first()
        
        # Recent winning numbers
        recent_wins = PickedNumber.objects.filter(
            user=user,
            is_winner=True
        ).order_by('-watch_date').values_list('picked_number', flat=True)[:3]
        
        insights = {
            'most_picked': most_picked['picked_number'] if most_picked else None,
            'most_picked_count': most_picked['count'] if most_picked else 0,
            'most_successful': most_successful['picked_number'] if most_successful else None,
            'most_successful_wins': most_successful['count'] if most_successful else 0,
            'recent_trending': list(recent_wins),
            'suggested_numbers': [7, 23, 42, 56, 88, 91],  # AI suggestions
        }
        return insights
    
    except Exception as e:
        logger.error(f"Error getting lucky number insights: {str(e)}")
        return {
            'most_picked': None,
            'most_picked_count': 0,
            'most_successful': None,
            'most_successful_wins': 0,
            'recent_trending': [],
            'suggested_numbers': [7, 23, 42, 56, 88, 91],
        }


# ===== WITHDRAWAL REQUEST API =====
@api_view(['POST'])
@permission_classes([IsAuthenticated])
def request_withdrawal(request):

    try:
        amount = Decimal(str(request.data.get('amount', 0)))
        payment_method = request.data.get('payment_method', 'upi')

        user = request.user

        MIN_WITHDRAWAL = Decimal('300.00')

        if amount < MIN_WITHDRAWAL:
            return Response({
                'error': f'Minimum withdrawal amount is â‚¹{MIN_WITHDRAWAL}'
            }, status=400)

        wallet = Wallet.objects.get(user=user)

        if amount > wallet.available_balance:
            return Response({
                'error': 'Insufficient balance'
            }, status=400)

        # Prevent multiple pending requests
        if WithdrawalRequest.objects.filter(
            user=user,
            status='pending'
        ).exists():

            return Response({
                'error': 'You already have a pending withdrawal request'
            }, status=400)

        withdrawal = WithdrawalRequest.objects.create(
            user=user,
            amount=amount,
            payment_method='upi',
            payment_details=user.wallet.upi_id or ''
        )

        return Response({
            'success': True,
            'message': 'Withdrawal request submitted successfully',
            'withdrawal_id': withdrawal.id,
            'status': withdrawal.status
        })

    except Exception as e:
        return Response({
            'error': str(e)
        }, status=500)


# ===== GET WALLET DATA API (AJAX) =====
@api_view(['GET'])
@permission_classes([IsAuthenticated])
def wallet_data_api(request):
    """
    AJAX endpoint to fetch wallet data (for real-time updates)
    """
    try:
        user = request.user
        wallet_data = get_wallet_data(user)
        stats = get_wallet_statistics(user)
        
        return JsonResponse({
            'success': True,
            'wallet': wallet_data,
            'stats': stats,
        })
    
    except Exception as e:
        logger.error(f"Error fetching wallet data: {str(e)}")
        return JsonResponse({'error': 'Failed to fetch data'}, status=500)


# ===== REFERRAL API =====
@login_required
@require_http_methods(["GET"])
def referral_stats(request):
    """
    Get user's referral statistics
    """
    try:
        user = request.user
        referral_info = get_referral_info(user)
        
        return JsonResponse({
            'success': True,
            'referral': referral_info,
        })
    
    except Exception as e:
        logger.error(f"Error fetching referral stats: {str(e)}")
        return JsonResponse({'error': 'Failed to fetch data'}, status=500)
    
def get_referral_statistics(user):
    """
    Get user's referral statistics:
    - Total referrals
    - Total referral earnings
    - Active referrals (in progress)
    - Completed referrals
    """
    try:
        all_referrals = Referral.objects.filter(referrer=user)
        total_referrals = all_referrals.count()
        
        # Calculate total earnings from referrals
        total_earnings = Decimal('0.00')
        
        for referral in all_referrals:
            # Registration bonus
            if referral.registration_reward_paid:
                total_earnings += referral.registration_bonus
            
            # Activity bonus (if earned)
            if referral.activity_reward_paid:
                total_earnings += referral.activity_bonus
        
        # Active referrals (0-9 days completed)
        active_referrals = all_referrals.filter(
            active_days__lt=ACTIVE_DAYS_REQUIRED
        ).count()
        
        # Completed referrals (10+ days completed)
        completed_referrals = all_referrals.filter(
            active_days__gte=ACTIVE_DAYS_REQUIRED
        ).count()
        
        return {
            'total_referrals': total_referrals,
            'total_earnings': float(total_earnings),
            'active_referrals': active_referrals,
            'completed_referrals': completed_referrals,
        }
    
    except Exception as e:
        logger.error(f"Error getting referral statistics: {str(e)}")
        return {
            'total_referrals': 0,
            'total_earnings': 0.00,
            'active_referrals': 0,
            'completed_referrals': 0,
        }


def get_referred_users(user, limit=10):
    """
    Get list of users referred by the user with their progress
    """
    try:
        referrals = Referral.objects.filter(
            referrer=user
        ).order_by('-created_at')[:limit]
        
        referred_list = []
        
        for referral in referrals:
            referred_user = referral.referred_user
            active_days = referral.active_days
            progress_percent = min((active_days / ACTIVE_DAYS_REQUIRED) * 100, 100)
            
            # Determine status
            if active_days >= ACTIVE_DAYS_REQUIRED:
                status = 'Completed'
                status_type = 'done'
            else:
                status = 'In Progress'
                status_type = 'progress'
            
            # Calculate earned amount
            earned = Decimal('0.00')
            if referral.registration_reward_paid:
                earned += referral.registration_bonus
            if referral.activity_reward_paid:
                earned += referral.activity_bonus
            
            referred_list.append({
                'name': referred_user.get_full_name() or referred_user.username,
                'joined_date': referral.created_at.strftime('%d %b %Y'),
                'active_days': active_days,
                'required_days': ACTIVE_DAYS_REQUIRED,
                'progress_percent': int(progress_percent),
                'earned_amount': float(earned),
                'status': status,
                'status_type': status_type,
                'registration_paid': referral.registration_reward_paid,
                'activity_paid': referral.activity_reward_paid,
            })
        
        return referred_list
    
    except Exception as e:
        logger.error(f"Error getting referred users: {str(e)}")
        return []


def get_top_referrers(limit=10):
    """
    Get top referrers in the system (leaderboard)
    """
    try:
        top_users = CustomUser.objects.annotate(
            ref_count=Count('referrals_made')
        ).filter(
            ref_count__gt=0
        ).order_by('-ref_count')[:limit]
        
        leaderboard = []
        
        for rank, user in enumerate(top_users, 1):
            # Calculate earnings
            earnings = Decimal('0.00')
            referrals = Referral.objects.filter(referrer=user)
            
            for ref in referrals:
                if ref.registration_reward_paid:
                    earnings += ref.registration_bonus
                if ref.activity_reward_paid:
                    earnings += ref.activity_bonus
            
            leaderboard.append({
                'rank': rank,
                'username': user.username,
                'referral_count': user.referrals_made.count(),
                'earnings': float(earnings),
            })
        
        return leaderboard
    
    except Exception as e:
        logger.error(f"Error getting top referrers: {str(e)}")
        return []


def get_user_achievements(user):
    """
    Get user's achievement badges based on referral count
    """
    try:
        total_referrals = user.referrals_made.count()
        
        achievements = {
            'first': {
                'icon': 'ðŸŽ¯',
                'label': 'First Referral',
                'required': 1,
                'unlocked': total_referrals >= 1,
            },
            'fire': {
                'icon': 'ðŸ”¥',
                'label': '10 Referrals',
                'required': 10,
                'unlocked': total_referrals >= 10,
            },
            'diamond': {
                'icon': 'ðŸ’Ž',
                'label': '50 Referrals',
                'required': 50,
                'unlocked': total_referrals >= 50,
            },
            'crown': {
                'icon': 'ðŸ‘‘',
                'label': '100 Referrals',
                'required': 100,
                'unlocked': total_referrals >= 100,
            },
            'master': {
                'icon': 'ðŸ†',
                'label': 'Referral Master',
                'required': 200,
                'unlocked': total_referrals >= 200,
            },
        }
        
        return achievements
    
    except Exception as e:
        logger.error(f"Error getting achievements: {str(e)}")
        return {}


def get_recent_activity(user, limit=5):
    """
    Get recent referral activity feed
    """
    try:
        activities = []
        referrals = Referral.objects.filter(
            referrer=user
        ).order_by('-created_at')[:limit * 2]
        
        for referral in referrals:
            referred_user = referral.referred_user
            
            # Registration activity
            if referral.created_at:
                activities.append({
                    'type': 'registration',
                    'icon': 'ðŸ“±',
                    'color': '#22C55E',
                    'message': f"{referred_user.username} joined using your link.",
                    'timestamp': referral.created_at,
                })
            
            # Registration bonus activity
            if referral.registration_reward_paid:
                activities.append({
                    'type': 'registration_bonus',
                    'icon': 'ðŸ’µ',
                    'color': '#6C63FF',
                    'message': f"â‚¹{referral.registration_bonus} registration bonus credited.",
                    'timestamp': referral.created_at + timedelta(minutes=5),
                })
            
            # Activity completion activity
            if referral.active_days >= ACTIVE_DAYS_REQUIRED and referral.activity_reward_paid:
                activities.append({
                    'type': 'activity_complete',
                    'icon': 'âœ…',
                    'color': '#22C55E',
                    'message': f"{referred_user.username} completed 10-day challenge.",
                    'timestamp': referral.created_at + timedelta(days=ACTIVE_DAYS_REQUIRED),
                })
            
            # Activity bonus activity
            if referral.activity_reward_paid:
                activities.append({
                    'type': 'activity_bonus',
                    'icon': 'ðŸŽ‰',
                    'color': '#FBBF24',
                    'message': f"â‚¹{referral.activity_bonus} bonus credited from {referred_user.username}.",
                    'timestamp': referral.created_at + timedelta(days=ACTIVE_DAYS_REQUIRED + 1),
                })
        
        # Sort by timestamp and return latest
        activities.sort(key=lambda x: x['timestamp'], reverse=True)
        
        return activities[:limit]
    
    except Exception as e:
        logger.error(f"Error getting recent activity: {str(e)}")
        return []


def get_earnings_breakdown(user):
    """
    Get breakdown of user's referral earnings
    """
    try:
        referrals = Referral.objects.filter(referrer=user)
        
        pending = Decimal('0.00')
        approved = Decimal('0.00')
        paid = Decimal('0.00')
        lifetime = Decimal('0.00')
        
        for referral in referrals:
            # Registration bonus
            if referral.registration_reward_paid:
                lifetime += referral.registration_bonus
                paid += referral.registration_bonus
            else:
                pending += referral.registration_bonus
            
            # Activity bonus
            if referral.active_days >= ACTIVE_DAYS_REQUIRED:
                if referral.activity_reward_paid:
                    lifetime += referral.activity_bonus
                    paid += referral.activity_bonus
                else:
                    approved += referral.activity_bonus
            
            # Add to lifetime
            if not referral.activity_reward_paid and referral.active_days >= ACTIVE_DAYS_REQUIRED:
                lifetime += referral.activity_bonus
        
        total = pending + approved + paid
        paid_percent = int((paid / lifetime * 100)) if lifetime > 0 else 0
        
        return {
            'pending': float(pending),
            'approved': float(approved),
            'paid': float(paid),
            'lifetime': float(lifetime),
            'total': float(total),
            'paid_percent': paid_percent,
        }
    
    except Exception as e:
        logger.error(f"Error getting earnings breakdown: {str(e)}")
        return {
            'pending': 0.00,
            'approved': 0.00,
            'paid': 0.00,
            'lifetime': 0.00,
            'total': 0.00,
            'paid_percent': 0,
        }


def generate_referral_link(user):
    """
    Generate user's referral link
    """
    try:
        referral_code = user.referral_id
        if not referral_code:
            return None
        
        domain = settings.SITE_DOMAIN or 'https://addraw.in'
        return f"{domain}/register?ref={referral_code}"
    
    except Exception as e:
        logger.error(f"Error generating referral link: {str(e)}")
        return None


# ===== PROCESS REFERRAL REGISTRATION =====
@login_required
@require_POST
@csrf_protect
def process_referral_registration(request):
    """
    Process when a referred user completes registration
    """
    try:
        data = json.loads(request.body)
        referrer_code = data.get('referrer_code')
        
        if not referrer_code:
            return JsonResponse({'error': 'Invalid referrer code'}, status=400)
        
        # Find referrer
        try:
            referrer = CustomUser.objects.get(referral_id=referrer_code)
        except CustomUser.DoesNotExist:
            return JsonResponse({'error': 'Referrer not found'}, status=404)
        
        # Check if referred user already exists
        if Referral.objects.filter(
            referrer=referrer,
            referred_user=request.user
        ).exists():
            return JsonResponse({'error': 'Already referred by this user'}, status=400)
        
        # Prevent self-referrals
        if referrer == request.user:
            return JsonResponse({'error': 'Cannot refer yourself'}, status=400)
        
        # Create referral record
        with transaction.atomic():
            referral = Referral.objects.create(
                referrer=referrer,
                referred_user=request.user,
                registration_bonus=REGISTRATION_BONUS,
                activity_bonus=ACTIVITY_BONUS,
            )
            
            # Credit registration bonus
            referrer.referral_bonus += REGISTRATION_BONUS
            referrer.referral_count += 1
            referrer.save()
            
            referral.registration_reward_paid = True
            referral.save()
        
        logger.info(f"Referral created: {referrer.username} â†’ {request.user.username}")
        
        return JsonResponse({
            'success': True,
            'message': 'Referral registered successfully',
            'bonus': float(REGISTRATION_BONUS),
        })
    
    except (json.JSONDecodeError, ValueError) as e:
        logger.warning(f"Invalid referral request: {str(e)}")
        return JsonResponse({'error': 'Invalid request data'}, status=400)
    except Exception as e:
        logger.error(f"Error processing referral: {str(e)}")
        return JsonResponse({'error': 'Server error'}, status=500)


# ===== UPDATE REFERRAL ACTIVITY =====
@login_required
@require_POST
@csrf_protect
def update_referral_activity(request):
    """
    Update active days for referred users
    Called daily to track ad watching streak
    """
    try:
        user = request.user
        
        # Find all referrals where this user is the referred person
        referrals = Referral.objects.filter(referred_user=user)
        
        today = timezone.now().date()
        
        for referral in referrals:
            # Check if user watched ads today
            today_pick = PickedNumber.objects.filter(
                user=user,
                watch_date=today
            ).exists()
            
            if today_pick and referral.active_days < ACTIVE_DAYS_REQUIRED:
                # Increment active days only if not already completed
                if referral.active_days < ACTIVE_DAYS_REQUIRED:
                    referral.active_days += 1
                    
                    # Award activity bonus on completion
                    if referral.active_days >= ACTIVE_DAYS_REQUIRED:
                        referral.activity_reward_paid = True
                        referral.referrer.referral_bonus += ACTIVITY_BONUS
                        referral.referrer.save()
                    
                    referral.save()
        
        logger.info(f"Updated referral activity for user {user.username}")
        
        return JsonResponse({
            'success': True,
            'message': 'Activity updated',
        })
    
    except Exception as e:
        logger.error(f"Error updating referral activity: {str(e)}")
        return JsonResponse({'error': 'Server error'}, status=500)


# ===== REFERRAL STATS API =====
@login_required
@require_http_methods(["GET"])
def referral_stats_api(request):
    """
    AJAX endpoint for real-time referral stats
    """
    try:
        user = request.user
        stats = get_referral_statistics(user)
        earnings = get_earnings_breakdown(user)
        
        return JsonResponse({
            'success': True,
            'stats': stats,
            'earnings': earnings,
        })
    
    except Exception as e:
        logger.error(f"Error fetching referral stats: {str(e)}")
        return JsonResponse({'error': 'Failed to fetch data'}, status=500)


# ===== LEADERBOARD API =====
@login_required
@require_http_methods(["GET"])
def leaderboard_api(request):
    """
    Get top referrers leaderboard (Redis-cached, 5 min TTL)
    """
    cache_key = CacheKeys.leaderboard()

    try:
        cached_data = cache.get(cache_key)
        if cached_data is not None:
            return JsonResponse(cached_data)
    except Exception as e:
        logger.warning(f"Cache read failed for {cache_key}: {e}")

    try:
        top_referrers = get_top_referrers(limit=20)
        response_data = {'success': True, 'leaderboard': top_referrers}

        try:
            cache.set(cache_key, response_data, CacheKeys.TTL_MEDIUM)
        except Exception as e:
            logger.warning(f"Cache write failed for {cache_key}: {e}")

        return JsonResponse(response_data)

    except Exception as e:
        logger.error(f"Error fetching leaderboard: {str(e)}")
        return JsonResponse({'error': 'Failed to fetch data'}, status=500)


# ===== CHECK REFERRER STATUS =====
def check_referrer_code(code):
    """
    Check if a referral code is valid
    """
    try:
        user = CustomUser.objects.get(referral_id=code)
        return user, True
    except CustomUser.DoesNotExist:
        return None, False
    except Exception as e:
        logger.error(f"Error checking referrer code: {str(e)}")
        return None, False


def get_today_result(date):
    """
    Get today's draw result
    """
    try:
        result = Result.objects.filter(
            date=date,
            status='announced'
        ).first()
        
        if not result:
            return None
        
        return {
            'winning_number': result.winning_number,
            'prize_pool': float(result.prize_pool),
            'source': result.source,
            'total_winners': result.total_winners,
            'prize_per_winner': float(result.prize_per_winner),
            'total_distributed': float(result.total_distributed),
            'status': result.status,
            'date': result.date.strftime('%d %b %Y'),
        }
    
    except Exception as e:
        logger.error(f"Error getting today's result: {str(e)}")
        return None


def get_today_winners(date, limit=20):
    """
    Get all winners for today
    Includes both fake winners and real winners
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
        # FAKE WINNERS
        # =====================================
        fake_winners = FakeWinner.objects.filter(
            result=result
        ).order_by('rank')

        for fake in fake_winners:

            winners_list.append({
                'id': f'fake_{fake.id}',
                'user_id': None,
                'username': fake.name,
                'user_first_name': fake.name,
                'user_initials': fake.name[:2].upper(),
                'winning_number': result.winning_number,
                'prize_amount': float(fake.prize_amount),
                'credited': True,
                'credited_at': None,
                'created_at': fake.created_at.strftime('%d %b %Y'),
                'source': result.source,
                'status': 'Credited',
                'rank': fake.rank,
            })

        # =====================================
        # REAL WINNERS
        # =====================================
        real_winners = Winner.objects.filter(
            result=result
        ).select_related('user')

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
                'created_at': winner.created_at.strftime(
                    '%d %b %Y'
                ),
                'source': result.source,
                'status': (
                    'Credited'
                    if winner.credited
                    else 'Pending'
                ),
                'rank': 999,
            })

        # =====================================
        # SORT BY PRIZE AMOUNT
        # =====================================
        winners_list.sort(
            key=lambda x: x['prize_amount'],
            reverse=True
        )

        return winners_list[:limit]

    except Exception as e:

        logger.error(
            f"Error getting today's winners: {str(e)}"
        )

        return []


def get_top_winners(limit=10):
    """
    Get top winners by prize amount earned
    """
    try:
        top_winners = Winner.objects.values('user__username', 'user__first_name', 'user__last_name').annotate(
            total_wins=Count('id'),
            total_earned=Sum('prize_amount'),
            highest_prize=Max('prize_amount'),
        ).filter(
            total_wins__gt=0
        ).order_by('-total_earned')[:limit]
        
        leaderboard = []
        
        for rank, winner_data in enumerate(top_winners, 1):
            leaderboard.append({
                'rank': rank,
                'username': winner_data['user__username'],
                'total_wins': winner_data['total_wins'],
                'total_earned': float(winner_data['total_earned']),
                'highest_prize': float(winner_data['highest_prize']),
                'initials': (winner_data['user__first_name'][0] + winner_data['user__last_name'][0]).upper() 
                           if winner_data['user__first_name'] and winner_data['user__last_name'] 
                           else winner_data['user__username'][:2].upper(),
                'medal': 'ðŸ¥‡' if rank == 1 else 'ðŸ¥ˆ' if rank == 2 else 'ðŸ¥‰' if rank == 3 else '',
            })
        
        return leaderboard
    
    except Exception as e:
        logger.error(f"Error getting top winners: {str(e)}")
        return []


def get_prize_distribution_analytics(date):
    """
    Get prize distribution analytics for the day
    """
    try:
        result = Result.objects.filter(date=date, status='announced').first()
        
        if not result:
            return {
                'total_distributed': 0.00,
                'total_winners': 0,
                'average_prize': 0.00,
                'highest_prize': 0.00,
                'lowest_prize': 0.00,
                'monthly_distributed': 0.00,
            }
        
        # Get all winners for today
        today_winners = Winner.objects.filter(result=result)
        total_winners = today_winners.count()
        total_distributed = today_winners.aggregate(Sum('prize_amount'))['prize_amount__sum'] or Decimal('0.00')
        
        # Calculate average
        average_prize = total_distributed / total_winners if total_winners > 0 else Decimal('0.00')
        
        # Get highest and lowest prizes
        highest_prize = today_winners.aggregate(Max('prize_amount'))['prize_amount__max'] or Decimal('0.00')
        lowest_prize = today_winners.aggregate(Min('prize_amount'))['prize_amount__min'] or Decimal('0.00')
        
        # Monthly distribution (last 30 days)
        thirty_days_ago = date - timedelta(days=30)
        monthly_results = Result.objects.filter(
            date__gte=thirty_days_ago,
            date__lte=date,
            status='announced'
        )
        monthly_distributed = Winner.objects.filter(
            result__in=monthly_results
        ).aggregate(Sum('prize_amount'))['prize_amount__sum'] or Decimal('0.00')
        
        return {
            'total_distributed': float(total_distributed),
            'total_winners': total_winners,
            'average_prize': float(average_prize),
            'highest_prize': float(highest_prize),
            'lowest_prize': float(lowest_prize),
            'monthly_distributed': float(monthly_distributed),
        }
    
    except Exception as e:
        logger.error(f"Error getting prize distribution analytics: {str(e)}")
        return {
            'total_distributed': 0.00,
            'total_winners': 0,
            'average_prize': 0.00,
            'highest_prize': 0.00,
            'lowest_prize': 0.00,
            'monthly_distributed': 0.00,
        }


def get_spotlight_winner(date):
    """
    Get spotlight winner (highest prize winner for the day)
    """
    try:
        result = Result.objects.filter(date=date, status='announced').first()
        
        if not result:
            return None
        
        spotlight = Winner.objects.filter(
            result=result
        ).select_related('user').order_by('-prize_amount').first()
        
        if not spotlight:
            return None
        
        # Get user's win streak
        user_wins = Winner.objects.filter(user=spotlight.user).count()
        
        return {
            'username': spotlight.user.username,
            'user_first_name': spotlight.user.first_name or spotlight.user.username,
            'winning_number': spotlight.winning_number,
            'prize_amount': float(spotlight.prize_amount),
            'initials': (spotlight.user.first_name[0] + spotlight.user.last_name[0]).upper() 
                       if spotlight.user.first_name and spotlight.user.last_name 
                       else spotlight.user.username[:2].upper(),
            'total_wins': user_wins,
            'badge': 'ðŸ… Repeat Winner' if user_wins > 1 else 'â­ New Winner',
        }
    
    except Exception as e:
        logger.error(f"Error getting spotlight winner: {str(e)}")
        return None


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
                'source': result.source,
                'full_date': result.date.strftime('%d %b %Y'),
                'prize_pool': float(result.prize_pool),
                'total_winners': result.total_winners,
            })
        
        return history
    
    except Exception as e:
        logger.error(f"Error getting winning number history: {str(e)}")
        return []


def get_winners_statistics(date):
    """
    Get overall winners statistics
    """
    try:
        today = timezone.now().date()
        
        # Total registered users
        total_users = CustomUser.objects.count()
        
        # Total entries today
        total_entries_today = PickedNumber.objects.filter(
            watch_date=date
        ).count()
        
        # Total winners today
        result = Result.objects.filter(date=date, status='announced').first()
        total_winners_today = Winner.objects.filter(result=result).count() if result else 0
        
        # Winning percentage
        winning_percentage = (total_winners_today / total_entries_today * 100) if total_entries_today > 0 else 0
        
        # Total prize distributed today
        total_prize_today = Winner.objects.filter(result=result).aggregate(Sum('prize_amount'))['prize_amount__sum'] if result else Decimal('0.00')
        
        # Referral winners (users who got referred)
        referral_winners = Winner.objects.filter(
            created_at__date=date,
            user__referred_account__isnull=False
        ).count()
        
        # Repeat winners
        repeat_winners = Winner.objects.values('user').annotate(
            win_count=Count('id')
        ).filter(win_count__gt=1, created_at__date=date).count()
        
        return {
            'total_registered_users': total_users,
            'total_entries_today': total_entries_today,
            'total_winners_today': total_winners_today,
            'winning_percentage': round(winning_percentage, 1),
            'total_prize_distributed': float(total_prize_today),
            'referral_winners': referral_winners,
            'repeat_winners': repeat_winners,
        }
    
    except Exception as e:
        logger.error(f"Error getting winners statistics: {str(e)}")
        return {
            'total_registered_users': 0,
            'total_entries_today': 0,
            'total_winners_today': 0,
            'winning_percentage': 0.0,
            'total_prize_distributed': 0.00,
            'referral_winners': 0,
            'repeat_winners': 0,
        }


def get_recent_results(limit=10):
    """
    Get recent draw results
    """
    try:
        results = Result.objects.filter(
            status='announced'
        ).order_by('-date')[:limit]
        
        recent = []
        
        for result in results:
            total_winners = Winner.objects.filter(result=result).count()
            
            recent.append({
                'date': result.date.strftime('%d %b %Y'),
                'winning_number': result.winning_number,
                'source': result.source,
                'prize_pool': float(result.prize_pool),
                'total_winners': total_winners,
                'status': result.status,
                'prize_per_winner': float(result.prize_per_winner),
            })
        
        return recent
    
    except Exception as e:
        logger.error(f"Error getting recent results: {str(e)}")
        return []


# ===== WINNERS SEARCH & FILTER API =====
@login_required
@require_http_methods(["GET"])
def search_winners_api(request):
    """
    Search and filter winners by name, source, or status
    """
    try:
        today = timezone.now().date()
        
        search_query = request.GET.get('search', '').strip()
        source_filter = request.GET.get('source', '').strip()
        status_filter = request.GET.get('status', '').strip()
        page = request.GET.get('page', 1)
        
        # Get today's result
        result = Result.objects.filter(date=today, status='announced').first()
        
        if not result:
            return JsonResponse({
                'error': 'No results announced today',
                'winners': [],
            }, status=404)
        
        # Start with today's winners
        winners_query = Winner.objects.filter(result=result).select_related('user')
        
        # Apply filters
        if search_query:
            winners_query = winners_query.filter(
                Q(user__username__icontains=search_query) |
                Q(user__first_name__icontains=search_query) |
                Q(user__last_name__icontains=search_query)
            )
        
        if source_filter:
            winners_query = winners_query.filter(result__source=source_filter)
        
        if status_filter:
            if status_filter == 'Credited':
                winners_query = winners_query.filter(credited=True)
            elif status_filter == 'Pending':
                winners_query = winners_query.filter(credited=False)
        
        # Pagination
        paginator = Paginator(winners_query.order_by('-created_at'), 10)
        winners_page = paginator.get_page(page)
        
        winners_list = []
        for winner in winners_page:
            winners_list.append({
                'username': winner.user.username,
                'winning_number': winner.winning_number,
                'prize_amount': float(winner.prize_amount),
                'credited': winner.credited,
                'created_at': winner.created_at.strftime('%d %b %Y'),
                'initials': (winner.user.first_name[0] + winner.user.last_name[0]).upper() 
                           if winner.user.first_name and winner.user.last_name 
                           else winner.user.username[:2].upper(),
            })
        
        return JsonResponse({
            'success': True,
            'winners': winners_list,
            'total_count': paginator.count,
            'has_next': winners_page.has_next(),
            'page': page,
        })
    
    except Exception as e:
        logger.error(f"Error searching winners: {str(e)}")
        return JsonResponse({'error': 'Failed to search winners'}, status=500)


# ===== WINNER DETAILS API =====
@login_required
@require_http_methods(["GET"])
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
                'result_source': winner.result.source,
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
@login_required
@require_http_methods(["GET"])
def top_winners_api(request):
    """
    Get top winners for leaderboard
    """
    try:
        limit = int(request.GET.get('limit', 10))
        
        leaderboard = get_top_winners(limit=limit)
        
        return JsonResponse({
            'success': True,
            'leaderboard': leaderboard,
        })
    
    except Exception as e:
        logger.error(f"Error fetching top winners: {str(e)}")
        return JsonResponse({'error': 'Failed to fetch leaderboard'}, status=500)


# ===== WINNING NUMBER HISTORY API =====
@login_required
@require_http_methods(["GET"])
def number_history_api(request):
    """
    Get winning number history
    """
    try:
        days = int(request.GET.get('days', 30))
        
        history = get_winning_number_history(limit=days)
        
        return JsonResponse({
            'success': True,
            'history': history,
        })
    
    except Exception as e:
        logger.error(f"Error fetching number history: {str(e)}")
        return JsonResponse({'error': 'Failed to fetch history'}, status=500)

# ============ CONFIGURATION ============
class AdWatchConfig:
    DAILY_LIMIT = 2
    MIN_AD_DURATION = 30  # seconds
    MAX_AD_DURATION = 300  # seconds


# ============ CHECK AD LIMIT ENDPOINT ============
@api_view(['GET'])
@permission_classes([IsAuthenticated])
def check_ad_limit(request):

    try:
        user = request.user
        today = timezone.now().date()

        # =====================================
        # ADS WATCHED TODAY
        # =====================================
        ads_today = AdWatch.objects.filter(
            user=user,
            watch_date=today,
            is_completed=True
        ).count()

        # =====================================
        # NORMAL LIMIT = 2 ADS
        # =====================================
        daily_limit = 2

        # =====================================
        # CHECK EXTRA PICK REWARD
        # =====================================
        extra = ExtraPickChance.objects.filter(
            user=user,
            earned_date=today
        ).first()

        if extra:
            # 1 extra chance = +2 ads
            # 2 extra chances = +4 ads
            daily_limit += extra.ads_required

        # =====================================
        # CAN WATCH MORE ADS?
        # =====================================
        can_watch = ads_today < daily_limit

        remaining_ads = max(
            0,
            daily_limit - ads_today
        )

        response_data = {
            'can_watch_ad': can_watch,
            'ads_watched_today': ads_today,
            'daily_limit': daily_limit,
            'remaining_ads': remaining_ads,

            # Extra Pick Data
            'extra_picks_remaining':
                extra.remaining if extra else 0,

            'extra_ads_required':
                extra.ads_required if extra else 0,

            'extra_ads_watched':
                extra.ads_watched if extra else 0,
        }

        if not can_watch:

            next_day = today + timedelta(days=1)

            response_data['next_available_at'] = (
                next_day.isoformat()
            )

            response_data['message'] = (
                "Daily limit reached."
            )

        else:

            response_data['message'] = (
                f"You can watch "
                f"{remaining_ads} more ad(s) today"
            )

        logger.info(
            f"Ad limit check user={user.id} "
            f"ads={ads_today}/{daily_limit}"
        )

        return Response(
            response_data,
            status=status.HTTP_200_OK
        )

    except Exception as e:

        logger.error(
            f"Error checking ad limit "
            f"for user {request.user.id}: {str(e)}",
            exc_info=True
        )

        return Response(
            {
                'error': 'Failed to check ad limit',
                'detail': str(e)
            },
            status=status.HTTP_500_INTERNAL_SERVER_ERROR
        )




# ============ RECORD AD WATCH ENDPOINT ============
@api_view(['POST'])
@permission_classes([IsAuthenticated])
def record_ad_watch(request):
    user = request.user
    today = timezone.now().date()

    try:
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

        ads_today = AdWatch.objects.filter(
            user=user,
            watch_date=today,
            is_completed=True
        ).count()

        extra = ExtraPickChance.objects.filter(
            user=user,
            earned_date=today
        ).first()

        daily_limit = 2
        if extra:
            daily_limit += extra.ads_required

        if ads_today >= daily_limit:
            return Response(
                {
                    'success': False,
                    'message': f'Daily ad limit reached ({daily_limit} ads/day)',
                    'ads_watched_today': ads_today,
                    'daily_limit': daily_limit,
                    'can_watch_ad': False
                },
                status=status.HTTP_403_FORBIDDEN
            )

        with transaction.atomic():
            ad_watch = AdWatch.objects.create(
                user=user,
                ad_duration=ad_duration,
                is_completed=is_completed,
                watch_date=today,
                ad_url="ADSTERRA"
            )

            extra = ExtraPickChance.objects.filter(
                user=user,
                earned_date=today
            ).first()

            if extra:

                if extra.ads_watched < extra.ads_required:
                
                    extra.ads_watched += 1
                    extra.save()

            user_stats, created = UserStats.objects.get_or_create(user=user)
            user_stats.update_streak()
            user_stats.total_plays = (user_stats.total_plays or 0) + 1
            user_stats.save()

            new_ads_watched = ads_today + 1
            remaining_ads = max(0, daily_limit - new_ads_watched)

            return Response(
                {
                    'success': True,
                    'message': 'Ad watched successfully! ðŸŽ‰',
                    'ads_watched_today': new_ads_watched,
                    'remaining_ads': remaining_ads,
                    'streak_days': user_stats.current_streak,
                    'total_plays': user_stats.total_plays,
                    'extra_ads_watched': extra.ads_watched if extra else 0,
                    'extra_ads_required': extra.ads_required if extra else 0,
                    'extra_picks_remaining': extra.remaining if extra else 0,
                },
                status=status.HTTP_201_CREATED
            )

    except Exception as e:
        print("record_ad_watch error:", str(e))
        return Response(
            {
                'success': False,
                'message': f'Failed to record ad watch: {str(e)}',
                'error_type': type(e).__name__
            },
            status=status.HTTP_500_INTERNAL_SERVER_ERROR
        )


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
    user = request.user
    cache_key = CacheKeys.dashboard(user.id)

    try:
        cached_data = cache.get(cache_key)
        if cached_data is not None:
            return Response(cached_data, status=status.HTTP_200_OK)
    except Exception as e:
        logger.warning(f"Cache read failed for {cache_key}: {e}")

    try:
        today = timezone.now().date()

        user_stats, _ = UserStats.objects.get_or_create(user=user)
        wallet, _ = Wallet.objects.get_or_create(user=user)

        today_pick = PickedNumber.objects.filter(
            user=user, watch_date=today
        ).first()

        ads_watched = AdWatch.objects.filter(
            user=user, watch_date=today, is_completed=True
        ).count()

        previous_result = Result.objects.filter(
            status='announced'
        ).order_by('-date').first()

        total_earnings_sum = PickedNumber.objects.filter(
            user=user, is_winner=True
        ).aggregate(Sum('prize_amount'))['prize_amount__sum'] or 0

        data = {
            'user_id': user.id,
            'username': user.username or '',
            'first_name': user.first_name or user.username or 'User',
            'email': user.email or '',
            'referral_id': user.referral_id or '',
            'wallet_balance': wallet.available_balance,
            'total_earnings': total_earnings_sum,
            'current_streak': user_stats.current_streak,
            'longest_streak': user_stats.longest_streak,
            'total_plays': user_stats.total_plays,
            'total_wins': user_stats.total_wins,
            'today_pick': today_pick.picked_number if today_pick else None,
            'today_pick_status': 'submitted' if today_pick else 'not_played',
            'ads_watched_today': ads_watched,
            'can_watch_ad': ads_watched < 2,
            'referral_count': user.referral_count or 0,
            'referral_bonus': user.referral_bonus or 0,
            'previous_winning_number': previous_result.winning_number if previous_result else 67,
        }

        serializer = DashboardStatsSerializer(data)
        response_data = serializer.data

        try:
            cache.set(cache_key, response_data, CacheKeys.TTL_SHORT)
        except Exception as e:
            logger.warning(f"Cache write failed for {cache_key}: {e}")

        return Response(response_data, status=status.HTTP_200_OK)

    except Exception as e:
        import traceback
        traceback.print_exc()
        return Response({'error': str(e)}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)


@api_view(['GET'])
@permission_classes([IsAuthenticated])
def get_user_stats(request):
    """
    Get detailed user stats
    """
    try:
        user = request.user
        user_stats, _ = UserStats.objects.get_or_create(user=user)
        
        serializer = UserStatsSerializer(user_stats)
        return Response(serializer.data, status=status.HTTP_200_OK)
    
    except Exception as e:
        return Response(
            {'error': str(e)},
            status=status.HTTP_500_INTERNAL_SERVER_ERROR
        )


@api_view(['GET'])
@permission_classes([IsAuthenticated])
def get_recent_winners(request):
    """
    Get recent winners for dashboard display
    """
    try:
        winners = Winner.objects.select_related('user').order_by('-created_at')[:10]
        
        data = [
            {
                'user_initials': f"{w.user.first_name[0]}{w.user.last_name[0]}" 
                    if w.user.first_name and w.user.last_name 
                    else w.user.username[:2].upper(),
                'user_name': w.user.first_name or w.user.username,
                'winning_number': w.winning_number,
                'prize_amount': float(w.prize_amount),
            }
            for w in winners
        ]
        
        return Response(data, status=status.HTTP_200_OK)
    
    except Exception as e:
        return Response(
            {'error': str(e)},
            status=status.HTTP_500_INTERNAL_SERVER_ERROR
        )


@api_view(['GET'])
@permission_classes([IsAuthenticated])
def pick_history_api(request):
    user = request.user
    picks = PickedNumber.objects.filter(user=user).order_by('-watch_date')[:10]
    data = []
    for pick in picks:
        result = Result.objects.filter(date=pick.watch_date).first()
        data.append({
            'date': pick.watch_date.strftime('%d %b %Y'),
            'picked_number': pick.picked_number,
            'winning_number': result.winning_number if result else 'N/A',
            'is_winner': pick.is_winner,
            'prize_amount': float(pick.prize_amount),
        })
    return Response(data)

@api_view(['GET'])
@permission_classes([IsAuthenticated])
def withdrawal_history_api(request):
    user = request.user
    withdrawals = WithdrawalRequest.objects.filter(user=user).order_by('-created_at')[:5]
    data = [{
        'amount': float(w.amount),
        'status': w.status.capitalize(),
        'date': w.created_at.strftime('%d %b %Y'),
    } for w in withdrawals]
    return Response(data)


@api_view(['GET'])
@permission_classes([IsAuthenticated])
def daily_winners_by_date_api(request):
    """
    Return winners for a specific date.
    Query parameters:
        - date (YYYY-MM-DD) : date to fetch winners (default: today)
    """
    date_str = request.GET.get('date', '')
    if date_str:
        try:
            target_date = datetime.strptime(date_str, '%Y-%m-%d').date()
        except ValueError:
            return Response({'error': 'Invalid date format. Use YYYY-MM-DD.'}, status=400)
    else:
        target_date = timezone.now().date()

    result = Result.objects.filter(date=target_date, status='announced').first()
    if not result:
        return Response({
            'success': True,
            'date': target_date.strftime('%Y-%m-%d'),
            'winning_number': None,
            'prize_pool': None,
            'total_winners': 0,
            'winners': []
        })

    winners_qs = Winner.objects.filter(result=result).select_related('user').order_by('-created_at')
    winners_data = []
    for w in winners_qs:
        winners_data.append({
            'id': w.id,
            'user_name': w.user.get_full_name() or w.user.username,
            'user_initials': (w.user.first_name[0] + w.user.last_name[0]).upper()
                             if w.user.first_name and w.user.last_name
                             else w.user.username[:2].upper(),
            'winning_number': w.winning_number,
            'prize_amount': float(w.prize_amount),
            'credited': w.credited,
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
          Fields: upi_id (string), upi_scanner (file upload optional)
    """
    wallet, _ = Wallet.objects.get_or_create(user=request.user)

    if request.method == 'GET':
        upi_scanner_url = request.build_absolute_uri(wallet.upi_scanner.url) if wallet.upi_scanner else None
        return Response({
            'upi_id': wallet.upi_id or '',
            'upi_scanner_url': upi_scanner_url,
        })

    elif request.method == 'PUT':
        upi_id = request.data.get('upi_id', '').strip()
        if not upi_id:
            return Response({'error': 'UPI ID cannot be empty.'}, status=status.HTTP_400_BAD_REQUEST)

        wallet.upi_id = upi_id

        # Handle optional QR image upload
        if 'upi_scanner' in request.FILES:
            wallet.upi_scanner = request.FILES['upi_scanner']

        wallet.save()

        # Build absolute URL for the saved image
        scanner_url = request.build_absolute_uri(wallet.upi_scanner.url) if wallet.upi_scanner else None

        return Response({
            'success': True,
            'upi_id': wallet.upi_id,
            'upi_scanner_url': scanner_url,
            'message': 'UPI details updated successfully.'
        })
    
# Email sending functions

@api_view(['GET'])
@permission_classes([IsAuthenticated, IsAdminUser])
def get_withdrawal_detail(request, withdrawal_id):
    """Get withdrawal details including user's UPI info"""
    try:
        withdrawal = WithdrawalRequest.objects.get(id=withdrawal_id)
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
@permission_classes([IsAuthenticated, IsAdminUser])
def upload_payment_proof(request, withdrawal_id):
    """
    Upload payment proof with improved file handling
    """
    print("\n" + "="*60)
    print("ðŸ“¤ UPLOAD PROOF REQUEST")
    print("="*60)
    print("FILES:", dict(request.FILES))
    print("DATA:", dict(request.data))
    print("="*60 + "\n")
    
    try:
        # Get withdrawal
        try:
            withdrawal = WithdrawalRequest.objects.get(id=withdrawal_id)
        except WithdrawalRequest.DoesNotExist:
            return Response(
                {'error': 'Withdrawal request not found'},
                status=status.HTTP_404_NOT_FOUND
            )
        
        # âœ… FIXED: Better file detection
        file = None
        
        # First check FILES (preferred)
        if 'proof_file' in request.FILES:
            file = request.FILES['proof_file']
            print(f"âœ… File found in FILES: {file.name}")
        
        # If not in FILES, check DATA
        elif 'proof_file' in request.data:
            # Handle multipart data
            file = request.data.get('proof_file')
            if hasattr(file, 'read'):  # Check if it's a file-like object
                print(f"âœ… File found in DATA: {file.name if hasattr(file, 'name') else 'unknown'}")
            else:
                print(f"âŒ proof_file in DATA but not a file object: {file}")
                file = None
        
        if not file:
            print("âŒ ERROR: No file found in FILES or DATA")
            return Response(
                {'error': 'No file provided. Please select a file to upload.'},
                status=status.HTTP_400_BAD_REQUEST
            )
        
        file_type = request.data.get('file_type', 'screenshot')
        notes = request.data.get('notes', '')
        
        print(f"ðŸ“‹ File Details:")
        print(f"   Name: {file.name}")
        print(f"   Size: {file.size} bytes")
        print(f"   Type: {file_type}")
        
        # Validate file size (max 10MB)
        max_size = 10 * 1024 * 1024
        if file.size > max_size:
            size_mb = file.size / (1024 * 1024)
            return Response(
                {'error': f'File size ({size_mb:.2f}MB) exceeds 10MB limit'},
                status=status.HTTP_400_BAD_REQUEST
            )
        
        # Validate file extension
        allowed_extensions = ['.pdf', '.jpg', '.jpeg', '.png', '.gif', '.doc', '.docx']
        ext = os.path.splitext(file.name)[1].lower()
        
        if ext not in allowed_extensions:
            return Response(
                {
                    'error': f'File type "{ext}" not allowed. Allowed: {", ".join(allowed_extensions)}'
                },
                status=status.HTTP_400_BAD_REQUEST
            )
        
        # Create or update payment proof
        payment_proof, created = PaymentProof.objects.update_or_create(
            withdrawal=withdrawal,
            defaults={
                'proof_file': file,
                'file_type': file_type,
                'notes': notes,
                'uploaded_by': request.user,
            }
        )
        
        # Update withdrawal status
        # withdrawal.available_balance -= withdrawal.amount
        # withdrawal.total_withdrawn += withdrawal.amount

        withdrawal.status = 'paid'
        withdrawal.paid_at = timezone.now()
        withdrawal.save()

        send_payment_confirmation_email(
            withdrawal,
            payment_proof
        )
        
        print(f"âœ… Payment proof saved!")
        print(f"âœ… Withdrawal marked as PAID")
        
        serializer = PaymentProofSerializer(payment_proof)
        
        return Response({
            'success': True,
            'message': 'Payment proof uploaded successfully',
            'payment_proof': serializer.data,
            'withdrawal_status': withdrawal.status,
        }, status=status.HTTP_201_CREATED)
    
    except Exception as e:
        print(f"âŒ ERROR: {str(e)}")
        import traceback
        traceback.print_exc()
        
        return Response(
            {'error': f'Upload failed: {str(e)}'},
            status=status.HTTP_500_INTERNAL_SERVER_ERROR
        )
    


# âœ… UPDATED: Reject Withdrawal with Email
@api_view(['POST'])
@permission_classes([IsAuthenticated, IsAdminUser])
def reject_withdrawal(request, withdrawal_id):
    """
    Reject withdrawal request and send rejection email
    """

    try:
        withdrawal = WithdrawalRequest.objects.select_related(
            'user'
        ).get(id=withdrawal_id)

        # Prevent rejecting already paid requests
        if withdrawal.status == 'paid':
            return Response(
                {
                    'success': False,
                    'error': 'Paid withdrawal cannot be rejected'
                },
                status=status.HTTP_400_BAD_REQUEST
            )

        reason = request.data.get(
            'reason',
            'Your withdrawal request has been rejected.'
        )

        withdrawal.status = 'rejected'
        withdrawal.updated_at = timezone.now()
        withdrawal.save()

        # Send rejection email
        email_sent = False

        if withdrawal.user.email:
            email_sent = send_withdrawal_rejection_email(
                withdrawal,
                reason
            )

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

    except WithdrawalRequest.DoesNotExist:
        return Response(
            {
                'success': False,
                'error': 'Withdrawal request not found'
            },
            status=status.HTTP_404_NOT_FOUND
        )

    except Exception as e:
        print("REJECT WITHDRAWAL ERROR:", str(e))

        return Response(
            {
                'success': False,
                'error': str(e)
            },
            status=status.HTTP_500_INTERNAL_SERVER_ERROR
        )

# ===== SPIN ENDPOINT =====
@api_view(['POST'])
@permission_classes([IsAuthenticated])
def spin_wheel(request):
    user = request.user
    today = timezone.now().date()

    # Check if already spun today
    if DailySpin.objects.filter(user=user, spin_date=today).exists():
        return Response(
            {'error': 'You already spin today. Come back tomorrow!'},
            status=400
        )

    # Reward probabilities
    rand = random.random()

    if rand < 0.70:
        reward = 'none'
    elif rand < 0.95:
        reward = 'one_chance'
    else:
        reward = 'two_chances'

    # Save spin record
    DailySpin.objects.create(
        user=user,
        reward=reward
    )

    message = ""

    # Create/Get today's extra chance record
    extra, _ = ExtraPickChance.objects.get_or_create(
        user=user,
        earned_date=today,
        defaults={
            'total_chances': 0,
            'used_chances': 0,
            'ads_required': 0,
            'ads_watched': 0
        }
    )

    if reward == 'one_chance':

        extra, _ = ExtraPickChance.objects.get_or_create(
            user=user,
            earned_date=today
        )

        extra.total_chances += 1
        extra.ads_required += 2
        extra.save()

        message = 'You won 1 extra pick chance! Watch 2 ads to unlock it.'

    elif reward == 'two_chances':

        extra, _ = ExtraPickChance.objects.get_or_create(
            user=user,
            earned_date=today
        )

        extra.total_chances += 2
        extra.ads_required += 4
        extra.save()

        message = 'You won 2 extra pick chances! Watch 4 ads to unlock them.'

    else:

        message = 'Better luck next time!'

    remaining = extra.remaining if reward != 'none' else 0

    return Response({
        'success': True,
        'reward': reward,
        'message': message,
        'remaining_extra_picks': remaining,
        'total_chances': extra.total_chances if reward != 'none' else 0,
        'ads_required': extra.ads_required if reward != 'none' else 0,
        'ads_watched': extra.ads_watched if reward != 'none' else 0,
    })

# ===== GET EXTRA CHANCES =====
@api_view(['GET'])
@permission_classes([IsAuthenticated])
def extra_chances_status(request):
    user = request.user
    today = timezone.now().date()
    extra = ExtraPickChance.objects.filter(user=user, earned_date=today).first()
    remaining = extra.remaining if extra else 0
    return Response({'remaining_extra_picks': remaining})


# Password reset and otp

@api_view(['POST'])
@permission_classes([AllowAny])
@throttle_classes([PasswordResetRateThrottle])
def forgot_password(request):
    email = request.data.get('email')
    if not email:
        return Response({'error': 'Email is required'}, status=400)
    
    # Check if user exists
    if not User.objects.filter(email__iexact=email).exists():
        # Don't reveal if email exists; just say "If the email exists, OTP sent"
        return Response({'success': True, 'message': 'If the email is registered, an OTP has been sent.'})
    
    # Generate OTP
    otp_code = ''.join(random.choices(string.digits, k=6))
    
    # Save OTP
    OTP.objects.filter(email=email, is_used=False).delete()  # remove old unused codes
    OTP.objects.create(email=email, code=otp_code)
    
    # Send email
    subject = 'AdDraw - Password Reset OTP'
    message = f'Your OTP for password reset is: {otp_code}. Valid for 10 minutes.'
    try:
        send_mail(subject, message, settings.DEFAULT_FROM_EMAIL, [email])
    except Exception as e:
        return Response({'error': 'Failed to send email. Please try again.'}, status=500)
    
    return Response({'success': True, 'message': 'OTP sent to your email.'})

@api_view(['POST'])
@permission_classes([AllowAny])
@throttle_classes([OTPRateThrottle])
def verify_otp(request):
    email = request.data.get('email')
    code = request.data.get('code')
    if not email or not code:
        return Response({'error': 'Email and OTP are required'}, status=400)
    
    try:
        otp = OTP.objects.filter(email=email, code=code, is_used=False).latest('created_at')
    except OTP.DoesNotExist:
        return Response({'error': 'Invalid OTP'}, status=400)
    
    if not otp.is_valid():
        return Response({'error': 'OTP expired. Request a new one.'}, status=400)
    
    # OTP is valid, but don't mark as used yet (will be marked after reset)
    return Response({'success': True, 'message': 'OTP verified'})

@api_view(['POST'])
@permission_classes([AllowAny])
@throttle_classes([PasswordResetRateThrottle])
def reset_password(request):
    email = request.data.get('email')
    code = request.data.get('code')
    new_password = request.data.get('new_password')
    
    if not email or not code or not new_password:
        return Response({'error': 'Email, OTP, and new password are required'}, status=400)
    
    try:
        otp = OTP.objects.filter(email=email, code=code, is_used=False).latest('created_at')
    except OTP.DoesNotExist:
        return Response({'error': 'Invalid OTP'}, status=400)
    
    if not otp.is_valid():
        return Response({'error': 'OTP expired. Request a new one.'}, status=400)
    
    # Reset password
    try:
        user = User.objects.get(email__iexact=email)
    except User.DoesNotExist:
        return Response({'error': 'User not found'}, status=400)
    
    user.set_password(new_password)
    user.save()
    
    # Mark OTP as used
    otp.is_used = True
    otp.save()
    
    return Response({'success': True, 'message': 'Password has been reset successfully.'})


@api_view(['POST'])
@permission_classes([IsAuthenticated])
def support_request(request):
    """Send user's message to admin email."""
    user = request.user
    email = request.data.get('email', user.email)  # fallback to user's email
    message = request.data.get('message', '').strip()

    if not message:
        return Response({'error': 'Message cannot be empty.'}, status=400)

    # Build email content
    subject = f"AdDraw Support - from {user.username}"
    body = (
        f"User: {user.username} (ID: {user.id})\n"
        f"Name: {user.get_full_name() or 'N/A'}\n"
        f"Email: {email}\n"
        f"Message:\n{message}"
    )

    admin_email = getattr(settings, 'ADMIN_EMAIL', 'admin@addraw.in')
    try:
        send_mail(subject, body, settings.DEFAULT_FROM_EMAIL, settings.SUPPORT_EMAILS)
        return Response({'success': True, 'message': 'Your message has been sent. We will get back to you soon.'})
    except Exception as e:
        logger.error(f"Support email failed: {str(e)}")
        return Response({'error': 'Failed to send email. Please try again later.'}, status=500)

@api_view(['GET'])
@permission_classes([IsAuthenticated])
def winner_popup(request):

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

    announcement_id = request.data.get(
        "announcement_id"
    )

    announcement = WinnerAnnouncement.objects.get(
        id=announcement_id
    )

    WinnerAnnouncementSeen.objects.get_or_create(
        user=request.user,
        announcement=announcement
    )

    return Response({
        "success": True
    })

from datetime import time

@api_view(['GET'])
@permission_classes([IsAuthenticated])
def leaderboard_status(request):

    now = timezone.localtime()

    return Response({
        "show_leaderboard":
            now.time() >= time(17,0)
    })

# ========================= CALCULATE WINNERS =========================

def calculate_winners(self):

    if not self.winning_number:
        return

    fake = Faker('en_IN')

    weights = [25, 20, 15, 10, 8, 7, 6, 5, 2, 2]

    with transaction.atomic():

        # Delete old winners if recalculating
        Winner.objects.filter(
            result=self
        ).delete()

        FakeWinner.objects.filter(
            result=self
        ).delete()

        winners = PickedNumber.objects.filter(
            picked_number=self.winning_number,
            watch_date=self.date
        ).select_related('user')

        real_count = winners.count()

        # ==================================
        # DYNAMIC REAL %
        # ==================================
        if real_count <= 5:
            REAL_PERCENT = Decimal('10')

        elif real_count <= 10:
            REAL_PERCENT = Decimal('15')

        elif real_count <= 20:
            REAL_PERCENT = Decimal('20')

        else:
            REAL_PERCENT = Decimal('25')

        FAKE_PERCENT = Decimal('100') - REAL_PERCENT

        total_pool = Decimal(str(self.prize_pool))

        real_pool = (
            total_pool * REAL_PERCENT / Decimal('100')
        ).quantize(Decimal('0.01'))

        fake_pool = (
            total_pool * FAKE_PERCENT / Decimal('100')
        ).quantize(Decimal('0.01'))

        self.total_winners = real_count

        # ==================================
        # REAL USERS
        # ==================================
        if real_count > 0:

            prize_per_real_user = (
                real_pool / real_count
            ).quantize(Decimal('0.01'))

            for pick in winners:

                pick.is_winner = True
                pick.prize_amount = prize_per_real_user
                pick.save()

                wallet, _ = Wallet.objects.get_or_create(
                    user=pick.user
                )

                wallet.available_balance += prize_per_real_user
                wallet.total_earned += prize_per_real_user
                wallet.save()

                Winner.objects.create(
                    user=pick.user,
                    result=self,
                    winning_number=self.winning_number,
                    prize_amount=prize_per_real_user,
                    credited=True,
                    credited_at=timezone.now()
                )

        # ==================================
        # FAKE USERS
        # ==================================
        total_weight = sum(weights)

        for index, weight in enumerate(weights, start=1):

            prize = (
                fake_pool *
                Decimal(weight) /
                Decimal(total_weight)
            ).quantize(Decimal('0.01'))

            FakeWinner.objects.create(
                result=self,
                name=fake.name(),
                prize_amount=prize,
                rank=index
            )

        self.total_distributed = total_pool
        self.save()

@api_view(['GET'])
@permission_classes([IsAuthenticated])
def today_winners_api(request):

    today = timezone.now().date()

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

    # Fake Winners
    fake_winners = FakeWinner.objects.filter(
        result=result
    ).order_by('rank')

    for fake in fake_winners:
        data.append({
            'name': fake.name,
            'amount': float(fake.prize_amount),
            'rank': fake.rank,
        })

    # Real Winners
    real_winners = Winner.objects.filter(
        result=result
    ).select_related('user')

    for winner in real_winners:
        data.append({
            'name': winner.user.username,
            'amount': float(winner.prize_amount),
            'rank': None,
        })

    return Response({
        'date': result.date,
        'winning_number': result.winning_number,
        'prize_pool': float(result.prize_pool),
        'total_winners': result.total_winners,
        'winners': data
    })

@api_view(['GET'])
@permission_classes([IsAuthenticated])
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

    result = Result.objects.get(id=result_id)

    data = []

    fake_winners = FakeWinner.objects.filter(
        result=result
    )

    for fake in fake_winners:
        data.append({
            'name': fake.name,
            'amount': float(fake.prize_amount),
            'rank': fake.rank,
        })

    real_winners = Winner.objects.filter(
        result=result
    ).select_related('user')

    for winner in real_winners:
        data.append({
            'name': winner.user.username,
            'amount': float(winner.prize_amount),
        })

    return Response({
        'date': result.date,
        'winning_number': result.winning_number,
        'winners': data
    })
