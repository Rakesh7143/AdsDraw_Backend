"""
Admin user management: list / create / edit / block, password reset (set, generate,
or share a one-time reset link) and the referrals overview.
"""
import logging
import secrets
import string

from django.conf import settings
from django.contrib.auth import get_user_model
from django.contrib.auth.password_validation import validate_password
from django.contrib.auth.tokens import default_token_generator
from django.core.exceptions import ValidationError as DjangoValidationError
from django.core.mail import send_mail
from django.db import IntegrityError, transaction
from django.db.models import Count, Q, Sum
from django.shortcuts import render
from django.urls import reverse
from django.utils import timezone
from django.utils.encoding import force_bytes, force_str
from django.utils.http import urlsafe_base64_decode, urlsafe_base64_encode
from django.views.decorators.csrf import csrf_protect
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import BasePermission, IsAuthenticated
from rest_framework.response import Response
from rest_framework_simplejwt.token_blacklist.models import BlacklistedToken, OutstandingToken

from .models import PickedNumber, Referral, WithdrawalRequest
from .serializers import create_user_account
from . import mailer
from .geo import location_payload, short_label
from .security import audit, conf

logger = logging.getLogger(__name__)
User = get_user_model()

USERNAME_CHARS = set(string.ascii_letters + string.digits + '.@+-_')


class IsSuperUser(BasePermission):
    def has_permission(self, request, view):
        return bool(request.user and request.user.is_authenticated and request.user.is_superuser)


ADMIN = [IsAuthenticated, IsSuperUser]


# ── helpers ──────────────────────────────────────────────
def _abs(request, f):
    return request.build_absolute_uri(f.url) if f else None


def _generate_password(length=10):
    """Readable temporary password with letters, digits and a symbol (passes Django validators)."""
    alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789'
    while True:
        pw = ''.join(secrets.choice(alphabet) for _ in range(length - 1)) + secrets.choice('@#$%&*!')
        if any(c.isdigit() for c in pw) and any(c.isalpha() for c in pw):
            return pw


def _logout_everywhere(user):
    for token in OutstandingToken.objects.filter(user=user):
        BlacklistedToken.objects.get_or_create(token=token)


def _err(message, status=400, errors=None):
    body = {'success': False, 'error': message}
    if errors:
        body['errors'] = errors
    return Response(body, status=status)


ADMIN_ONLY_SELF = 'Admin accounts can only be changed by that admin, from Admins › My account.'


def _other_admin(request, user):
    """True when `user` is an admin account other than the caller (those are off-limits)."""
    return user.is_superuser and user.pk != request.user.pk


def can_unblock(request, user):
    """A blocked user can be unblocked only by the admin who blocked them (or anyone, if that admin is gone)."""
    return user.blocked_by_id is None or user.blocked_by_id == request.user.pk


def _user_row(u, request):
    wallet = getattr(u, 'wallet', None)
    blocker = u.blocked_by if u.blocked_by_id else None
    return {
        'blocked_by': {'id': blocker.id, 'username': blocker.username} if blocker else None,
        'blocked_at': u.blocked_at.isoformat() if u.blocked_at else None,
        'can_unblock': can_unblock(request, u),
        'id': u.id,
        'username': u.username,
        'email': u.email,
        'first_name': u.first_name or '',
        'last_name': u.last_name or '',
        'phone_number': u.phone_number or '',
        'is_staff': u.is_staff,
        'is_superuser': u.is_superuser,
        'is_active': u.is_active,
        'date_joined': u.date_joined.strftime('%d %b %Y'),
        'date_joined_iso': u.date_joined.isoformat(),
        'last_login': u.last_login.isoformat() if u.last_login else None,
        'referral_id': u.referral_id,
        'referred_by': u.refferred_by or None,
        'referral_count': getattr(u, 'ref_count', None) if getattr(u, 'ref_count', None) is not None else u.referrals_made.count(),
        'wallet_balance': float(wallet.available_balance) if wallet else 0.0,
        'profile_pic': _abs(request, u.profile_pic),
        'location_short': short_label(getattr(u, 'location', None)),
    }


def _validate_identity(data, instance=None):
    """Shared checks for create / edit. Returns (clean_dict, errors_dict)."""
    errors, clean = {}, {}
    exclude = {'pk': instance.pk} if instance else {}

    if 'username' in data or instance is None:
        username = (data.get('username') or '').strip()
        if len(username) < 3:
            errors['username'] = ['At least 3 characters.']
        elif not set(username) <= USERNAME_CHARS or len(username) > 30:
            errors['username'] = ['Use letters, numbers and . _ @ + - (max 30).']
        elif User.objects.filter(username__iexact=username).exclude(**exclude).exists():
            errors['username'] = ['Username already exists.']
        clean['username'] = username

    if 'email' in data or instance is None:
        email = (data.get('email') or '').strip().lower()
        if email:
            if '@' not in email or '.' not in email.split('@')[-1]:
                errors['email'] = ['Enter a valid email address.']
            elif User.objects.filter(email__iexact=email).exclude(**exclude).exists():
                errors['email'] = ['Email already exists.']
        clean['email'] = email or None

    if 'phone_number' in data:
        phone = (data.get('phone_number') or '').strip()
        if phone and User.objects.filter(phone_number=phone).exclude(**exclude).exists():
            errors['phone_number'] = ['Mobile number already exists.']
        clean['phone_number'] = phone or None

    for f in ('first_name', 'last_name'):
        if f in data:
            clean[f] = (data.get(f) or '').strip()[:30]
    return clean, errors


# ── list (+ legacy delete) ───────────────────────────────
@api_view(['GET', 'DELETE'])
@permission_classes(ADMIN)
def manage_users_api(request):
    """
    GET /api/admin/users/?search=&status=all|active|blocked|staff&sort=newest|oldest|name|referrals|balance
    DELETE {user_id}
    Returns a list (kept for backward compatibility).
    """
    if request.method == 'DELETE':
        user_id = request.data.get('user_id')
        if not user_id:
            return Response({'error': 'user_id required'}, status=400)
        user = User.objects.filter(id=user_id).first()
        if not user:
            return Response({'error': 'User not found'}, status=404)
        if user.is_superuser or user.pk == request.user.pk:
            return Response({'error': 'Cannot delete superuser'}, status=403)
        audit(request, 'user.delete', user, f'Deleted user {user.username}', username=user.username, email=user.email)
        user.delete()
        return Response({'success': True, 'message': 'User deleted'})

    # Admin accounts live in their own section (Admins), never in the users list.
    qs = (User.objects.filter(is_superuser=False).select_related('wallet', 'blocked_by', 'location')
          .annotate(ref_count=Count('referrals_made', distinct=True)))

    search = (request.GET.get('search') or '').strip()
    if search:
        qs = qs.filter(
            Q(username__icontains=search) | Q(first_name__icontains=search) | Q(last_name__icontains=search)
            | Q(email__icontains=search) | Q(phone_number__icontains=search) | Q(referral_id__iexact=search)
        )

    status_f = request.GET.get('status', 'all')
    if status_f == 'active':
        qs = qs.filter(is_active=True)
    elif status_f == 'blocked':
        qs = qs.filter(is_active=False)
    elif status_f == 'staff':
        qs = qs.filter(Q(is_staff=True) | Q(is_superuser=True))

    order = {
        'oldest': 'date_joined',
        'name': 'first_name',
        'referrals': '-ref_count',
        'balance': '-wallet__available_balance',
    }.get(request.GET.get('sort'), '-date_joined')
    qs = qs.order_by(order, '-id')[:500]

    return Response([_user_row(u, request) for u in qs])


# ── create ───────────────────────────────────────────────
@api_view(['POST'])
@permission_classes(ADMIN)
def admin_create_user(request):
    """POST {username, email?, first_name?, last_name?, phone_number?, password?, is_staff?}"""
    data = request.data
    clean, errors = _validate_identity(data)

    password = (data.get('password') or '').strip()
    generated = not password
    if generated:
        password = _generate_password()
    else:
        try:
            validate_password(password)
        except DjangoValidationError as e:
            errors['password'] = list(e.messages)

    if errors:
        return _err('Please fix the highlighted fields.', errors=errors)

    try:
        user = create_user_account(clean, raw_password=password)
    except IntegrityError:
        return _err('Username, email or mobile number already exists.')

    if str(data.get('is_staff', '')).lower() in ('1', 'true', 'yes'):
        user.is_staff = True
        user.save(update_fields=['is_staff'])

    logger.info('Admin %s created user %s', request.user.username, user.username)
    audit(request, 'user.create', user, f'Created user {user.username}', staff=user.is_staff, generated_password=generated)
    body = {'success': True, 'message': 'User created.', 'user': _user_row(user, request)}
    if generated:
        body['temporary_password'] = password
    return Response(body, status=201)


# ── detail / edit ────────────────────────────────────────
@api_view(['GET', 'PATCH'])
@permission_classes(ADMIN)
def admin_user_detail(request, user_id):
    user = User.objects.select_related('wallet', 'blocked_by', 'location').filter(pk=user_id).first()
    if not user:
        return _err('User not found', 404)

    if request.method == 'PATCH':
        data = request.data
        if _other_admin(request, user):
            return _err(ADMIN_ONLY_SELF, 403)
        clean, errors = _validate_identity(data, instance=user)
        if errors:
            return _err('Please fix the highlighted fields.', errors=errors)
        for k, v in clean.items():
            setattr(user, k, v)

        was_active = user.is_active
        if 'is_active' in data:
            activate = str(data['is_active']).lower() in ('1', 'true', 'yes')
            if not activate and user.pk == request.user.pk:
                return _err('You cannot block your own account.', 403)
            if not activate and user.is_superuser:
                return _err('Admin accounts cannot be blocked.', 403)
            if activate and not user.is_active and not can_unblock(request, user):
                return _err(f'Only @{user.blocked_by.username}, who blocked this user, can unblock them.', 403)
            if not activate and user.is_active:
                user.blocked_by, user.blocked_at = request.user, timezone.now()
            elif activate:
                user.blocked_by, user.blocked_at = None, None
            user.is_active = activate
            if not user.is_active:
                _logout_everywhere(user)
        if 'is_staff' in data and not user.is_superuser:
            user.is_staff = str(data['is_staff']).lower() in ('1', 'true', 'yes')
        try:
            user.save()
        except IntegrityError:
            return _err('Username, email or mobile number already exists.')
        changed = sorted(set(clean) | {k for k in ('is_active', 'is_staff') if k in data})
        action = 'user.block' if data.get('is_active') in (False, 'false', '0') else 'user.unblock' if 'is_active' in data else 'user.update'
        if 'is_active' in data and was_active != user.is_active:
            (mailer.account_unblocked if user.is_active else mailer.account_blocked)(user)
        audit(request, action, user, f'{action.split(".")[1].capitalize()} {user.username}', fields=changed)

    wallet = getattr(user, 'wallet', None)
    referrals = (
        Referral.objects.filter(referrer=user)
        .select_related('referred_user')
        .annotate(earned=Sum('referralreward__amount'))
        .order_by('-created_at')
    )
    referred_by = None
    if user.refferred_by:
        ref_user = User.objects.filter(referral_id=user.refferred_by).first()
        if ref_user:
            referred_by = {'id': ref_user.id, 'username': ref_user.username, 'name': ref_user.get_full_name() or ref_user.username}

    picks = PickedNumber.objects.filter(user=user)
    withdrawals = WithdrawalRequest.objects.filter(user=user)

    row = _user_row(user, request)
    row.update({
        'referral_count': referrals.count(),
        'referred_by_user': referred_by,
        'location': location_payload(getattr(user, 'location', None)),
        'wallet': {
            'balance': float(wallet.available_balance) if wallet else 0.0,
            'total_earned': float(wallet.total_earned) if wallet else 0.0,
            'total_withdrawn': float(wallet.total_withdrawn) if wallet else 0.0,
            'upi_id': (wallet.upi_id or '') if wallet else '',
        },
        'activity': {
            'total_picks': picks.count(),
            'wins': picks.filter(is_winner=True).count(),
            'withdrawals': withdrawals.count(),
            'pending_withdrawals': withdrawals.filter(status='pending').count(),
        },
        'referrals': [
            {
                'id': r.referred_user_id,
                'name': r.referred_user.get_full_name() or r.referred_user.username,
                'username': r.referred_user.username,
                'joined': r.created_at.strftime('%d %b %Y'),
                'active_days': r.active_days,
                'required_days': conf('REFERRAL_ACTIVE_DAYS_REQUIRED'),
                'activity_reward_paid': r.activity_reward_paid,
                'earned': float(r.earned or 0),
            }
            for r in referrals[:200]
        ],
    })
    return Response({'success': True, 'user': row})


# ── passwords ────────────────────────────────────────────
@api_view(['POST'])
@permission_classes(ADMIN)
def admin_set_password(request, user_id):
    """POST {password?} — sets the given password or generates a temporary one. Logs the user out everywhere."""
    user = User.objects.filter(pk=user_id).first()
    if not user:
        return _err('User not found', 404)
    if user.is_superuser:
        return _err('Admin passwords can only be changed by that admin (Admins › My account, with their current password).', 403)

    password = (request.data.get('password') or '').strip()
    generated = not password
    if generated:
        password = _generate_password()
    else:
        try:
            validate_password(password, user=user)
        except DjangoValidationError as e:
            return _err('Password is not strong enough.', errors={'password': list(e.messages)})

    user.set_password(password)
    user.save(update_fields=['password'])
    _logout_everywhere(user)
    logger.info('Admin %s reset password for %s', request.user.username, user.username)
    audit(request, 'user.password_set', user, f'Set new password for {user.username}', generated=generated)

    body = {'success': True, 'message': 'Password updated. The user was signed out on all devices.'}
    if generated:
        body['temporary_password'] = password
    return Response(body)


def _reset_base(request):
    # In development the phone reaches Django via the request host; in production use the public site.
    if settings.DEBUG:
        return request.build_absolute_uri('/').rstrip('/')
    return settings.SITE_DOMAIN.rstrip('/')


@api_view(['POST'])
@permission_classes(ADMIN)
def admin_reset_link(request, user_id):
    """POST {send_email?} — one-time password reset link (valid PASSWORD_RESET_TIMEOUT)."""
    user = User.objects.filter(pk=user_id).first()
    if not user:
        return _err('User not found', 404)
    if user.is_superuser:
        return _err('Reset links cannot be made for admin accounts. Admins change their own password.', 403)

    uid = urlsafe_base64_encode(force_bytes(user.pk))
    token = default_token_generator.make_token(user)
    link = _reset_base(request) + reverse('password_reset_page', args=[uid, token])
    hours = int(settings.PASSWORD_RESET_TIMEOUT // 3600)

    emailed = False
    if str(request.data.get('send_email', '')).lower() in ('1', 'true', 'yes'):
        if not user.email:
            return _err('This user has no email address. Share the link instead.')
        try:
            send_mail(
                'Reset your Roz Pick password',
                f'Hi {user.first_name or user.username},\n\nUse this link to set a new password '
                f'(valid for {hours} hours):\n\n{link}\n\nIf you did not ask for this, you can ignore this email.\n\n— Roz Pick',
                settings.DEFAULT_FROM_EMAIL,
                [user.email],
                fail_silently=False,
            )
            emailed = True
        except Exception as e:  # SMTP not configured, etc.
            logger.warning('Reset email failed for %s: %s', user.username, e)
            return _err('Could not send the email (check EMAIL settings). You can still share the link.', 502)

    audit(request, 'user.reset_link', user, f'Reset link for {user.username}' + (' (emailed)' if emailed else ''), emailed=emailed)
    return Response({'success': True, 'link': link, 'expires_in_hours': hours, 'emailed': emailed,
                     'username': user.username, 'email': user.email})


@csrf_protect
def password_reset_page(request, uidb64, token):
    """Public web page opened from the reset link."""
    try:
        user = User.objects.get(pk=force_str(urlsafe_base64_decode(uidb64)))
    except Exception:
        user = None
    valid = user is not None and default_token_generator.check_token(user, token)
    ctx = {'valid': valid, 'done': False, 'errors': [], 'username': user.username if user else ''}

    if valid and request.method == 'POST':
        p1 = request.POST.get('password1', '')
        p2 = request.POST.get('password2', '')
        if p1 != p2:
            ctx['errors'] = ['The two passwords do not match.']
        else:
            try:
                validate_password(p1, user=user)
                user.set_password(p1)
                user.save(update_fields=['password'])
                _logout_everywhere(user)
                ctx.update(done=True, valid=False)
            except DjangoValidationError as e:
                ctx['errors'] = list(e.messages)
    return render(request, 'reset_password.html', ctx)


# ── referrals overview ───────────────────────────────────
@api_view(['GET'])
@permission_classes(ADMIN)
def admin_referrals_overview(request):
    """
    GET /api/admin/referrals/?search=&sort=referrals|earned|newest&status=all|active|pending
    Referrers with their referred users and bonus progress.
    """
    search = (request.GET.get('search') or '').strip()
    sort = request.GET.get('sort', 'referrals')
    status_f = request.GET.get('status', 'all')
    required = conf('REFERRAL_ACTIVE_DAYS_REQUIRED')

    refs = Referral.objects.select_related('referrer', 'referred_user').annotate(earned=Sum('referralreward__amount'))
    if status_f == 'active':
        refs = refs.filter(activity_reward_paid=True)
    elif status_f == 'pending':
        refs = refs.filter(activity_reward_paid=False)
    if search:
        refs = refs.filter(
            Q(referrer__username__icontains=search) | Q(referrer__first_name__icontains=search)
            | Q(referrer__referral_id__iexact=search)
            | Q(referred_user__username__icontains=search) | Q(referred_user__first_name__icontains=search)
        )

    groups = {}
    for r in refs.order_by('-created_at')[:2000]:
        g = groups.setdefault(r.referrer_id, {
            'referrer': {
                'id': r.referrer.id,
                'name': r.referrer.get_full_name() or r.referrer.username,
                'username': r.referrer.username,
                'referral_id': r.referrer.referral_id,
                'is_active': r.referrer.is_active,
            },
            'total_referrals': 0, 'active_referrals': 0, 'total_earned': 0.0, 'latest': r.created_at,
            'referred_users': [],
        })
        g['total_referrals'] += 1
        g['active_referrals'] += 1 if r.activity_reward_paid else 0
        g['total_earned'] += float(r.earned or 0)
        g['referred_users'].append({
            'id': r.referred_user.id,
            'name': r.referred_user.get_full_name() or r.referred_user.username,
            'username': r.referred_user.username,
            'joined': r.created_at.strftime('%d %b %Y'),
            'active_days': min(r.active_days, required),
            'required_days': required,
            'activity_reward_paid': r.activity_reward_paid,
            'earned': float(r.earned or 0),
        })

    items = list(groups.values())
    key = {'earned': lambda g: -g['total_earned'], 'newest': lambda g: -g['latest'].timestamp()}.get(sort, lambda g: -g['total_referrals'])
    items.sort(key=key)
    for g in items:
        g['latest'] = g['latest'].strftime('%d %b %Y')

    all_refs = Referral.objects.all()
    summary = {
        'total_referrals': all_refs.count(),
        'active_referrals': all_refs.filter(activity_reward_paid=True).count(),
        'total_referrers': all_refs.values('referrer').distinct().count(),
        'total_bonus_paid': float(Referral.objects.aggregate(t=Sum('referralreward__amount'))['t'] or 0),
        'joined_today': all_refs.filter(created_at__date=timezone.localdate()).count(),
    }
    return Response({'success': True, 'summary': summary, 'referrers': items[:300]})


# ── admins ───────────────────────────────────────────────
def _admin_row(u, request):
    from .models import AppVisit
    from .presence import ACTIVE_WINDOW
    visit = AppVisit.objects.filter(user=u).order_by('-last_seen').first()
    online = bool(visit and visit.left_at is None and visit.last_seen >= timezone.now() - ACTIVE_WINDOW)
    adder = u.admin_added_by if u.admin_added_by_id else None
    return {
        'id': u.id,
        'username': u.username,
        'name': ' '.join(x for x in (u.first_name, u.last_name) if x) or u.username,
        'first_name': u.first_name or '',
        'last_name': u.last_name or '',
        'email': u.email or '',
        'phone_number': u.phone_number or '',
        'profile_pic': _abs(request, u.profile_pic),
        'is_active': u.is_active,
        'is_me': u.pk == request.user.pk,
        'online': online,
        'date_joined': u.date_joined.isoformat(),
        'last_login': u.last_login.isoformat() if u.last_login else None,
        'added_by': {'id': adder.id, 'username': adder.username} if adder else None,
    }


@api_view(['GET', 'POST'])
@permission_classes(ADMIN)
def admin_admins(request):
    """
    GET  -> every admin account (you first).
    POST {username, email?, first_name?, last_name?, phone_number?, password, confirm_password}
         -> adds a new admin. `confirm_password` is the *caller's* password.
    """
    if request.method == 'GET':
        qs = User.objects.filter(is_superuser=True).select_related('admin_added_by').order_by('date_joined')
        rows = sorted((_admin_row(u, request) for u in qs), key=lambda r: not r['is_me'])
        return Response({'success': True, 'admins': rows, 'me': request.user.pk})

    data = request.data
    if not request.user.check_password(data.get('confirm_password') or ''):
        return _err('Your password is incorrect.', 403, errors={'confirm_password': ['Enter your own current password.']})
    clean, errors = _validate_identity(data)
    password = data.get('password') or ''
    if not password:
        errors['password'] = ['Set a password for the new admin.']
    else:
        try:
            validate_password(password)
        except DjangoValidationError as e:
            errors['password'] = list(e.messages)
    if errors:
        return _err('Please fix the highlighted fields.', errors=errors)
    try:
        user = create_user_account(clean, raw_password=password)
    except IntegrityError:
        return _err('Username, email or mobile number already exists.')
    user.is_superuser = user.is_staff = True
    user.admin_added_by = request.user
    user.save(update_fields=['is_superuser', 'is_staff', 'admin_added_by'])
    logger.info('Admin %s added admin %s', request.user.username, user.username)
    audit(request, 'admin.create', user, f'Added admin {user.username}')
    return Response({'success': True, 'message': 'Admin added.', 'admin': _admin_row(user, request)}, status=201)


@api_view(['POST'])
@permission_classes(ADMIN)
def admin_change_own_password(request):
    """POST {current_password, new_password, logout_others?} — an admin changes *their own* password only."""
    from rest_framework_simplejwt.tokens import RefreshToken
    user = request.user
    current = request.data.get('current_password') or ''
    new = request.data.get('new_password') or ''
    if not user.check_password(current):
        return _err('Current password is incorrect.', errors={'current_password': ['Incorrect password.']})
    if current == new:
        return _err('Choose a different password.', errors={'new_password': ['Same as the current password.']})
    try:
        validate_password(new, user=user)
    except DjangoValidationError as e:
        return _err('Password is not strong enough.', errors={'new_password': list(e.messages)})
    user.set_password(new)
    user.save(update_fields=['password'])
    signed_out = request.data.get('logout_others', True) not in (False, 'false', '0')
    if signed_out:
        _logout_everywhere(user)
    mailer.password_changed(user, request, signed_out=signed_out)
    audit(request, 'admin.password_change', user, f'{user.username} changed their own password', signed_out_others=signed_out)
    refresh = RefreshToken.for_user(user)
    return Response({'success': True, 'message': 'Password changed.', 'access': str(refresh.access_token), 'refresh': str(refresh)})


@api_view(['POST'])
@permission_classes(ADMIN)
def admin_delete_own_account(request):
    """
    POST {password, confirm: "DELETE"} — an admin deletes *their own* account (never another admin's).
    The account is removed the same way a user's is (personal details wiped, login blocked, signed
    out everywhere). The last remaining admin can't do this, so the console is never left without one.
    Users this admin blocked stay blocked, but any admin can now unblock them.
    """
    from .account_api import anonymise_account
    user = request.user
    if (request.data.get('confirm') or '').strip().upper() != 'DELETE':
        return _err('Type DELETE to confirm.', errors={'confirm': ['Type DELETE to confirm.']})
    if user.has_usable_password() and not user.check_password(request.data.get('password') or ''):
        return _err('Password is incorrect.', errors={'password': ['Incorrect password.']})
    username = user.username
    with transaction.atomic():
        # Lock the admin rows so two admins deleting at the same moment can't leave zero admins.
        admins = list(User.objects.select_for_update().filter(is_superuser=True, is_active=True).values_list('pk', flat=True))
        if not any(pk != user.pk for pk in admins):
            return _err('You are the only admin. Add another admin first, then you can delete your account.', 409)
        audit(request, 'admin.delete_self', user, f'{username} deleted their own admin account', username=username, email=user.email)
        released = User.objects.filter(blocked_by=user).update(blocked_by=None)
        anonymise_account(user)
    logger.info('Admin %s deleted their own account (%s blocked users released to other admins)', username, released)
    return Response({'success': True, 'message': 'Your admin account has been deleted.'})
