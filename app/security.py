"""
Security & runtime configuration helpers:
  * conf()          – admin-editable settings (AppSetting overrides settings.py, validated)
  * record_login()  – login activity for users
  * audit()         – immutable admin audit log
  * client_ip()     – real client IP behind the proxy
  * MaintenanceMiddleware – blocks the user API (not admins) while maintenance mode is on
"""
import logging
from decimal import Decimal, InvalidOperation

from django.conf import settings
from django.core.cache import cache
from django.http import JsonResponse

logger = logging.getLogger(__name__)

# ── editable settings registry ───────────────────────────
# key: (group, label, type, default-if-missing-in-settings, min, max, help)
SETTINGS_REGISTRY = {
    # Draw
    'PICK_CLOSE_HOUR': ('draw', 'Picking closes at (hour, 24h)', 'int', 17, 1, 23, 'Users can pick numbers until this hour.'),
    'RESULT_AUTO_ANNOUNCE': ('draw', 'Automatic draw', 'bool', True, None, None, 'Draw & announce automatically if no number is set.'),
    'RESULT_ANNOUNCE_HOUR': ('draw', 'Automatic draw hour (24h)', 'int', 17, 0, 23, ''),
    'RESULT_ANNOUNCE_MINUTE': ('draw', 'Automatic draw minute', 'int', 5, 0, 59, ''),
    'DEFAULT_PRIZE_POOL': ('draw', 'Default daily prize pool (₹)', 'decimal', '150.00', '1', '10000000', 'Used when no pool is set for the day.'),
    'SHOW_GENERATED_WINNERS': ('draw', 'Show generated entries on user Winners page', 'bool', True, None, None, 'Shown with a “Generated · not a real player” label, same as the admin Daily results view.'),
    'WINNER_SHARE_PERCENT': ('draw', 'Share of prize pool paid to winners (%)', 'int', 100, 1, 100, 'Shared equally between real winners. Shown to users on “How results work”.'),
    # Payouts
    'MIN_WITHDRAWAL_AMOUNT': ('payouts', 'Minimum withdrawal (₹)', 'decimal', '300.00', '1', '100000', ''),
    'PAYOUT_SLA_HOURS': ('payouts', 'Payout promise (hours)', 'int', 24, 1, 240, 'Shown to users: “paid within N hours”.'),
    # Rewards
    'DAILY_AD_LIMIT': ('rewards', 'Ads required for the daily pick', 'int', 2, 0, 20, ''),
    'ADS_PER_EXTRA_CHANCE': ('rewards', 'Ads per extra pick', 'int', 2, 0, 20, ''),
    'REFERRAL_REGISTRATION_BONUS': ('rewards', 'Referral sign-up bonus (₹)', 'decimal', '10.00', '0', '10000', ''),
    'REFERRAL_ACTIVITY_BONUS': ('rewards', 'Referral active bonus (₹)', 'decimal', '40.00', '0', '10000', ''),
    'REFERRAL_ACTIVE_DAYS_REQUIRED': ('rewards', 'Active days for referral bonus', 'int', 10, 1, 365, ''),
    'REFERRAL_FIRST_WITHDRAWAL_BONUS': ('rewards', 'Referral first-withdrawal bonus (₹)', 'decimal', '500.00', '0', '100000', ''),
    # Anti-fraud
    'DEVICE_MAX_ACCOUNTS': ('security', 'Max accounts per device', 'int', 3, 1, 50, ''),
    'DEVICE_REGISTRATION_COOLDOWN_HOURS': ('security', 'Hours between sign-ups on one device', 'int', 24, 0, 720, ''),
    'REQUIRE_DEVICE_FINGERPRINT': ('security', 'Require device check at sign-up', 'bool', False, None, None, ''),
    # App
    'MAINTENANCE_MODE': ('app', 'Maintenance mode', 'bool', False, None, None, 'Users see a maintenance screen; admins keep access.'),
    'MAINTENANCE_MESSAGE': ('app', 'Maintenance message', 'str', 'We are upgrading Roz Pick. Back shortly!', None, 200, ''),
    'BROADCAST_MESSAGE': ('app', 'Announcement banner', 'str', '', None, 200, 'Shown on every user’s dashboard. Leave empty to hide.'),
    'MIN_APP_VERSION': ('app', 'Minimum app version', 'str', '', None, 20, 'Older apps are asked to update (e.g. 1.0.6).'),
    # Company & support (shown on About / Help)
    'COMPANY_NAME': ('company', 'Registered company name', 'str', '', None, 120, ''),
    'COMPANY_ADDRESS': ('company', 'Registered address', 'str', '', None, 300, ''),
    'COMPANY_GSTIN': ('company', 'GSTIN', 'str', '', None, 20, ''),
    'SUPPORT_EMAIL_PUBLIC': ('company', 'Support email', 'str', 'support@adsdraw.in', None, 120, ''),
    'SUPPORT_HOURS': ('company', 'Support hours', 'str', 'Mon–Sat, 10 AM – 7 PM IST', None, 80, ''),
}
PUBLIC_KEYS = ('MAINTENANCE_MODE', 'MAINTENANCE_MESSAGE', 'BROADCAST_MESSAGE', 'MIN_APP_VERSION', 'PAYOUT_SLA_HOURS',
               'COMPANY_NAME', 'COMPANY_ADDRESS', 'COMPANY_GSTIN', 'SUPPORT_EMAIL_PUBLIC', 'SUPPORT_HOURS',
               'PICK_CLOSE_HOUR', 'WINNER_SHARE_PERCENT', 'SHOW_GENERATED_WINNERS', 'RESULT_AUTO_ANNOUNCE', 'RESULT_ANNOUNCE_HOUR', 'RESULT_ANNOUNCE_MINUTE',
               'MIN_WITHDRAWAL_AMOUNT', 'DAILY_AD_LIMIT', 'REFERRAL_REGISTRATION_BONUS', 'REFERRAL_ACTIVITY_BONUS',
               'REFERRAL_ACTIVE_DAYS_REQUIRED', 'REFERRAL_FIRST_WITHDRAWAL_BONUS')
_CACHE_KEY = 'appsettings:v1'


def _coerce(key, raw):
    """Validate + convert a value for `key`. Raises ValueError with a readable message."""
    _, label, typ, _, lo, hi, _ = SETTINGS_REGISTRY[key]
    if typ == 'bool':
        if isinstance(raw, bool):
            return raw
        if str(raw).lower() in ('1', 'true', 'yes', 'on'):
            return True
        if str(raw).lower() in ('0', 'false', 'no', 'off'):
            return False
        raise ValueError(f'{label}: expected on/off')
    if typ == 'int':
        try:
            v = int(raw)
        except (TypeError, ValueError):
            raise ValueError(f'{label}: enter a whole number')
        if (lo is not None and v < lo) or (hi is not None and v > hi):
            raise ValueError(f'{label}: must be between {lo} and {hi}')
        return v
    if typ == 'decimal':
        try:
            v = Decimal(str(raw)).quantize(Decimal('0.01'))
        except (InvalidOperation, TypeError):
            raise ValueError(f'{label}: enter an amount')
        if v < Decimal(lo) or v > Decimal(hi):
            raise ValueError(f'{label}: must be between {lo} and {hi}')
        return v
    v = '' if raw is None else str(raw).strip()
    if hi is not None and len(v) > hi:
        raise ValueError(f'{label}: max {hi} characters')
    return v


def _overrides():
    try:
        data = cache.get(_CACHE_KEY)
    except Exception:
        data = None
    if data is None:
        from .models import AppSetting
        try:
            data = {s.key: s.value for s in AppSetting.objects.all()}
        except Exception:  # table missing during migrate
            data = {}
        try:
            cache.set(_CACHE_KEY, data, 60)
        except Exception:
            pass
    return data


def conf(key):
    """Effective value: admin override > settings.py > registry default."""
    if key in SETTINGS_REGISTRY:
        ov = _overrides()
        if key in ov and ov[key] is not None:
            try:
                return _coerce(key, ov[key])
            except ValueError:
                logger.warning('Ignoring invalid AppSetting %s=%r', key, ov[key])
        default = SETTINGS_REGISTRY[key][3]
        return _coerce(key, getattr(settings, key, default))
    return getattr(settings, key)


def save_settings(changes: dict, by: str):
    """Validate all, then persist. Returns {key: (old, new)} of actual changes."""
    from .models import AppSetting
    clean = {}
    errors = {}
    for k, v in changes.items():
        if k not in SETTINGS_REGISTRY:
            errors[k] = 'Unknown setting'
            continue
        try:
            clean[k] = _coerce(k, v)
        except ValueError as e:
            errors[k] = str(e)
    if errors:
        raise ValueError(errors)
    diff = {}
    for k, v in clean.items():
        old = conf(k)
        if old != v:
            stored = str(v) if isinstance(v, Decimal) else v
            AppSetting.objects.update_or_create(key=k, defaults={'value': stored, 'updated_by': by})
            diff[k] = (str(old), str(v))
    try:
        cache.delete(_CACHE_KEY)
    except Exception:
        pass
    return diff


def settings_payload(public_only=False):
    out = []
    for k, (group, label, typ, _, lo, hi, help_) in SETTINGS_REGISTRY.items():
        if public_only and k not in PUBLIC_KEYS:
            continue
        v = conf(k)
        out.append({'key': k, 'group': group, 'label': label, 'type': typ,
                    'value': str(v) if isinstance(v, Decimal) else v, 'min': lo, 'max': hi, 'help': help_})
    return out


# ── request helpers ──────────────────────────────────────
def client_ip(request):
    """Client IP, trusting X-Forwarded-For only for the configured number of proxies."""
    proxies = (settings.REST_FRAMEWORK.get('NUM_PROXIES') or 0)
    xff = request.META.get('HTTP_X_FORWARDED_FOR', '')
    if proxies and xff:
        parts = [p.strip() for p in xff.split(',') if p.strip()]
        if parts:
            return parts[-min(proxies, len(parts))]
    return request.META.get('REMOTE_ADDR')


def _device(request):
    name = (request.META.get('HTTP_X_DEVICE_NAME') or '').strip()
    if name:
        return name[:200]
    ua = request.META.get('HTTP_USER_AGENT', '')
    return ('Android app' if 'okhttp' in ua.lower() else ua)[:200]


def record_login(request, user, method='password'):
    from .models import LoginEvent
    try:
        LoginEvent.objects.create(user=user, method=method, ip=client_ip(request), device=_device(request))
        stale = LoginEvent.objects.filter(user=user).order_by('-created_at').values_list('pk', flat=True)[50:]
        if stale:
            LoginEvent.objects.filter(pk__in=list(stale)).delete()
    except Exception:
        logger.exception('Could not record login for %s', user.pk)


def audit(request, action, target=None, summary='', **details):
    """Write an admin audit entry. Never raises."""
    from .models import AdminAuditLog
    try:
        target_type = target_id = ''
        if target is not None:
            target_type = target.__class__.__name__.lower()
            target_id = str(getattr(target, 'pk', target))
        AdminAuditLog.objects.create(
            admin=request.user if request.user.is_authenticated else None,
            admin_username=getattr(request.user, 'username', '') or '',
            action=action, target_type=target_type, target_id=target_id,
            summary=summary[:300], details={k: (str(v) if not isinstance(v, (int, float, bool, str, list, dict, type(None))) else v) for k, v in details.items()},
            ip=client_ip(request),
        )
    except Exception:
        logger.exception('Audit log failed for %s', action)


# ── maintenance mode ─────────────────────────────────────
MAINTENANCE_ALLOWED = ('/api/app-config/', '/api/auth/login/', '/api/auth/refresh/', '/api/auth/google/',
                       '/api/auth/profile/', '/api/admin/')


class MaintenanceMiddleware:
    """While MAINTENANCE_MODE is on, user API calls get 503 (admins are not affected)."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        path = request.path
        if path.startswith('/api/') and not path.startswith(MAINTENANCE_ALLOWED):
            try:
                on = conf('MAINTENANCE_MODE')
            except Exception:
                on = False
            if on and not self._is_admin(request):
                return JsonResponse({'maintenance': True, 'message': conf('MAINTENANCE_MESSAGE')}, status=503)
        return self.get_response(request)

    @staticmethod
    def _is_admin(request):
        try:
            from rest_framework_simplejwt.authentication import JWTAuthentication
            res = JWTAuthentication().authenticate(request)
            return bool(res and res[0].is_superuser)
        except Exception:
            return False
