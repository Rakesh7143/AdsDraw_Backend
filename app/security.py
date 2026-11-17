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
    'PICK_CLOSE_HOUR': ('draw', 'Result time: picking closes (hour, 24h)', 'int', 17, 1, 23, 'Users can pick numbers until this time; results can be published from then.'),
    'PICK_CLOSE_MINUTE': ('draw', 'Result time: picking closes (minute)', 'int', 0, 0, 59, ''),
    'RESULT_AUTO_ANNOUNCE': ('draw', 'Automatic draw', 'bool', True, None, None, 'Draw & announce automatically if no number is set.'),
    'RESULT_ANNOUNCE_HOUR': ('draw', 'Automatic draw hour (24h)', 'int', 17, 0, 23, ''),
    'RESULT_ANNOUNCE_MINUTE': ('draw', 'Automatic draw minute', 'int', 5, 0, 59, ''),
    'DEFAULT_PRIZE_POOL': ('draw', 'Default daily prize pool (₹)', 'decimal', '150.00', '1', '10000000', 'Used when no pool is set for the day.'),
    'SHOW_GENERATED_WINNERS': ('draw', 'Show generated entries on user Winners page', 'bool', True, None, None, 'Shown with a “Generated · not a real player” label, same as the admin Daily results view.'),
    'WINNER_SHARE_PERCENT': ('draw', 'Share of prize pool paid to winners (%)', 'int', 100, 1, 100, 'Shared equally between real winners. Shown to users on “How results work”.'),
    # Mini games & coins
    'GAME_DAILY_COIN_CAP': ('games', 'Daily game coins per user', 'int', 60, 0, 100000, 'Most coins a user can earn from gameplay in one day.'),
    'GAME_PLAYTIME_BONUS_MINUTES': ('games', 'Play-time bonus after (minutes)', 'int', 60, 1, 600, ''),
    'GAME_PLAYTIME_BONUS_COINS': ('games', 'Play-time bonus coins', 'int', 50, 0, 100000, 'Given once a day after that much play, on top of the daily coins.'),
    'GAME_GOAL_REWARDS_PER_DAY': ('games', 'Big goal rewards per game per day', 'int', 1, 0, 20, ''),
    # Storage: automatic clean-up of old history (see app/retention.py)
    'DATA_RETENTION_ENABLED': ('storage', 'Automatic clean-up', 'bool', True, None, None, 'Removes old history once a day. Payments and transactions are never removed.'),
    'DATA_RETENTION_DAYS': ('storage', 'Keep history for (days)', 'int', 30, 7, 365, ''),
    'DATA_RETENTION_CATEGORIES': ('storage', 'What to clean up', 'multi', 'games,coins,ads,spins,extra_picks,logins,visits,popups,otps,sessions,events,notifications',
                                  ('games', 'coins', 'ads', 'spins', 'extra_picks', 'logins', 'visits', 'popups', 'otps', 'sessions', 'events', 'notifications', 'picks'), None, ''),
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
    # Auto ads (timed interstitials in the app; read by the app from /api/app-config/)
    'AUTO_ADS_ENABLED': ('ads', 'Auto ads', 'bool', True, None, None, 'Full-screen ads that appear by themselves while people use the app. Never during games, number picking or sign-in.'),
    'AUTO_AD_INTERVAL_MINUTES': ('ads', 'Minutes between auto ads', 'int', 60, 15, 1440, 'Minimum gap between two ads for one user (15 min to 24 h). Rewarded ads also restart this gap.'),
    'AUTO_AD_MAX_PER_DAY': ('ads', 'Max auto ads per user per day', 'int', 0, 0, 50, '0 = no daily limit (the gap above still applies).'),
    'AUTO_AD_OPEN_DELAY_SECONDS': ('ads', 'Wait after app opens (seconds)', 'int', 0, 0, 600, 'No auto ad in the first N seconds after the app is opened or brought back.'),
    # Anti-fraud
    'DEVICE_MAX_ACCOUNTS': ('security', 'Max accounts per device', 'int', 3, 1, 50, ''),
    'DEVICE_REGISTRATION_COOLDOWN_HOURS': ('security', 'Hours between sign-ups on one device', 'int', 24, 0, 720, ''),
    'REQUIRE_DEVICE_FINGERPRINT': ('security', 'Require device check at sign-up', 'bool', False, None, None, ''),
    # App
    'MAINTENANCE_MODE': ('app', 'Maintenance mode', 'bool', False, None, None, 'Users see a maintenance screen; admins keep access.'),
    'MAINTENANCE_MESSAGE': ('app', 'Maintenance message', 'str', 'We are upgrading Roz Pick. Back shortly!', None, 200, ''),
    'BROADCAST_MESSAGE': ('app', 'Announcement banner', 'str', '', None, 200, 'Shown on every user’s dashboard. Leave empty to hide.'),
    'APP_VERSION_NAME': ('app', 'App version shown to users', 'str', '', None, 20, 'Shown on every screen that displays the version (e.g. 1.0.6). Leave empty to show the installed version.'),
    'MIN_APP_VERSION': ('app', 'Minimum app version', 'str', '', None, 20, 'Older apps are asked to update (e.g. 1.0.6).'),
    # Company & support (shown on About / Help)
    'COMPANY_NAME': ('company', 'Registered company name', 'str', '', None, 120, ''),
    'COMPANY_ADDRESS': ('company', 'Registered address', 'str', '', None, 300, ''),
    'COMPANY_GSTIN': ('company', 'GSTIN', 'str', '', None, 20, ''),
    'SUPPORT_EMAIL_PUBLIC': ('company', 'Support email', 'str', 'support@adsdraw.in', None, 120, ''),
    'SUPPORT_HOURS': ('company', 'Support hours', 'str', 'Mon–Sat, 10 AM – 7 PM IST', None, 80, ''),
}
PUBLIC_KEYS = ('MAINTENANCE_MODE', 'MAINTENANCE_MESSAGE', 'BROADCAST_MESSAGE', 'MIN_APP_VERSION', 'APP_VERSION_NAME', 'PAYOUT_SLA_HOURS',
               'COMPANY_NAME', 'COMPANY_ADDRESS', 'COMPANY_GSTIN', 'SUPPORT_EMAIL_PUBLIC', 'SUPPORT_HOURS',
               'PICK_CLOSE_HOUR', 'PICK_CLOSE_MINUTE', 'WINNER_SHARE_PERCENT', 'SHOW_GENERATED_WINNERS', 'RESULT_AUTO_ANNOUNCE', 'RESULT_ANNOUNCE_HOUR', 'RESULT_ANNOUNCE_MINUTE',
               'MIN_WITHDRAWAL_AMOUNT', 'DAILY_AD_LIMIT', 'REFERRAL_REGISTRATION_BONUS', 'REFERRAL_ACTIVITY_BONUS',
               'REFERRAL_ACTIVE_DAYS_REQUIRED', 'REFERRAL_FIRST_WITHDRAWAL_BONUS',
               'AUTO_ADS_ENABLED', 'AUTO_AD_INTERVAL_MINUTES', 'AUTO_AD_MAX_PER_DAY', 'AUTO_AD_OPEN_DELAY_SECONDS')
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
    if typ == 'multi':  # comma-separated subset of the allowed values (lo), kept in canonical order
        items = raw if isinstance(raw, (list, tuple)) else str(raw or '').split(',')
        picked = {str(x).strip() for x in items if str(x).strip()}
        unknown = picked - set(lo)
        if unknown:
            raise ValueError(f'{label}: unknown option(s) {", ".join(sorted(unknown))}')
        return ','.join(x for x in lo if x in picked)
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
    # Draw timing: the automatic draw may not run before picking has closed.
    if any(k in clean for k in ('PICK_CLOSE_HOUR', 'PICK_CLOSE_MINUTE', 'RESULT_ANNOUNCE_HOUR', 'RESULT_ANNOUNCE_MINUTE')) and not errors:
        eff = lambda k: clean[k] if k in clean else conf(k)  # noqa: E731
        close = eff('PICK_CLOSE_HOUR') * 60 + eff('PICK_CLOSE_MINUTE')
        auto = eff('RESULT_ANNOUNCE_HOUR') * 60 + eff('RESULT_ANNOUNCE_MINUTE')
        if auto < close:
            errors['RESULT_ANNOUNCE_HOUR'] = 'The automatic draw must be at or after the result time (when picking closes).'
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


def default_value(key):
    """What conf(key) returns when no admin override exists (settings.py / env, else registry default)."""
    return _coerce(key, getattr(settings, key, SETTINGS_REGISTRY[key][3]))


def _show(v):
    return ('On' if v else 'Off') if isinstance(v, bool) else str(v)


def customized_settings():
    """Settings whose effective value differs from the default: [{key, label, group, current, default}]."""
    out = []
    for k, (group, label, *_rest) in SETTINGS_REGISTRY.items():
        cur, dflt = conf(k), default_value(k)
        if cur != dflt:
            out.append({'key': k, 'label': label, 'group': group, 'current': _show(cur) or '(empty)', 'default': _show(dflt) or '(empty)'})
    return out


def reset_settings(by: str, keys=None):
    """Remove admin overrides so every (or each given) setting is back to its default. Returns {key: (old, new)}."""
    from .models import AppSetting
    keys = [k for k in (keys or SETTINGS_REGISTRY) if k in SETTINGS_REGISTRY]
    before = {k: conf(k) for k in keys}
    AppSetting.objects.filter(key__in=keys).delete()
    try:
        cache.delete(_CACHE_KEY)
    except Exception:
        pass
    diff = {k: (_show(before[k]), _show(conf(k))) for k in keys if before[k] != conf(k)}
    logger.info('Settings reset by %s: %s', by, list(diff))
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
