"""
Security & runtime configuration helpers:
  * conf()          – admin-editable settings (AppSetting overrides settings.py, validated)
  * record_login()  – login activity for users
  * audit()         – immutable admin audit log
  * client_ip()     – real client IP behind the proxy
  * MaintenanceMiddleware – blocks the user API (not admins) while maintenance mode is on
"""
import functools
import ipaddress
import logging
import re
import time
from decimal import Decimal, InvalidOperation

from django.conf import settings
from django.core.cache import cache
from django.http import HttpResponse, HttpResponseNotFound, JsonResponse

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
    'DEFAULT_PRIZE_POOL': ('draw', 'Default daily prize pool (₹)', 'decimal', '1500.00', '1', '10000000', 'Used when no pool is set for the day.'),
    'SHOW_GENERATED_WINNERS': ('draw', 'Show generated entries on user Winners page', 'bool', True, None, None, 'Shown with a “Generated · not a real player” label, same as the admin Daily results view.'),
    'WINNER_SHARE_PERCENT': ('draw', 'Share of prize pool paid to winners (%)', 'int', 100, 1, 100, 'Split by who picked first: top 10 get 25/20/15/10/8/7/5/2/2/2 %, the rest share 4% equally (11 or fewer winners: same ratio, whole pool; more than 50: equal shares for all). Shown on “How results work”.'),
    # Mini games & coins
    'GAME_DAILY_COINS_MIN': ('games', 'Daily game coins: lowest limit', 'int', 80, 0, 1000, 'Each player gets a hidden daily limit between the lowest and highest value. Players never see it.'),
    'GAME_DAILY_COINS_MAX': ('games', 'Daily game coins: highest limit', 'int', 100, 0, 1000, 'Everything from games (wins, pickups, play-time bonus) counts toward it.'),
    'GAME_FIRST_WIN_COINS': ('games', 'First win of the day (coins)', 'int', 40, 0, 40, 'Paid once a day, for the first win in any game.'),
    'GAME_WIN_COINS_MIN': ('games', 'Later wins: fewest coins', 'int', 5, 0, 40, 'Every win after the first pays a random amount in this range.'),
    'GAME_WIN_COINS_MAX': ('games', 'Later wins: most coins', 'int', 30, 0, 40, ''),
    'GAME_PLAYTIME_BONUS_MINUTES': ('games', 'Play-time bonus after (minutes)', 'int', 60, 1, 600, ''),
    'GAME_PLAYTIME_BONUS_COINS': ('games', 'Play-time bonus coins', 'int', 10, 0, 40, 'Once a day after that much play. Counts toward the daily limit.'),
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
    'ADS_REQUIRE_SERVER_CHECK': ('security', 'Only reward ads Google confirms', 'bool', False, None, None, 'Rewards an ad only after Google’s server confirms it was watched (AdMob server-side verification), so fake “ad watched” calls earn nothing. Turn on only after the box above says confirmations are arriving.'),
    # Attack protection (login lock-out, flood limits, CrowdSec, IP lists) - applied instantly
    'LOGIN_LOCKOUT_ENABLED': ('protection', 'Login lock-out', 'bool', True, None, None, 'Lock an account after too many wrong passwords (app login and the Django admin website).'),
    'LOGIN_LOCKOUT_ATTEMPTS': ('protection', 'Wrong passwords before lock', 'int', 5, 3, 20, 'Counted per account, not per phone or network.'),
    'LOGIN_LOCKOUT_MINUTES': ('protection', 'Lock duration (minutes)', 'int', 15, 1, 1440, 'How long the account stays locked. A successful password reset is the way out sooner.'),
    'FLOOD_LIMIT_ENABLED': ('protection', 'Flood limits', 'bool', True, None, None, 'Stops one network address (IP) from flooding the server with requests.'),
    'FLOOD_API_PER_MINUTE': ('protection', 'Requests per minute per IP', 'int', 600, 60, 6000, 'For the whole app. Keep it high: many mobile users can share one IP.'),
    'FLOOD_SIGNIN_PER_MINUTE': ('protection', 'Sign-in requests per minute per IP', 'int', 30, 5, 300, 'Login, sign-up, OTP and password-reset requests.'),
    'CROWDSEC_BLOCKING': ('protection', 'Block attackers found by CrowdSec', 'bool', False, None, None, 'Refuses IPs that CrowdSec has banned (scanners, brute force, community blocklist). Needs CrowdSec set up on the server - see SECURITY_SETUP.md.'),
    'TRUSTED_IPS': ('protection', 'Trusted IPs (never blocked)', 'iplist', '', None, 1000, 'Comma-separated IPs or ranges (e.g. 203.0.113.7, 10.0.0.0/8). Skipped by flood limits, CrowdSec and the blocked list - use it to un-block someone.'),
    'BLOCKED_IPS': ('protection', 'Blocked IPs', 'iplist', '', None, 2000, 'Comma-separated IPs or ranges that can’t use the app at all. Careful: don’t add your own IP.'),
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
    'GRIEVANCE_OFFICER': ('company', 'Grievance Officer name', 'str', '', None, 120, 'Named in the Privacy Policy and Terms (IT Rules 2021 / DPDP Act). Complaints go to the support email.'),
}
PUBLIC_KEYS = ('MAINTENANCE_MODE', 'MAINTENANCE_MESSAGE', 'BROADCAST_MESSAGE', 'MIN_APP_VERSION', 'APP_VERSION_NAME', 'PAYOUT_SLA_HOURS',
               'COMPANY_NAME', 'COMPANY_ADDRESS', 'COMPANY_GSTIN', 'SUPPORT_EMAIL_PUBLIC', 'SUPPORT_HOURS', 'GRIEVANCE_OFFICER',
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
    if typ == 'iplist':  # comma / space / newline separated IPs or CIDR ranges, normalised
        items = raw if isinstance(raw, (list, tuple)) else re.split(r'[\s,;]+', str(raw or ''))
        out = []
        for item in (str(x).strip() for x in items):
            if not item:
                continue
            try:
                net = str(ipaddress.ip_network(item, strict=False))
            except ValueError:
                raise ValueError(f'{label}: “{item}” is not an IP address or range')
            net = net[:-3] if net.endswith('/32') else net[:-4] if net.endswith('/128') else net
            if net not in out:
                out.append(net)
        v = ', '.join(out)
        if hi is not None and len(v) > hi:
            raise ValueError(f'{label}: list is too long (max {hi} characters)')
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
    # Draw timing: the automatic draw may not run before picking has closed.
    if any(k in clean for k in ('PICK_CLOSE_HOUR', 'PICK_CLOSE_MINUTE', 'RESULT_ANNOUNCE_HOUR', 'RESULT_ANNOUNCE_MINUTE')) and not errors:
        eff = lambda k: clean[k] if k in clean else conf(k)  # noqa: E731
        close = eff('PICK_CLOSE_HOUR') * 60 + eff('PICK_CLOSE_MINUTE')
        auto = eff('RESULT_ANNOUNCE_HOUR') * 60 + eff('RESULT_ANNOUNCE_MINUTE')
        if auto < close:
            errors['RESULT_ANNOUNCE_HOUR'] = 'The automatic draw must be at or after the result time (when picking closes).'
    # Ranges: the lowest value may not be above the highest.
    for lo_key, hi_key in (('GAME_DAILY_COINS_MIN', 'GAME_DAILY_COINS_MAX'), ('GAME_WIN_COINS_MIN', 'GAME_WIN_COINS_MAX')):
        if (lo_key in clean or hi_key in clean) and lo_key not in errors and hi_key not in errors:
            eff = lambda k: clean[k] if k in clean else conf(k)  # noqa: E731
            if eff(lo_key) > eff(hi_key):
                errors[lo_key] = 'The lowest value must not be above the highest.'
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
        device, ip = _device(request), client_ip(request)
        # Alert by email when an existing account signs in on a device it has not used before
        # (the very first sign-in after sign-up is not "new").
        seen = LoginEvent.objects.filter(user=user)
        if seen.exists() and not seen.filter(device=device).exists():
            from . import mailer
            mailer.new_device_login(user, device, ip, method)
        LoginEvent.objects.create(user=user, method=method, ip=ip, device=device)
        from .geo import update_ip_location
        update_ip_location(user, ip)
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
                       '/api/auth/profile/', '/api/admin/', '/api/ads/ssv/',
                       '/api/cron/')  # the scheduler keeps running in maintenance, like the scheduler container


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


# ── admin IP allow-lists ─────────────────────────────────
def _parse_networks(entries):
    nets = []
    for item in entries or ():
        try:
            nets.append(ipaddress.ip_network(item.strip(), strict=False))
        except ValueError:
            logger.error('Ignoring invalid IP / range in admin allow-list: %r', item)
    return nets


def ip_allowed(ip, networks):
    try:
        addr = ipaddress.ip_address((ip or '').strip())
    except ValueError:
        return False
    return any(addr in net for net in networks)


class AdminIPAllowlistMiddleware:
    """
    Limits admin areas to known IPs (settings ADMIN_SITE_ALLOWED_IPS / ADMIN_API_ALLOWED_IPS).
    An empty list means that area has no IP limit. Other IPs never reach the login form or API:
    the Django admin website answers 404 (it looks like it isn't there), the admin API 403.
    """

    def __init__(self, get_response):
        self.get_response = get_response
        self.site_nets = _parse_networks(getattr(settings, 'ADMIN_SITE_ALLOWED_IPS', ()))
        self.api_nets = _parse_networks(getattr(settings, 'ADMIN_API_ALLOWED_IPS', ()))
        self.site_prefix = '/' + settings.ADMIN_URL.lstrip('/')

    def __call__(self, request):
        path = request.path
        if self.site_nets and path.startswith(self.site_prefix) and not ip_allowed(client_ip(request), self.site_nets):
            logger.warning('Blocked admin site request from %s', client_ip(request))
            return HttpResponseNotFound()
        if self.api_nets and path.startswith('/api/admin/') and not ip_allowed(client_ip(request), self.api_nets):
            logger.warning('Blocked admin API request from %s to %s', client_ip(request), path)
            return JsonResponse({'success': False, 'error': 'Admin access is not allowed from this network.'}, status=403)
        return self.get_response(request)


# ── django-axes hooks: read the admin-editable settings on every check ───
def axes_failure_limit(request=None, credentials=None):
    return conf('LOGIN_LOCKOUT_ATTEMPTS')


def axes_cooloff(request=None):
    from datetime import timedelta
    return timedelta(minutes=conf('LOGIN_LOCKOUT_MINUTES'))


def axes_never_lock(request=None, credentials=None):
    """axes 'whitelist' hook: when the admin turns the lock-out off, nobody is locked."""
    return not conf('LOGIN_LOCKOUT_ENABLED')


# ── django-axes lock-out response ────────────────────────
def axes_lockout_response(request, original_response=None, credentials=None):
    """JSON for the app API (same shape as the login view's errors); plain text for the admin website."""
    minutes = conf('LOGIN_LOCKOUT_MINUTES')
    message = (f'Too many failed attempts. Try again in {minutes} minutes or reset your password.'
               if minutes else 'Too many failed attempts. Reset your password to sign in.')
    if request.path.startswith('/api/'):
        response = JsonResponse({'status': 'error', 'message': message}, status=settings.AXES_HTTP_RESPONSE_CODE)
    else:
        response = HttpResponse(message, status=settings.AXES_HTTP_RESPONSE_CODE, content_type='text/plain; charset=utf-8')
    if minutes and settings.AXES_ENABLE_RETRY_AFTER_HEADER:
        response['Retry-After'] = str(minutes * 60)
    return response


# ── attack protection: IP lists, CrowdSec, flood limits (admin-editable) ──
SIGNIN_PATHS = ('/api/auth/login/', '/api/auth/register/', '/api/auth/google/', '/api/auth/forgot-password/',
                '/api/auth/verify-otp/', '/api/auth/reset-password/')


@functools.lru_cache(maxsize=16)
def _networks(value):
    """Parsed networks for a stored ip-list string (cached by the string, so edits apply at once)."""
    return tuple(_parse_networks([x for x in value.split(',') if x.strip()]))


def _in_list(ip, key):
    value = conf(key)
    return bool(value) and ip_allowed(ip, _networks(value))


def _is_public(ip):
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def crowdsec_banned(ip):
    """
    Asks the CrowdSec Local API whether `ip` is banned. Answers are cached for a minute.
    Fails open: if CrowdSec is down or not configured, nobody is blocked.
    """
    url = (getattr(settings, 'CROWDSEC_LAPI_URL', '') or '').rstrip('/')
    key = getattr(settings, 'CROWDSEC_BOUNCER_KEY', '') or ''
    if not (url and key and ip and _is_public(ip)):
        return False
    ck = f'crowdsec:{ip}'
    try:
        hit = cache.get(ck)
    except Exception:
        hit = None
    if hit is not None:
        return hit == 'ban'
    import requests
    try:
        r = requests.get(f'{url}/v1/decisions', params={'ip': ip}, headers={'X-Api-Key': key}, timeout=1.0)
        decisions = r.json() if r.status_code == 200 else None
        state = 'ban' if any((d or {}).get('type') == 'ban' for d in (decisions or [])) else 'ok'
        ttl = 60
    except Exception as e:  # CrowdSec unreachable: let traffic through, retry soon
        logger.warning('CrowdSec check failed: %s', e)
        state, ttl = 'error', 15
    try:
        cache.set(ck, state, ttl)
    except Exception:
        pass
    return state == 'ban'


def crowdsec_status():
    """For the admin console: is CrowdSec configured on the server, and can we reach it?"""
    url = (getattr(settings, 'CROWDSEC_LAPI_URL', '') or '').rstrip('/')
    key = getattr(settings, 'CROWDSEC_BOUNCER_KEY', '') or ''
    if not (url and key):
        return {'configured': False, 'reachable': False}
    import requests
    try:
        r = requests.get(f'{url}/v1/decisions', params={'ip': '192.0.2.1'}, headers={'X-Api-Key': key}, timeout=1.5)
        return {'configured': True, 'reachable': r.status_code == 200}
    except Exception:
        return {'configured': True, 'reachable': False}


def _count_hit(key, window):
    try:
        if cache.add(key, 1, window + 1):
            return 1
        return cache.incr(key)
    except Exception:
        return 0


class AttackProtectionMiddleware:
    """
    Runs before the app on every request, with settings the admin can change in
    Admin › Settings › Attack protection (applied within a minute, no restart):
      1. Trusted IPs  -> always let through (also the way to un-block someone)
      2. Blocked IPs  -> 403
      3. CrowdSec     -> 403 for IPs CrowdSec has banned (when switched on)
      4. Flood limits -> 429 when one IP sends too many requests in a minute
    nginx keeps fixed, higher limits in front of this as a safety net.
    """

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        path = request.path
        # Static files, and Google's signed ad confirmations (they come in bulk from a few Google IPs).
        if path.startswith((settings.STATIC_URL or '/static/', settings.MEDIA_URL or '/media/', '/api/ads/ssv/')):
            return self.get_response(request)
        ip = client_ip(request) or ''
        try:
            blocked = self._check(path, ip)
        except Exception:  # protection must never take the site down
            logger.exception('Attack protection check failed')
            blocked = None
        return blocked or self.get_response(request)

    def _check(self, path, ip):
        if _in_list(ip, 'TRUSTED_IPS'):
            return None
        if _in_list(ip, 'BLOCKED_IPS'):
            logger.warning('Blocked IP %s (admin blocked list) -> %s', ip, path)
            return self._deny(path, 403, 'Access from your network has been blocked.')
        if conf('CROWDSEC_BLOCKING') and crowdsec_banned(ip):
            logger.warning('Blocked IP %s (CrowdSec) -> %s', ip, path)
            return self._deny(path, 403, 'Access from your network has been blocked for suspicious activity.')
        # Flood limits only count public IPs. A private/internal address here usually means
        # NUM_PROXIES isn't set and every visitor looks like nginx - limiting that would
        # throttle the whole app as one "visitor".
        if conf('FLOOD_LIMIT_ENABLED') and _is_public(ip):
            signin = path.startswith(SIGNIN_PATHS) or path.startswith('/' + settings.ADMIN_URL + 'login')
            bucket, limit = ('signin', conf('FLOOD_SIGNIN_PER_MINUTE')) if signin else ('all', conf('FLOOD_API_PER_MINUTE'))
            now = int(time.time())
            if _count_hit(f'flood:{bucket}:{ip}:{now // 60}', 60) > limit:
                retry = 60 - now % 60
                logger.warning('Flood limit (%s, %s/min) hit by %s', bucket, limit, ip)
                resp = self._deny(path, 429, f'Too many requests. Please wait {retry} seconds and try again.')
                resp['Retry-After'] = str(retry)
                return resp
        return None

    @staticmethod
    def _deny(path, status, message):
        if path.startswith('/api/'):
            return JsonResponse({'success': False, 'status': 'error', 'error': message, 'message': message}, status=status)
        return HttpResponse(message, status=status, content_type='text/plain; charset=utf-8')
