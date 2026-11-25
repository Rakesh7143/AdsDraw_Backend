"""
Rate limiting.

* Fixed-scope throttles (login, register, otp, ...) are attached to individual views.
* EndpointRateThrottle applies per-action limits to every other sensitive endpoint
  from ONE table (ENDPOINT_RULES), keyed by URL name + HTTP method, so limits are
  easy to audit and change.
* Global AnonRateThrottle / UserRateThrottle cap everything else.
Clients are identified by user id when logged in, otherwise by IP (DRF honours
REST_FRAMEWORK['NUM_PROXIES'] so the real client IP is used behind nginx).
"""
from django.core.cache import cache
from rest_framework.throttling import SimpleRateThrottle


class FixedScopeThrottle(SimpleRateThrottle):
    """
    One limit per client for the scope named on the class. (Not DRF's ScopedRateThrottle: that one
    takes its scope from `view.throttle_scope`, and does nothing on function views that lack it.)
    """

    def get_cache_key(self, request, view):
        user = getattr(request, 'user', None)
        ident = user.pk if user and user.is_authenticated else self.get_ident(request)
        return self.cache_format % {'scope': self.scope, 'ident': ident}


class LoginRateThrottle(FixedScopeThrottle):
    scope = 'login'


class RegisterRateThrottle(FixedScopeThrottle):
    scope = 'register'


class OTPRateThrottle(FixedScopeThrottle):
    scope = 'otp'


class PasswordResetRateThrottle(FixedScopeThrottle):
    scope = 'password_reset'


class SupportRateThrottle(FixedScopeThrottle):
    scope = 'support'


WRITE = ('POST', 'PUT', 'PATCH', 'DELETE')
ANY = ('GET', 'POST', 'PUT', 'PATCH', 'DELETE')

# url_name -> (scope, methods). Rates live in settings.REST_FRAMEWORK['DEFAULT_THROTTLE_RATES'].
ENDPOINT_RULES = {
    # auth / account
    'refresh_api': ('token_refresh', WRITE),
    'check_device_fingerprint': ('check_device', WRITE),
    'logout_api': ('account_write', WRITE),
    'profile_api': ('profile_write', ('PUT', 'PATCH')),
    'upi_profile_api': ('profile_write', ('PUT', 'PATCH')),
    'change_password_api': ('change_password', WRITE),
    'logout_all_api': ('account_write', WRITE),
    'delete_account_api': ('account_delete', WRITE),
    'export_data_api': ('data_export', ANY),
    # game & money
    'pick_number_api': ('pick', WRITE),
    'spin_wheel': ('spin', WRITE),
    'record_ad_watch': ('ad_watch', WRITE),
    'request_withdrawal': ('withdrawal', WRITE),
    'referral_register': ('referral_write', WRITE),
    'referral_activity': ('referral_write', WRITE),
    'presence_ping': ('presence', WRITE),
    'game_start': ('game_play', WRITE),
    'game_finish': ('game_play', WRITE),
    'game_convert': ('game_convert', WRITE),
    # admin – sensitive one-off actions
    'admin_create_user': ('admin_sensitive', WRITE),
    'admin_set_password': ('admin_sensitive', WRITE),
    'admin_reset_link': ('admin_sensitive', WRITE),
    'admin_delete_own_account': ('admin_sensitive', WRITE),
    'admin_clear_user_data': ('admin_sensitive', WRITE),
    'admin_cleanup': ('admin_sensitive', WRITE),
}


class EndpointRateThrottle(SimpleRateThrottle):
    """Per-endpoint limits driven by ENDPOINT_RULES (no-op for endpoints not listed)."""

    def allow_request(self, request, view):
        match = getattr(request, 'resolver_match', None)
        name = match.url_name if match else None
        rule = ENDPOINT_RULES.get(name)
        if rule is None and name and name.startswith(('admin_', 'manage_users', 'set_winning', 'announce', 'upload_payment', 'reject_withdrawal', 'payment_requests')):
            rule = ('admin_write', WRITE)
        if rule is None or request.method not in rule[1]:
            return True
        self.scope = rule[0]
        self.rate = self.get_rate()
        self.num_requests, self.duration = self.parse_rate(self.rate)
        return super().allow_request(request, view)

    def __init__(self):
        # rate is resolved per request in allow_request
        pass

    def get_cache_key(self, request, view):
        ident = f'u{request.user.pk}' if request.user and request.user.is_authenticated else self.get_ident(request)
        return f'throttle_{self.scope}_{ident}'


# ── account lockout (independent of IP) ─────────────────


def _lock_key(identifier):
    return f'login_fail:{(identifier or "").strip().lower()}'


def _lock_conf():
    from .security import conf
    return conf('LOGIN_LOCKOUT_ENABLED'), conf('LOGIN_LOCKOUT_ATTEMPTS'), conf('LOGIN_LOCKOUT_MINUTES') * 60


def is_locked_out(identifier):
    try:
        enabled, attempts, _ = _lock_conf()
        return enabled and (cache.get(_lock_key(identifier)) or 0) >= attempts
    except Exception:
        return False


def register_failed_login(identifier):
    key = _lock_key(identifier)
    try:
        if not cache.add(key, 1, _lock_conf()[2]):
            cache.incr(key)
    except Exception:
        pass


def clear_failed_logins(identifier):
    try:
        cache.delete(_lock_key(identifier))
    except Exception:
        pass
