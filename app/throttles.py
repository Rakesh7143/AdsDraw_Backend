from rest_framework.throttling import ScopedRateThrottle


class LoginRateThrottle(ScopedRateThrottle):
    scope = 'login'


class RegisterRateThrottle(ScopedRateThrottle):
    scope = 'register'


class OTPRateThrottle(ScopedRateThrottle):
    scope = 'otp'


class PasswordResetRateThrottle(ScopedRateThrottle):
    scope = 'password_reset'

class SupportRateThrottle(ScopedRateThrottle):
    scope = 'support'
