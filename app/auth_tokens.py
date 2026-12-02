"""
JWT sessions that end at once.

An access token normally stays valid until it expires, even after its session was signed out. Each
access token therefore carries the id of the refresh token (session) it came from in `sid`, and
SessionJWTAuthentication refuses it as soon as that session is blacklisted: logout, "sign out other
devices", password change / reset, or a block by an admin.
"""
from rest_framework_simplejwt.authentication import JWTAuthentication
from rest_framework_simplejwt.exceptions import AuthenticationFailed
from rest_framework_simplejwt.token_blacklist.models import BlacklistedToken

SESSION_CLAIM = 'sid'


def access_for(refresh):
    """Access token for a refresh token, tied to that session. Use instead of refresh.access_token."""
    access = refresh.access_token
    access[SESSION_CLAIM] = refresh['jti']
    return access


class SessionJWTAuthentication(JWTAuthentication):
    def get_user(self, validated_token):
        user = super().get_user(validated_token)
        sid = validated_token.get(SESSION_CLAIM)
        if sid and BlacklistedToken.objects.filter(token__jti=sid).exists():
            raise AuthenticationFailed('This session was signed out.', code='session_revoked')
        return user
