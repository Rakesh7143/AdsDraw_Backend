"""
AdMob server-side verification (SSV): proof from Google that a rewarded ad was really watched.

How it works
  1. The app loads each rewarded ad with serverSideVerificationOptions.userId = the user's id.
  2. When the user finishes the ad, Google's servers call GET /api/ads/ssv/?...&signature=..&key_id=..
     (the URL is set once per ad unit in the AdMob console).
  3. We check the ECDSA signature against Google's published keys and store the transaction once.
  4. The app's "ad watched" call (record_ad_watch) only gives a reward when such a confirmation
     exists - when the admin setting ADS_REQUIRE_SERVER_CHECK is on. If Google's call arrives
     after the app's, the reward is given the moment it arrives.

Docs: https://developers.google.com/admob/android/ssv
"""
import base64
import json
import logging
from datetime import timedelta
from urllib.parse import parse_qsl, unquote

import requests
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.db import IntegrityError, transaction
from django.utils import timezone
from rest_framework.decorators import api_view, permission_classes, throttle_classes
from rest_framework.permissions import AllowAny
from rest_framework.response import Response

from .models import AdRewardVerification

logger = logging.getLogger(__name__)

KEYS_URL = 'https://www.gstatic.com/admob/reward/verifier-keys.json'
KEYS_CACHE = 'admob_ssv_keys:v1'
KEYS_TTL = 24 * 3600
KEYS_REFRESH_LOCK = 'admob_ssv_keys:refreshing'
CLAIM_KEY = 'ad_claim_pending:{}'   # rewards the app already asked for, waiting for Google's call
CLAIM_TTL = 30 * 60
RESULT_KEY = 'ad_claim_result:{}'   # outcome of a reward given by Google's late call, for the app to pick up
VERIFICATION_MAX_AGE_HOURS = 2      # an unused confirmation older than this can't be claimed


class SSVError(Exception):
    pass


# ── Google's public keys ─────────────────────────────────
def _fetch_keys():
    r = requests.get(KEYS_URL, timeout=5)
    r.raise_for_status()
    keys = {str(k['keyId']): k['pem'] for k in r.json().get('keys', []) if k.get('keyId') and k.get('pem')}
    if not keys:
        raise SSVError('Google returned no verifier keys')
    cache.set(KEYS_CACHE, json.dumps(keys), KEYS_TTL)
    return keys


def get_keys(force=False):
    if not force:
        raw = cache.get(KEYS_CACHE)
        if raw:
            return json.loads(raw)
    return _fetch_keys()


def _key_pem(key_id):
    keys = get_keys()
    if key_id not in keys and cache.add(KEYS_REFRESH_LOCK, 1, 300):  # Google rotated keys: refetch, at most every 5 min
        keys = get_keys(force=True)
    pem = keys.get(key_id)
    if not pem:
        raise SSVError(f'Unknown key_id {key_id}')
    return pem


# ── signature check ──────────────────────────────────────
def verify_query(query_string):
    """
    Checks a raw SSV query string. Returns the parsed params (dict) or raises SSVError.
    Google signs everything before '&signature='; signature and key_id are always the last two params.
    Only the signed part is parsed, and nothing else may follow it: an extra "&user_id=..." added after
    the signature would otherwise replace the signed value.
    """
    marker = '&signature='
    idx = query_string.find(marker)
    if idx <= 0:
        raise SSVError('No signature')
    signed = query_string[:idx]
    message = signed.encode()
    tail = query_string[idx + 1:].split('&')
    if len(tail) != 2 or not tail[1].startswith('key_id='):
        raise SSVError('Unexpected parameters after the signature')
    sig, key_id = unquote(tail[0][len('signature='):]), unquote(tail[1][len('key_id='):])
    if not sig or not key_id:
        raise SSVError('Missing signature or key_id')
    pairs = parse_qsl(signed, keep_blank_values=True)
    params = dict(pairs)
    if len(params) != len(pairs):
        raise SSVError('Repeated parameter')
    try:
        signature = base64.urlsafe_b64decode(sig + '=' * (-len(sig) % 4))
    except (ValueError, TypeError):
        raise SSVError('Bad signature encoding')
    public_key = load_pem_public_key(_key_pem(key_id).encode())
    try:
        public_key.verify(signature, message, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        raise SSVError('Signature does not match')
    return params


# ── pending claims (app asked before Google's call arrived) ─
def add_pending_claim(user_id):
    key = CLAIM_KEY.format(user_id)
    try:
        if not cache.add(key, 1, CLAIM_TTL):
            cache.incr(key)
    except Exception:
        pass


def take_pending_claim(user_id):
    key = CLAIM_KEY.format(user_id)
    try:
        n = cache.get(key) or 0
        if n <= 0:
            return False
        if n == 1:
            cache.delete(key)
        else:
            cache.decr(key)
        return True
    except Exception:
        return False


def claim_verification(user):
    """Oldest unused, recent confirmation for `user`, locked - call inside transaction.atomic()."""
    cutoff = timezone.now() - timedelta(hours=VERIFICATION_MAX_AGE_HOURS)
    return (AdRewardVerification.objects.select_for_update()
            .filter(user=user, consumed_at__isnull=True, received_at__gte=cutoff)
            .order_by('received_at').first())


# ── the callback Google calls ────────────────────────────
@api_view(['GET'])
@permission_classes([AllowAny])
@throttle_classes([])  # Google's servers call this; the signature is the protection
def admob_ssv_callback(request):
    query = request.META.get('QUERY_STRING', '')
    try:
        params = verify_query(query)
    except SSVError as e:
        logger.warning('AdMob SSV rejected: %s', e)
        return Response({'ok': False, 'error': 'invalid'}, status=403)
    except Exception:
        logger.exception('AdMob SSV check failed')
        return Response({'ok': False, 'error': 'unavailable'}, status=503)  # Google retries

    tx = (params.get('transaction_id') or '')[:128]
    if not tx:
        return Response({'ok': False, 'error': 'no transaction'}, status=400)

    if (params.get('ad_unit') or '') not in settings.ADMOB_SSV_AD_UNITS:
        # Genuinely signed by Google, but for another app's ad (or the AdMob console's "Verify URL" test,
        # which needs a 200). Nothing is stored, so it can never earn a reward.
        logger.warning('AdMob SSV ignored: ad unit %r is not in ADMOB_SSV_AD_UNITS', (params.get('ad_unit') or '')[:64])
        return Response({'ok': True, 'ignored': True})

    User = get_user_model()
    user = None
    uid = params.get('user_id') or ''
    if uid.isdigit():
        user = User.objects.filter(pk=int(uid), is_active=True).first()

    try:
        with transaction.atomic():
            verification = AdRewardVerification.objects.create(
                transaction_id=tx, user=user,
                ad_unit=(params.get('ad_unit') or '')[:64],
                reward_item=(params.get('reward_item') or '')[:64],
                reward_amount=int(params.get('reward_amount') or 0) if (params.get('reward_amount') or '0').lstrip('-').isdigit() else 0,
                custom_data=(params.get('custom_data') or '')[:256],
            )
    except IntegrityError:  # Google retried / replay: already stored
        return Response({'ok': True, 'duplicate': True})

    logger.info('AdMob SSV ok: user=%s tx=%s', uid or '-', tx)

    # The app already asked for this reward and was told "waiting for Google": give it now.
    if user and take_pending_claim(user.pk):
        from .views import grant_ad_reward
        with transaction.atomic():
            # Re-read under lock: the app's retry may have used this confirmation meanwhile.
            fresh = AdRewardVerification.objects.select_for_update().filter(pk=verification.pk, consumed_at__isnull=True).first()
            if fresh is not None:
                code, payload = grant_ad_reward(user, ad_duration=60, is_completed=True, verification=fresh)
                cache.set(RESULT_KEY.format(user.pk), {'code': code, 'payload': payload}, CLAIM_TTL)
                if code >= 400:
                    logger.info('Late SSV reward for user %s not granted: %s', user.pk, payload.get('message'))
    return Response({'ok': True})


def pop_claim_result(user_id):
    """(code, payload) of a reward Google's late call already gave, or None."""
    key = RESULT_KEY.format(user_id)
    try:
        res = cache.get(key)
        if res:
            cache.delete(key)
            return res['code'], res['payload']
    except Exception:
        pass
    return None


def ssv_status():
    """For the admin console: is Google's confirmation arriving?"""
    since = timezone.now() - timedelta(hours=24)
    last = AdRewardVerification.objects.order_by('-received_at').values_list('received_at', flat=True).first()
    return {
        'last_received': last.isoformat() if last else None,
        'last_24h': AdRewardVerification.objects.filter(received_at__gte=since).count(),
    }
