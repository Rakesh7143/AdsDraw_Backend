"""
Keeps the Redis cache in step with the database automatically.

Strategy: *delete on write, rebuild on read* ("cache-aside").
  * Any save/delete of a model that a cached screen shows drops that cache entry.
  * The next read misses and rebuilds from the database, so it can never serve data
    that is older than the last committed write.
  * The delete runs in transaction.on_commit(): if it ran before COMMIT, another request
    could read the *old* row and put it back in the cache, which would then stay stale
    until its TTL. After commit, any rebuild sees the new row.

Signals do NOT fire for QuerySet.update(), bulk_create() or raw SQL. Call
invalidate_user(user_id) yourself after those (see account_api.anonymise_account).

Cache failures are logged and swallowed here: a Redis outage must never roll back or
fail a database write. Reads already fall back to the database on cache errors.
"""
import logging

from django.core.cache import cache
from django.db import transaction
from django.db.models.signals import post_delete, post_save

from .cache_keys import CacheKeys

logger = logging.getLogger(__name__)

# Saves that only touch these fields do not change anything a cached screen shows.
_USER_NOISE_FIELDS = frozenset({'last_login'})


def _delete_after_commit(keys):
    keys = [k for k in dict.fromkeys(keys) if k]  # unique, keep order
    if not keys:
        return

    def run():
        try:
            cache.delete_many(keys)
        except Exception as e:  # Redis down: the TTL still bounds staleness
            logger.warning('Cache invalidation failed for %s: %s', keys, e)

    transaction.on_commit(run)  # outside a transaction this runs immediately


def user_keys(user_id):
    return [CacheKeys.profile(user_id), CacheKeys.dashboard(user_id)]


def invalidate_user(user_id):
    """Drop everything cached for one user. Use after .update()/bulk writes."""
    if user_id:
        _delete_after_commit(user_keys(user_id))


def invalidate_day(day):
    """Drop the per-day shared caches (prize pool, winners)."""
    if day:
        d = day.isoformat()
        _delete_after_commit([CacheKeys.prize_pool(d), CacheKeys.winners(d)])


# ── signal handlers ─────────────────────────────────────
def _on_user(sender, instance, update_fields=None, **kwargs):
    if update_fields and set(update_fields) <= _USER_NOISE_FIELDS:
        return  # e.g. login only bumps last_login
    invalidate_user(instance.pk)


def _on_user_owned(sender, instance, **kwargs):
    invalidate_user(getattr(instance, 'user_id', None))


def _on_result(sender, instance, **kwargs):
    invalidate_day(instance.date)


def _on_referral(sender, instance, **kwargs):
    # the referrer's dashboard/referral numbers change; the leaderboard is referral-based
    invalidate_user(instance.referrer_id)
    _delete_after_commit([CacheKeys.leaderboard()])


def connect():
    """Called once from AppConfig.ready()."""
    from django.contrib.auth import get_user_model

    from . import models as m

    user_model = get_user_model()
    post_save.connect(_on_user, sender=user_model, dispatch_uid='cache_sync_user_save')
    post_delete.connect(_on_user, sender=user_model, dispatch_uid='cache_sync_user_delete')

    # Models whose rows feed the cached profile (UPI details) or dashboard (wallet, picks, wins, ads...)
    for model in (m.Wallet, m.PickedNumber, m.Winner, m.AdWatch, m.ExtraPickChance, m.UserStats, m.WithdrawalRequest):
        uid = f'cache_sync_{model.__name__}'
        post_save.connect(_on_user_owned, sender=model, dispatch_uid=uid + '_save')
        post_delete.connect(_on_user_owned, sender=model, dispatch_uid=uid + '_delete')

    post_save.connect(_on_result, sender=m.Result, dispatch_uid='cache_sync_result_save')
    post_delete.connect(_on_result, sender=m.Result, dispatch_uid='cache_sync_result_delete')
    post_save.connect(_on_referral, sender=m.Referral, dispatch_uid='cache_sync_referral_save')
    post_delete.connect(_on_referral, sender=m.Referral, dispatch_uid='cache_sync_referral_delete')
