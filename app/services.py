"""
Business operations that move money or change rewards.

Every function here runs inside a database transaction and locks the rows it
changes (select_for_update), so two simultaneous requests (double clicks,
retries, two admins) can never apply the same change twice.
"""
import logging
from datetime import timedelta
from decimal import Decimal

from django.conf import settings
from django.contrib.auth import get_user_model
from django.db import transaction
from django.db.models import Sum
from django.utils import timezone

from .models import (
    PickedNumber,
    Referral,
    ReferralReward,
    Wallet,
    WithdrawalRequest,
)
from . import mailer
from .security import conf

logger = logging.getLogger(__name__)
User = get_user_model()


class ServiceError(Exception):
    """A business rule was violated. The message is safe to show to the client."""

    def __init__(self, message, status_code=400):
        super().__init__(message)
        self.message = message
        self.status_code = status_code


# ---------------------------------------------------------------------------
# Wallet helpers
# ---------------------------------------------------------------------------

def _locked_wallet(user):
    """Return the user's wallet locked for update, creating it if missing."""
    Wallet.objects.get_or_create(user=user)
    return Wallet.objects.select_for_update().get(user=user)


def credit_wallet(user, amount):
    """Add earnings to a wallet. Must be called inside transaction.atomic()."""
    wallet = _locked_wallet(user)
    before = wallet.available_balance
    wallet.available_balance += amount
    wallet.total_earned += amount
    wallet.save(update_fields=['available_balance', 'total_earned', 'updated_at'])
    mailer.maybe_withdrawal_ready(user, before, wallet.available_balance)  # sent after commit
    return wallet


# ---------------------------------------------------------------------------
# Withdrawals
# ---------------------------------------------------------------------------

def _locked_withdrawal(withdrawal_id):
    try:
        return (
            WithdrawalRequest.objects
            .select_for_update()
            .select_related('user')
            .get(pk=withdrawal_id)
        )
    except WithdrawalRequest.DoesNotExist:
        raise ServiceError('Withdrawal request not found', status_code=404)


def create_withdrawal_request(user, amount):
    """Validate and create a pending withdrawal request for the user."""
    if amount < conf('MIN_WITHDRAWAL_AMOUNT'):
        raise ServiceError(f'Minimum withdrawal amount is ₹{conf('MIN_WITHDRAWAL_AMOUNT')}')

    with transaction.atomic():
        wallet = _locked_wallet(user)

        if not wallet.upi_id:
            raise ServiceError('Please add your UPI ID before requesting a withdrawal.')

        if amount > wallet.available_balance:
            raise ServiceError('Insufficient balance')

        # Only one open (pending/approved but unpaid) request at a time
        if WithdrawalRequest.objects.filter(user=user, status__in=['pending', 'approved']).exists():
            raise ServiceError('You already have a withdrawal request in progress')

        withdrawal = WithdrawalRequest.objects.create(
            user=user,
            amount=amount,
            payment_method='upi',
            payment_details=wallet.upi_id,
        )
        mailer.withdrawal_requested(withdrawal)
        mailer.withdrawal_requested_admin(withdrawal)
        return withdrawal


def _pay_first_withdrawal_referral_bonus(withdrawal):
    """
    Give the referrer a one-time bonus on the referred user's first PAID withdrawal. Not on approval:
    an approved request can still be rejected (and refunded), which must not leave the bonus behind.
    """
    bonus = conf('REFERRAL_FIRST_WITHDRAWAL_BONUS')

    referral = (
        Referral.objects
        .select_related('referrer')
        .filter(referred_user=withdrawal.user)
        .first()
    )
    if not referral:
        return

    already_paid = ReferralReward.objects.filter(
        referral=referral, reward_type='first_withdrawal'
    ).exists()
    if already_paid:
        return

    referrer = User.objects.select_for_update().get(pk=referral.referrer_id)
    credit_wallet(referrer, bonus)
    referrer.referral_bonus += bonus
    referrer.save(update_fields=['referral_bonus'])

    ReferralReward.objects.create(
        referral=referral,
        amount=bonus,
        reward_type='first_withdrawal',
    )
    withdrawal.first_withdrawal_reward_given = True
    mailer.referral_bonus(referrer, bonus, 'first_withdrawal', withdrawal.user)
    logger.info("First-withdrawal referral bonus %s credited to user %s", bonus, referrer.pk)


def _inr(amount):
    return f'₹{amount:,.2f}'.replace('.00', '')


def approve_withdrawal(withdrawal_id, admin_user, notify=True):
    """pending -> approved. Deducts the amount from the user's wallet."""
    with transaction.atomic():
        withdrawal = _locked_withdrawal(withdrawal_id)
        if withdrawal.status != 'pending':
            raise ServiceError('Only pending requests can be approved')

        wallet = _locked_wallet(withdrawal.user)
        if wallet.available_balance < withdrawal.amount:
            raise ServiceError('Insufficient wallet balance')

        wallet.available_balance -= withdrawal.amount
        wallet.total_withdrawn += withdrawal.amount
        wallet.save(update_fields=['available_balance', 'total_withdrawn', 'updated_at'])

        withdrawal.status = 'approved'
        withdrawal.approved_by = admin_user
        withdrawal.approved_at = timezone.now()
        withdrawal.save()
        if notify:
            from .notifications import notify_user
            notify_user(withdrawal.user, 'Withdrawal approved',
                        f'Your withdrawal of {_inr(withdrawal.amount)} is approved and will be sent to your UPI soon.',
                        kind='payout', target='payouts')
            mailer.withdrawal_approved(withdrawal)
        return withdrawal


def reject_withdrawal_request(withdrawal_id, reason=''):
    """
    pending/approved -> rejected.
    If the request was already approved, the deducted amount is refunded.
    """
    with transaction.atomic():
        withdrawal = _locked_withdrawal(withdrawal_id)
        if withdrawal.status == 'paid':
            raise ServiceError('Paid withdrawal cannot be rejected')
        if withdrawal.status == 'rejected':
            raise ServiceError('Withdrawal is already rejected')

        if withdrawal.status == 'approved':
            wallet = _locked_wallet(withdrawal.user)
            wallet.available_balance += withdrawal.amount
            wallet.total_withdrawn -= withdrawal.amount
            wallet.save(update_fields=['available_balance', 'total_withdrawn', 'updated_at'])

        withdrawal.status = 'rejected'
        withdrawal.save()
        from .notifications import notify_user
        notify_user(withdrawal.user, 'Withdrawal not approved',
                    f'Your withdrawal of {_inr(withdrawal.amount)} was not approved.' + (f' Reason: {reason}' if reason else '') +
                    ' Any deducted amount is back in your wallet.', kind='payout', target='payouts')
        return withdrawal


def mark_withdrawal_paid(withdrawal_id, admin_user):
    """
    approved -> paid. A pending request is approved first (wallet deducted),
    so money can never be paid out without being taken from the wallet.
    Returns (withdrawal, newly_paid).
    """
    with transaction.atomic():
        withdrawal = _locked_withdrawal(withdrawal_id)

        if withdrawal.status == 'rejected':
            raise ServiceError('Rejected withdrawal cannot be paid')
        if withdrawal.status == 'paid':
            return withdrawal, False
        if withdrawal.status == 'pending':
            withdrawal = approve_withdrawal(withdrawal_id, admin_user, notify=False)

        _pay_first_withdrawal_referral_bonus(withdrawal)
        withdrawal.status = 'paid'
        withdrawal.paid_at = timezone.now()
        withdrawal.save()
        from .notifications import notify_user
        notify_user(withdrawal.user, 'Money sent! 🎉', f'{_inr(withdrawal.amount)} has been paid to your UPI. The payment proof is in Payout history.',
                    kind='payout', target='payouts')
        return withdrawal, True


# ---------------------------------------------------------------------------
# Referrals
# ---------------------------------------------------------------------------

def process_referral_bonus(new_user, referral_code):
    """
    Link new_user to the owner of referral_code and pay the signup bonus.
    Returns True when a new referral was created.
    """
    referral_code = (referral_code or '').strip()
    if not referral_code:
        return False

    bonus = conf('REFERRAL_REGISTRATION_BONUS')

    with transaction.atomic():
        referrer = User.objects.select_for_update().filter(referral_id=referral_code).first()
        if not referrer or referrer.pk == new_user.pk:
            return False

        if Referral.objects.filter(referred_user=new_user).exists():
            return False

        referral = Referral.objects.create(
            referrer=referrer,
            referred_user=new_user,
            registration_bonus=bonus,
            activity_bonus=conf('REFERRAL_ACTIVITY_BONUS'),
            registration_reward_paid=True,
        )

        new_user.refferred_by = referral_code
        new_user.save(update_fields=['refferred_by'])

        referrer.referral_count += 1
        referrer.referral_bonus += bonus
        referrer.save(update_fields=['referral_count', 'referral_bonus'])

        credit_wallet(referrer, bonus)

        ReferralReward.objects.create(referral=referral, amount=bonus, reward_type='signup')
        mailer.referral_bonus(referrer, bonus, 'signup', new_user)

    return True


def record_referral_activity(user, day=None):
    """
    Count `day` as an active day for the user's referral (if any) when the user
    picked a number that day. Each calendar day is counted at most once. When the
    required number of days is reached, the referrer receives the activity bonus.
    Returns the Referral (or None).
    """
    day = day or timezone.localdate()

    with transaction.atomic():
        referral = (
            Referral.objects
            .select_for_update()
            .filter(referred_user=user)
            .first()
        )
        if not referral or referral.activity_reward_paid:
            return referral
        if referral.last_active_date == day:
            return referral
        if not PickedNumber.objects.filter(user=user, watch_date=day).exists():
            return referral

        referral.active_days += 1
        referral.last_active_date = day

        if referral.active_days >= conf('REFERRAL_ACTIVE_DAYS_REQUIRED'):
            bonus = referral.activity_bonus
            referrer = User.objects.select_for_update().get(pk=referral.referrer_id)
            credit_wallet(referrer, bonus)
            referrer.referral_bonus += bonus
            referrer.save(update_fields=['referral_bonus'])
            ReferralReward.objects.create(referral=referral, amount=bonus, reward_type='activity')
            mailer.referral_bonus(referrer, bonus, 'activity', user)
            referral.activity_reward_paid = True

        referral.save()
        return referral


def referral_earnings_total(user):
    """Total referral rewards actually credited to the user."""
    return (
        ReferralReward.objects
        .filter(referral__referrer=user)
        .aggregate(total=Sum('amount'))['total']
        or Decimal('0.00')
    )


def referral_link_window_open(user):
    """A logged-in user may attach a referral code only shortly after signing up."""
    window = timedelta(hours=settings.REFERRAL_LINK_WINDOW_HOURS)
    return timezone.now() - user.date_joined <= window
