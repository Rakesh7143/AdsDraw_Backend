"""
Payout risk checks: a 0-100 score and readable warning signals for a withdrawal request,
shown to admins before they approve or pay. Advisory only - it never blocks a payout.

Signals (weights add up, capped at 100):
  shared_upi       same UPI ID on another account                           high   +40
  linked_blocked   a linked account (same UPI / IP / device) is blocked     high   +30
  over_earned      asking for more than the account ever earned             high   +30
  shared_ip        other accounts signed in from the same public IP (30d)   medium +25
  multi_device     several accounts were registered on this device          medium +20
  referral_ring    invited users sign in from the referrer's IP             high   +25
  new_account      account younger than 3 days (+25) / 14 days (+10)
  referral_heavy   most earnings come from referrals (3+ referrals)         medium +15
  velocity         3+ withdrawal requests in 7 days                         medium +15
  first_payout     no earlier paid withdrawal                               info   +10
  inactive         no picks, ads or games in the last 7 days                info   +10
Private / loopback IPs (home Wi-Fi NAT, emulators, dev) are ignored for IP matching.
"""
import ipaddress
from datetime import timedelta
from decimal import Decimal

from django.conf import settings
from django.contrib.auth import get_user_model
from django.db.models import Sum
from django.utils import timezone

from .models import (
    AdWatch, DeviceFingerprint, GameSession, GameWallet, LoginEvent, PickedNumber, Referral, ReferralReward, Wallet,
    Winner, WithdrawalRequest,
)

User = get_user_model()
HIGH, MEDIUM = 60, 30


def _public(ip):
    try:
        a = ipaddress.ip_address(ip)
        return not (a.is_private or a.is_loopback or a.is_link_local or a.is_reserved)
    except (ValueError, TypeError):
        return False


def _who(users):
    return [{'id': u.id, 'username': u.username, 'blocked': not u.is_active} for u in users][:8]


def payout_risk(w):
    """w: WithdrawalRequest (with .user). Returns {score, level, signals, checked_at}."""
    user = w.user
    now = timezone.now()
    signals = []

    def add(key, level, points, title, detail, users=None):
        signals.append({'key': key, 'level': level, 'points': points, 'title': title, 'detail': detail, 'users': _who(users or [])})

    linked = {}

    # same UPI on other accounts
    wallet = Wallet.objects.filter(user=user).first()
    upi = (w.payment_details or (wallet.upi_id if wallet else '') or '').strip().lower()  # where the money would go
    if upi:
        others = list(User.objects.filter(wallet__upi_id__iexact=upi).exclude(pk=user.pk)[:10])
        if others:
            linked.update({u.pk: u for u in others})
            add('shared_upi', 'high', 40, 'UPI ID used by another account',
                f'{upi} is also saved on {len(others)} other account(s).', others)

    # shared public IPs in the last 30 days
    month = now - timedelta(days=30)
    ips = {ip for ip in LoginEvent.objects.filter(user=user, created_at__gte=month).values_list('ip', flat=True) if _public(ip)}
    if ips:
        ip_users = list(User.objects.filter(login_events__ip__in=ips, login_events__created_at__gte=month)
                        .exclude(pk=user.pk).distinct()[:10])
        if ip_users:
            linked.update({u.pk: u for u in ip_users})
            add('shared_ip', 'medium', 25, 'Same network as other accounts',
                f'{len(ip_users)} other account(s) signed in from the same IP in the last 30 days.', ip_users)

    # several accounts registered on this phone
    fp = DeviceFingerprint.objects.filter(user=user).order_by('-registration_count').first()
    if fp and fp.registration_count > 1:
        add('multi_device', 'medium', 20, 'Several sign-ups on this phone',
            f'This device was used to create {fp.registration_count} accounts.')

    blocked = [u for u in linked.values() if not u.is_active]
    if blocked:
        add('linked_blocked', 'high', 30, 'Linked to a blocked account',
            'An account sharing the UPI or network is blocked.', blocked)

    # money: asking for more than ever earned
    prizes = Winner.objects.filter(user=user).aggregate(t=Sum('prize_amount'))['t'] or Decimal('0')
    referral = ReferralReward.objects.filter(referral__referrer=user).aggregate(t=Sum('amount'))['t'] or Decimal('0')
    converted = Decimal('0')
    gw = GameWallet.objects.filter(user=user).first()
    if gw and gw.converted_coins:
        converted = settings.GAME_RUPEES_PER_BLOCK * gw.converted_coins / settings.GAME_COINS_PER_BLOCK
    # wallet.total_earned is bumped by every credit path (prizes, bonuses, conversions); use the larger figure
    earned = max(prizes + referral + converted, wallet.total_earned if wallet else Decimal('0'))
    paid_before = WithdrawalRequest.objects.filter(user=user, status__in=('paid', 'approved')).exclude(pk=w.pk) \
        .aggregate(t=Sum('amount'))['t'] or Decimal('0')
    if w.amount + paid_before > earned + Decimal('0.01'):
        add('over_earned', 'high', 30, 'More than the account earned',
            f'Withdrawals ₹{w.amount + paid_before:,.0f} vs earnings ₹{earned:,.0f} (prizes, referrals, coins).')

    # referral patterns
    refs = Referral.objects.filter(referrer=user).select_related('referred_user')
    ref_count = refs.count()
    if ref_count >= 3 and earned and referral / earned > Decimal('0.7'):
        add('referral_heavy', 'medium', 15, 'Earnings mostly from referrals',
            f'{ref_count} invited users; {referral / earned * 100:.0f}% of earnings are referral bonuses.')
    if ips and ref_count:
        ring = [r.referred_user for r in refs if LoginEvent.objects.filter(user=r.referred_user, ip__in=ips).exists()][:8]
        if ring:
            add('referral_ring', 'high', 25, 'Invited users share the referrer’s network',
                f'{len(ring)} invited account(s) signed in from this user’s IP.', ring)

    # account age, history, velocity, activity
    age = now - user.date_joined
    if age < timedelta(days=3):
        add('new_account', 'high', 25, 'Brand-new account', f'Joined {max(1, int(age.total_seconds() // 3600))} hours ago.')
    elif age < timedelta(days=14):
        add('new_account', 'medium', 10, 'New account', f'Joined {age.days} days ago.')
    if not WithdrawalRequest.objects.filter(user=user, status='paid').exclude(pk=w.pk).exists():
        add('first_payout', 'info', 10, 'First payout', 'This user has never been paid before.')
    recent = WithdrawalRequest.objects.filter(user=user, created_at__gte=now - timedelta(days=7)).count()
    if recent >= 3:
        add('velocity', 'medium', 15, 'Many requests', f'{recent} withdrawal requests in the last 7 days.')
    week = now - timedelta(days=7)
    active = (PickedNumber.objects.filter(user=user, submitted_at__gte=week).exists()
              or AdWatch.objects.filter(user=user, watched_at__gte=week).exists()
              or GameSession.objects.filter(user=user, started_at__gte=week).exists())
    if not active:
        add('inactive', 'info', 10, 'Not playing lately', 'No picks, ads or games in the last 7 days.')

    score = min(100, sum(s['points'] for s in signals))
    order = {'high': 0, 'medium': 1, 'info': 2}
    signals.sort(key=lambda s: (order[s['level']], -s['points']))
    return {
        'score': score,
        'level': 'high' if score >= HIGH else 'medium' if score >= MEDIUM else 'low',
        'signals': signals,
        'checked_at': now.isoformat(),
    }

