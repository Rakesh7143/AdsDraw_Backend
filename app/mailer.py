"""
Every Roz Pick email to users and admins (plain text + branded HTML). Other modules must send
through this one, not through django.core.mail directly.

* send(): never raises and never slows a request: with EMAIL_ASYNC (default on) the mail goes out in a
  background thread after the database transaction commits, so a rolled-back action sends nothing.
  Failed mails are retried for about a day and a half (app/mail_outbox.py).
* send_now(): sends during the request and raises on failure. Only for mails where the caller must
  report the real outcome to the person waiting (support message, admin reset link).
* `optional=True` mails (wins, bonuses, welcome, "you can withdraw") respect the user's
  Settings › Email updates switch. Security and money mails always go out.

Event -> function
  sign-up (OTP / Google)           welcome
  password changed / reset         password_changed
  "sign out all devices"           signed_out_everywhere
  login from a new device          new_device_login
  UPI details changed              upi_changed
  withdrawal requested             withdrawal_requested (+ admins: withdrawal_requested_admin)
  withdrawal approved              withdrawal_approved
  withdrawal paid (proof attached) withdrawal_paid
  withdrawal rejected              withdrawal_rejected
  account deleted                  account_deleted
  draw won                         prize_won
  referral bonus credited          referral_bonus
  wallet reached the minimum       withdrawal_ready
  blocked / unblocked by an admin  account_blocked / account_unblocked
  draw published                   admin_draw_summary (admins)

Sent right away, so a failure can be shown
  one-time codes                   send_code
  reset link made by an admin      password_reset_link
  support form                     support_message (support inbox)
"""
import logging
import os
from datetime import datetime

from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.mail import send_mail
from django.template.loader import render_to_string
from django.utils import timezone

from . import mail_outbox

logger = logging.getLogger(__name__)

TONES = {
    'success': ('#E6F8F0', '#1A8F63'),
    'primary': ('#EEF0FD', '#5E72E4'),
    'gold': ('#FFF6E0', '#9C6B00'),
    'danger': ('#FDE8EC', '#C81E45'),
}


def _inr(amount):
    return f'₹{float(amount or 0):,.2f}'.replace('.00', '')


def _cfg(key, default=''):
    try:
        from .security import conf
        return conf(key)
    except Exception:
        return default


def _name(user):
    return (user.first_name or '').strip() or user.username or 'there'


def _now():
    return timezone.localtime().strftime('%d %b %Y, %I:%M %p')


def _recipients(to):
    recipients = [to] if isinstance(to, str) else (to or [])
    return [r for r in recipients if r and '@' in r]


def _compose(subject, heading, lines, *, name='there', icon='', highlight=None, highlight_label='',
             tone='primary', rows=None, warning='', cta='', link='', link_label='', optional=False, preheader=''):
    """Returns (subject, plain text, html)."""
    support = _cfg('SUPPORT_EMAIL_PUBLIC', '') or 'support@adsdraw.in'
    bg, fg = TONES.get(tone, TONES['primary'])
    html = render_to_string('emails/base.html', {
        'subject': subject, 'heading': heading, 'lines': lines, 'name': name, 'icon': icon,
        'highlight': highlight, 'highlight_label': highlight_label, 'highlight_bg': bg, 'highlight_fg': fg,
        'rows': rows or [], 'warning': warning, 'cta_text': cta, 'link': link, 'link_label': link_label,
        'optional': optional, 'support': support,
        'year': datetime.now().year, 'preheader': preheader or (lines[0] if lines else heading),
    })
    text_parts = [f'Hi {name},', '', *lines]
    if highlight:
        text_parts += ['', f'{highlight_label}: {highlight}']
    text_parts += [f'{label}: {value}' for label, value in (rows or [])]
    if link:
        text_parts += ['', f'{link_label}:', link]
    if warning:
        text_parts += ['', warning]
    if cta:
        text_parts += ['', f'Next: {cta}']
    text_parts += ['', '— The Roz Pick team', f'Support: {support}']
    return f'{subject} · Roz Pick', '\n'.join(text_parts), html


def send(to, subject, heading, lines, *, optional=False, user=None, attachments=(), **content):
    """Queue one email. `to` is an address or a list; `content` goes to _compose().
    `attachments` is [(file name, path in media storage)].
    Returns True if it was queued (delivery problems are retried and logged)."""
    try:
        if user is not None:
            if optional and not getattr(user, 'email_updates', True):
                return False
            if not user.is_active and optional:
                return False
        recipients = _recipients(to)
        if not recipients:
            return False
        mail_outbox.enqueue(recipients, *_compose(subject, heading, lines, optional=optional, **content), attachments)
        return True
    except Exception:
        logger.exception('Could not prepare email "%s"', subject)
        return False


def send_now(to, subject, heading, lines, **content):
    """Send one email before returning. Raises if it fails, so the caller can report it."""
    recipients = _recipients(to)
    if not recipients:
        raise ValueError(f'No valid recipient for email "{subject}"')
    mail_outbox.transmit(recipients, *_compose(subject, heading, lines, **content))


def send_code(email, purpose, code, minutes=10):
    """One-time code email (sign-up / password reset). Sent right away; raises if it fails,
    so the caller can tell the user to try again."""
    if purpose == 'reset':
        subject, heading = 'Your password reset code', 'Reset your password'
        lines = ['Use this code in the app to set a new password. If you didn’t ask for it, you can ignore this email.']
    else:
        subject, heading = 'Your verification code', 'Verify your email'
        lines = ['Use this code in the app to finish creating your Roz Pick account.']
    support = _cfg('SUPPORT_EMAIL_PUBLIC', '') or 'support@adsdraw.in'
    bg, fg = TONES['primary']
    html = render_to_string('emails/base.html', {
        'subject': subject, 'heading': heading, 'lines': lines, 'name': 'there', 'icon': '🔑',
        'highlight': code, 'highlight_label': f'Valid for {minutes} minutes', 'highlight_bg': bg, 'highlight_fg': fg,
        'warning': 'Never share this code with anyone. Roz Pick staff will never ask for it.',
        'support': support, 'year': datetime.now().year, 'preheader': f'Your code is {code}',
    })
    text = '\n'.join([f'Your Roz Pick code is: {code}', f'Valid for {minutes} minutes.', '', lines[0],
                      'Never share this code with anyone.', '', '— The Roz Pick team'])
    send_mail(f'{subject}: {code} · Roz Pick', text, settings.DEFAULT_FROM_EMAIL, [email], html_message=html)


def admin_emails():
    """Where admin alerts go: SUPPORT_EMAILS, or every active admin's email."""
    if getattr(settings, 'SUPPORT_EMAILS', None):
        return list(settings.SUPPORT_EMAILS)
    User = get_user_model()
    return list(User.objects.filter(is_superuser=True, is_active=True).exclude(email__isnull=True)
                .exclude(email='').values_list('email', flat=True))


# ── account & security (always sent) ─────────────────────
def welcome(user):
    return send(user.email, 'Welcome to Roz Pick', 'Welcome to Roz Pick! 🎉', [
        'Your account is ready. Every day you can watch a couple of short ads, pick a lucky number '
        f'from 1 to 99 and win a share of the daily prize pool.',
        'Invite friends with your referral code to earn bonus money when they join and play.',
    ], name=_name(user), icon='🎯', rows=[('Username', f'@{user.username}'), ('Referral code', user.referral_id or '—')],
        cta='Open the app and pick today’s number.', optional=True, user=user)


def password_changed(user, request=None, how='changed', signed_out=True):
    from .security import _device, client_ip
    rows = [('When', _now())]
    if request is not None:
        rows += [('Device', _device(request) or 'Unknown'), ('IP address', client_ip(request) or '—')]
    verb = 'reset with a code sent to this email' if how == 'reset' else 'changed'
    return send(user.email, 'Your password was changed', 'Your password was changed 🔐', [
        f'The password for your Roz Pick account @{user.username} was just {verb}.'
        + (' For your safety, other devices were signed out.' if signed_out else ''),
    ], name=_name(user), rows=rows,
        warning='Wasn’t you? Reset your password right away with “Forgot password” and contact support.',
        user=user)


def signed_out_everywhere(user, request=None):
    from .security import _device, client_ip
    rows = [('When', _now())]
    if request is not None:
        rows += [('Requested from', _device(request) or 'Unknown'), ('IP address', client_ip(request) or '—')]
    return send(user.email, 'You signed out of all other devices', 'Signed out of other devices', [
        'Every other phone signed in to your account has been signed out. Only the device that asked for this stays signed in.',
    ], name=_name(user), icon='📱', rows=rows,
        warning='Didn’t do this? Change your password now in Settings › Change password.', user=user)


def new_device_login(user, device, ip, method='password'):
    return send(user.email, 'New sign-in to your account', 'New sign-in on another device', [
        f'Your Roz Pick account @{user.username} was just signed in on a device we haven’t seen before.',
    ], name=_name(user), icon='🔔', rows=[
        ('Device', device or 'Unknown'), ('IP address', ip or '—'),
        ('Method', 'Google' if method == 'google' else 'Password'), ('When', _now()),
    ], warning='Wasn’t you? Open the app › Settings › Sign out other devices, then change your password.', user=user)


def upi_changed(user, upi_id, request=None):
    from .security import _device, client_ip
    rows = [('New UPI ID', upi_id), ('When', _now())]
    if request is not None:
        rows += [('Device', _device(request) or 'Unknown'), ('IP address', client_ip(request) or '—')]
    return send(user.email, 'Your UPI details were changed', 'Your payout details were changed', [
        'The UPI details on your Roz Pick account were just changed. Future withdrawals will be sent there.',
    ], name=_name(user), icon='🔔', rows=rows,
        warning='Wasn’t you? Change your password now, sign out other devices, and contact support.', user=user)


def account_deleted(email, name, balance):
    warning = (f'Your wallet still had {_inr(balance)}. Deleted accounts cannot withdraw. '
               'If this was a mistake, contact support within 7 days.') if balance and balance > 0 else ''
    return send(email, 'Your account has been deleted', 'Your account has been deleted', [
        'Your Roz Pick account and personal details have been removed, and you have been signed out everywhere.',
        'Payment records are kept without your personal details, as the law requires.',
    ], name=name or 'there', warning=warning)


def account_blocked(user):
    return send(user.email, 'Your account has been blocked', 'Your account has been blocked', [
        'An admin has blocked your Roz Pick account, so you can no longer sign in, pick numbers or withdraw.',
        'If you think this is a mistake, reply to support with your username and we will review it.',
    ], name=_name(user), icon='⛔', rows=[('Username', f'@{user.username}'), ('When', _now())], user=user)


def account_unblocked(user):
    return send(user.email, 'Your account is active again', 'Welcome back — your account is active', [
        'Your Roz Pick account has been unblocked. You can sign in and play again.',
    ], name=_name(user), icon='✅', cta='Sign in and pick today’s number.', user=user)


def password_reset_link(user, link, hours):
    """Reset link made by an admin. Sent right away; raises if it fails."""
    send_now(user.email, 'Reset your password', 'Set a new password', [
        f'Use this link to set a new password for your Roz Pick account @{user.username}. '
        f'It works once and is valid for {hours} hours.',
    ], name=_name(user), icon='🔑', link=link, link_label='Set a new password',
        warning='If you did not ask for this, you can ignore this email. Never share this link with anyone.')


# ── money ────────────────────────────────────────────────
def _sla():
    return _cfg('PAYOUT_SLA_HOURS', 24)


def withdrawal_requested(w):
    u = w.user
    return send(u.email, f'Withdrawal request received – {_inr(w.amount)}', 'We got your withdrawal request', [
        f'We will check it and send the money to your UPI ID within {_sla()} hours. '
        'You’ll get another email when it is approved and when it is paid.',
    ], name=_name(u), icon='🧾', highlight=_inr(w.amount), highlight_label='Amount requested', tone='primary',
        rows=[('Request ID', f'#{w.id}'), ('UPI ID', w.payment_details or '—'), ('Requested', _now())], user=u)


def withdrawal_requested_admin(w):
    u = w.user
    return send(admin_emails(), f'New withdrawal: {_inr(w.amount)} from @{u.username}', 'New withdrawal request', [
        f'@{u.username} asked to withdraw {_inr(w.amount)}. Review it in Admin › Payouts.',
    ], name='admin', icon='💸', rows=[
        ('Request ID', f'#{w.id}'), ('User', f'{_name(u)} (@{u.username})'), ('Amount', _inr(w.amount)),
        ('UPI ID', w.payment_details or '—'), ('Requested', _now()),
    ], cta=f'Pay within {_sla()} hours to keep the payout promise.')


def withdrawal_approved(w):
    u = w.user
    return send(u.email, f'Withdrawal approved – {_inr(w.amount)}', 'Your withdrawal is approved ✅', [
        f'Good news! Your withdrawal is approved and the money is on its way to your UPI ID. '
        'You’ll get one more email with the payment proof once it is sent.',
    ], name=_name(u), highlight=_inr(w.amount), highlight_label='Approved amount', tone='success',
        rows=[('Request ID', f'#{w.id}'), ('UPI ID', w.payment_details or '—')], user=u)


def _proof_attachment(w, proof):
    """[(file name, path in media storage)] for the payment proof, or [] if it is missing (the mail still goes out)."""
    if not proof or not proof.proof_file:
        return []
    path = proof.proof_file.name
    try:
        if proof.proof_file.storage.exists(path):
            return [(f'payment-proof-{w.id}{os.path.splitext(path)[1]}', path)]
        logger.error('The payment proof of withdrawal %s is missing: %s', w.id, path)
    except Exception:
        logger.exception('Could not read the payment proof of withdrawal %s', w.id)
    return []


def withdrawal_paid(w, proof=None):
    u = w.user
    attachments = _proof_attachment(w, proof)
    paid_at = timezone.localtime(w.paid_at).strftime('%d %b %Y, %I:%M %p') if w.paid_at else _now()
    return send(u.email, f'Withdrawal paid – {_inr(w.amount)}', 'Your money has been sent 💸', [
        'Your withdrawal has been paid to your UPI ID. Please check your UPI app or bank account.',
        'The payment proof is attached to this email. You can also see it in the app under Payout history.' if attachments
        else 'You can see the payment proof in the app under Payout history.',
    ], name=_name(u), highlight=_inr(w.amount), highlight_label='Amount paid', tone='success',
        rows=[('Request ID', f'#{w.id}'), ('UPI ID', w.payment_details or '—'), ('Paid', paid_at)],
        cta=f'If the money has not arrived after some time, contact support with request ID #{w.id}.',
        user=u, attachments=attachments)


def withdrawal_rejected(w, reason=''):
    u = w.user
    return send(u.email, f'Withdrawal not approved – {_inr(w.amount)}', 'Your withdrawal was not approved', [
        f'We could not approve your withdrawal request of {_inr(w.amount)}. '
        'Any deducted amount is back in your wallet.',
    ], name=_name(u), icon='❌', rows=[('Request ID', f'#{w.id}'), ('Amount', _inr(w.amount))],
        warning=f'Reason: {reason}' if reason else '',
        cta=f'If you think this is a mistake, contact support with request ID #{w.id}.', user=u)


def prize_won(user, amount, number, day):
    return send(user.email, f'You won {_inr(amount)}! 🏆', 'Congratulations — you won! 🏆', [
        f'Your pick #{number} was the lucky number for {day:%d %b %Y}. The prize is already in your wallet.',
    ], name=_name(user), icon='🎉', highlight=_inr(amount), highlight_label='Your prize', tone='gold',
        cta='Open Wallet to withdraw, or keep playing to grow your balance.', optional=True, user=user)


REFERRAL_TEXT = {
    'signup': 'joined Roz Pick with your referral code',
    'activity': 'stayed active and played on enough days',
    'first_withdrawal': 'made their first withdrawal',
}


def referral_bonus(referrer, amount, kind, friend):
    friend_name = f'@{friend.username}' if friend else 'Your friend'
    return send(referrer.email, f'Referral bonus: +{_inr(amount)}', 'You earned a referral bonus 🤝', [
        f'{friend_name} {REFERRAL_TEXT.get(kind, "helped you earn a bonus")}, so we added a bonus to your wallet.',
    ], name=_name(referrer), highlight=f'+{_inr(amount)}', highlight_label='Referral bonus', tone='success',
        cta='Invite more friends from the Referral screen.', optional=True, user=referrer)


def withdrawal_ready(user, balance, minimum):
    return send(user.email, 'You can withdraw now 💰', 'Your wallet is ready to withdraw', [
        f'Your balance has reached the {_inr(minimum)} minimum, so you can now withdraw it to your UPI ID.',
    ], name=_name(user), highlight=_inr(balance), highlight_label='Wallet balance', tone='success',
        cta='Open Wallet › Withdraw.', optional=True, user=user)


def maybe_withdrawal_ready(user, before, after):
    """Send withdrawal_ready once, when a balance crosses the minimum withdrawal."""
    try:
        from decimal import Decimal
        minimum = Decimal(str(_cfg('MIN_WITHDRAWAL_AMOUNT', 0) or 0))
        if minimum > 0 and before < minimum <= after:
            withdrawal_ready(user, after, minimum)
    except Exception:
        logger.exception('withdrawal_ready check failed')


# ── admins ───────────────────────────────────────────────
def admin_draw_summary(result, day, pending_count, pending_amount):
    return send(admin_emails(), f'Draw {day:%d %b}: #{result.winning_number}, {result.total_winners} winner(s)',
                f'Today’s draw: #{result.winning_number}', [
        f'The result for {day:%d %b %Y} is published ({"automatic draw" if result.announced_by == "auto" else "set by an admin"}).',
    ], name='admin', icon='🎲', rows=[
        ('Winning number', f'#{result.winning_number}'), ('Real winners', result.total_winners),
        ('Prize pool', _inr(result.prize_pool)), ('Paid to winners', _inr(result.total_distributed)),
        ('Withdrawals waiting', f'{pending_count} ({_inr(pending_amount)})'),
    ], cta='Check Admin › Daily results and Payouts.')


def support_message(user, reply_email, message):
    """Support form -> support inbox. Sent right away; raises if it fails."""
    send_now(settings.SUPPORT_EMAILS, f'Support request from @{user.username}', 'New support request',
             message.splitlines(), name='support team', icon='💬', preheader=message[:120], rows=[
        ('User', f'@{user.username} (ID: {user.id})'), ('Name', user.get_full_name() or 'N/A'),
        ('Reply to', reply_email or 'N/A'), ('Sent', _now()),
    ])
