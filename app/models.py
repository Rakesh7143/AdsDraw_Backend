from django.contrib.auth.models import AbstractUser
from django.db import models
import uuid
from django.conf import settings
from django.utils import timezone
from django.core.validators import MinValueValidator, MaxValueValidator
from decimal import ROUND_DOWN, Decimal
import os
from django.db import transaction

from .prize_split import split_prize  # noqa: E402


class CustomUser(AbstractUser):
    """
    Custom user model with all required fields
    """
    # Override these fields from AbstractUser to customize them
    first_name = models.CharField(max_length=30, null=True, blank=True)
    last_name = models.CharField(max_length=30, null=True, blank=True)
    email = models.EmailField(unique=True, null=True, blank=True)
    username = models.CharField(max_length=30, unique=True, null=True, blank=True)
    
    # Additional custom fields
    phone_number = models.CharField(max_length=15, null=True, blank=True)
    profile_pic = models.ImageField(upload_to='profile_pics/', null=True, blank=True)
    referral_id = models.CharField(max_length=50, unique=True, null=True, blank=True)
    varified = models.BooleanField(default=False)
    referral_count = models.IntegerField(default=0)
    referral_bonus = models.DecimalField(max_digits=10, decimal_places=2, default=0.00)
    refferred_by = models.CharField(max_length=50, null=True, blank=True)
    # Optional emails (wins, bonuses, welcome, 'you can withdraw'). Security and payout emails always go out.
    email_updates = models.BooleanField(default=True)

    # Admin bookkeeping. Only the admin in blocked_by may unblock (if that admin is gone, any admin can).
    blocked_by = models.ForeignKey('self', null=True, blank=True, on_delete=models.SET_NULL, related_name='+')
    blocked_at = models.DateTimeField(null=True, blank=True)
    admin_added_by = models.ForeignKey('self', null=True, blank=True, on_delete=models.SET_NULL, related_name='+')

    # Optional: Auto-generate referral_id
    def save(self, *args, **kwargs):
        if not self.referral_id:
            self.referral_id = self._generate_referral_id()
        # email is unique: store NULL instead of '' so many users can have no email
        self.email = (self.email or '').strip().lower() or None
        self.phone_number = (self.phone_number or '').strip() or None
        super().save(*args, **kwargs)

    @classmethod
    def _generate_referral_id(cls):
        while True:
            code = uuid.uuid4().hex[:8].upper()
            if not cls.objects.filter(referral_id=code).exists():
                return code
    
    def __str__(self):
        return self.email if self.email else self.username
    
    class Meta:
        verbose_name = 'User'
        verbose_name_plural = 'Users'


class Wallet(models.Model):
    """
    User wallet for tracking balance and earnings
    """
    user = models.OneToOneField(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='wallet'
    )
    
    available_balance = models.DecimalField(
        max_digits=12,
        decimal_places=2,
        default=Decimal('0.00'),
        help_text="Current available balance"
    )
    
    total_earned = models.DecimalField(
        max_digits=12,
        decimal_places=2,
        default=Decimal('0.00'),
        help_text="Total amount earned"
    )
    
    total_withdrawn = models.DecimalField(
        max_digits=12,
        decimal_places=2,
        default=Decimal('0.00'),
        help_text="Total amount withdrawn"
    )

    upi_id = models.CharField(max_length=100, blank=True, null=True, help_text="UPI ID for withdrawals")

    upi_scanner = models.ImageField(upload_to='upi_scanners/', blank=True, null=True, help_text="UPI QR code image")
    
    updated_at = models.DateTimeField(auto_now=True)
    
    class Meta:
        db_table = 'wallets'
        verbose_name = 'User Wallet'
        verbose_name_plural = 'User Wallets'
    
    def __str__(self):
        return f"Wallet for {self.user.username} - Balance: ₹{self.available_balance}"


class PickedNumber(models.Model):

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='picked_numbers'
    )

    picked_number = models.PositiveIntegerField()

    watch_date = models.DateField(default=timezone.localdate, db_index=True)

    submitted_at = models.DateTimeField(auto_now_add=True)

    is_winner = models.BooleanField(default=False)

    prize_amount = models.DecimalField(
        max_digits=10,
        decimal_places=2,
        default=0
    )

    class Meta:
        db_table = 'picked_numbers'
        ordering = ['-submitted_at']
        indexes = [
            models.Index(fields=['user', 'watch_date'])
        ]

    def __str__(self):
        return f"{self.user.username} - {self.picked_number}"
        
class Result(models.Model):
    STATUS_CHOICES = [
        ('pending', 'Pending'),
        ('announced', 'Announced'),
    ]
    
    date = models.DateField(unique=True)
    # ✅ FIX: Make winning_number nullable
    winning_number = models.IntegerField(null=True, blank=True)
    prize_pool = models.DecimalField(max_digits=10, decimal_places=2, default=Decimal('0.00'))
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default='pending')
    source = models.CharField(max_length=50, default='admin')
    total_winners = models.IntegerField(default=0)
    total_distributed = models.DecimalField(max_digits=12, decimal_places=2, default=0.0)
    # Who published the result and when ('admin' = manual, 'auto' = 5 PM automatic job)
    announced_by = models.CharField(max_length=10, blank=True, default='')
    announced_at = models.DateTimeField(null=True, blank=True)
    
    class Meta:
        ordering = ['-date']
    
    def __str__(self):
        return f"Result for {self.date}"
    
    # def calculate_winners(self):
    #     """
    #     Pay WINNER_SHARE_PERCENT of the prize pool to the real players who picked the winning
    #     number, ranked by who picked it first, using the tiered split in app/prize_split.py
    #     (top 10: 25/20/15/10/8/7/5/2/2/2 %, everyone else shares the rest equally; with 11 or
    #     fewer winners the same ratio covers the whole pool; with more than 50 everyone gets the
    #     same). Credits their wallets. Anyone the pool is too small to pay (a share of 0) is not
    #     recorded as a winner.
    #     Called inside publish_result's transaction.
    #     """
    #     if not self.winning_number:
    #         return
    #     from .security import conf

    #     with transaction.atomic():
    #         # recalculation safety: remove previous rows for this result
    #         Winner.objects.filter(result=self).delete()
    #         FakeWinner.objects.filter(result=self).delete()

    #         picks = list(
    #             PickedNumber.objects.filter(picked_number=self.winning_number, watch_date=self.date)
    #             .select_related('user').order_by('submitted_at', 'pk')
    #         )
    #         # One share per PERSON, not per pick: a user with several picks of the winning
    #         # number (not possible through the app any more, but old data may have it) still
    #         # gets one share, so other winners aren't short-changed.
    #         by_user = {}
    #         for pick in picks:
    #             by_user.setdefault(pick.user_id, []).append(pick)
    #         share = Decimal(conf('WINNER_SHARE_PERCENT')) / Decimal('100')
    #         payout_pool = (Decimal(str(self.prize_pool)) * share).quantize(Decimal('0.01'))
    #         # by_user keeps insertion order = earliest pick first, so index 0 is rank 1
    #         amounts = [a for a in split_prize(payout_pool, len(by_user)) if a > 0]
    #         now = timezone.now()

    #         for rank, (user_picks, amount) in enumerate(zip(by_user.values(), amounts), start=1):
    #             first = user_picks[0]
    #             for pick in user_picks:
    #                 pick.is_winner = True
    #                 pick.prize_amount = amount if pick is first else Decimal('0.00')
    #                 pick.save(update_fields=['is_winner', 'prize_amount'])

    #             wallet, _ = Wallet.objects.select_for_update().get_or_create(user=first.user)
    #             wallet.available_balance += amount
    #             wallet.total_earned += amount
    #             wallet.save()

    #             Winner.objects.create(
    #                 user=first.user, result=self, winning_number=self.winning_number,
    #                 prize_amount=amount, rank=rank, credited=True, credited_at=now,
    #             )

    #         # Existing real-winner totals
    #         self.total_winners = len(amounts)
            
    #         self.total_distributed = sum(
    #             amounts,
    #             Decimal('0.00')
    #         )
            
    #         self.save()
            
    #         # Generate demo users only when genuine winners exist
    #         if len(amounts) > 0:
    #             # imported here, not at the top: demo_winners imports FakeWinner from this file
    #             from .demo_winners import generate_fake_winners
            
    #             fake_count = generate_fake_winners(
    #                 result=self,
    #                 payout_pool=payout_pool
    #             )
            
    #             print(
    #                 f"Generated {fake_count} demo winners "
    #                 f"for result {self.id}"
    #             )
    def calculate_winners(self):

        """
        Combine demo winners first and genuine winners afterward.
    
        Calculate one prize distribution for all winners.
        Only genuine winners receive wallet credits.
        """
    
        if self.winning_number is None:
            return
    
        from .security import conf
        from .fake_winners import generate_fake_winners
    
        with transaction.atomic():
        
            # Remove previous winner records
            Winner.objects.filter(result=self).delete()
            FakeWinner.objects.filter(result=self).delete()
    
            # --------------------------------
            # 1. Fetch genuine winners
            # --------------------------------
    
            picks = list(
                PickedNumber.objects.filter(
                    picked_number=self.winning_number,
                    watch_date=self.date
                )
                .select_related('user')
                .order_by('submitted_at', 'pk')
            )
    
            # One winner per user
            by_user = {}
    
            for pick in picks:
                by_user.setdefault(pick.user_id, []).append(pick)
    
            real_winners = list(by_user.values())
    
            # --------------------------------
            # 2. Generate demo winners FIRST
            # --------------------------------
    
            fake_winners = generate_fake_winners(self)
    
            # --------------------------------
            # 3. Combine both winner lists
            # --------------------------------
    
            combined_winners = []
    
            # Demo winners first
            for fake_winner in fake_winners:
            
                combined_winners.append({
                    'type': 'fake',
                    'data': fake_winner
                })
    
            # Genuine winners afterward
            for user_picks in real_winners:
            
                combined_winners.append({
                    'type': 'real',
                    'data': user_picks
                })
    
            # --------------------------------
            # 4. Calculate ONE prize distribution
            # --------------------------------
    
            share = Decimal(
                conf('WINNER_SHARE_PERCENT')
            ) / Decimal('100')
    
            payout_pool = (
                Decimal(str(self.prize_pool)) * share
            ).quantize(Decimal('0.01'))
    
            amounts = split_prize(
                payout_pool,
                len(combined_winners)
            )
    
            now = timezone.now()
    
            real_distributed = Decimal('0.00')
    
            # --------------------------------
            # 5. Assign prizes according to rank
            # --------------------------------
    
            for rank, (winner, amount) in enumerate(
                zip(combined_winners, amounts),
                start=1
            ):
    
                # ----------------------------
                # DEMO WINNER
                # ----------------------------
    
                if winner['type'] == 'fake':
                
                    fake_winner = winner['data']
    
                    fake_winner.rank = rank
                    fake_winner.prize_amount = amount
    
                    fake_winner.save(
                        update_fields=[
                            'rank',
                            'prize_amount'
                        ]
                    )
    
                # ----------------------------
                # GENUINE WINNER
                # ----------------------------
    
                else:
                
                    user_picks = winner['data']
    
                    first = user_picks[0]
    
                    # Update all matching picks
                    for pick in user_picks:
                    
                        pick.is_winner = True
    
                        pick.prize_amount = (
                            amount if pick is first
                            else Decimal('0.00')
                        )
    
                        pick.save(
                            update_fields=[
                                'is_winner',
                                'prize_amount'
                            ]
                        )
    
                    # Credit genuine user's wallet
                    wallet, _ = Wallet.objects.select_for_update().get_or_create(
                        user=first.user
                    )
    
                    wallet.available_balance += amount
                    wallet.total_earned += amount
    
                    wallet.save()
    
                    # Create genuine winner record
                    Winner.objects.create(
                        user=first.user,
                        result=self,
                        winning_number=self.winning_number,
                        prize_amount=amount,
                        rank=rank,
                        credited=True,
                        credited_at=now,
                    )
    
                    real_distributed += amount
    
            # --------------------------------
            # 6. Update result totals
            # --------------------------------
    
            self.total_winners = len(combined_winners)
    
            # Actual money credited to genuine users only
            self.total_distributed = real_distributed
    
            self.save()

    def save(self, *args, **kwargs):
        super().save(*args, **kwargs)
        

class Referral(models.Model):
    referrer = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='referrals_made'
    )
    
    referred_user = models.OneToOneField(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='referred_account'
    )
    
    registration_bonus = models.DecimalField(
        max_digits=10,
        decimal_places=2,
        default=10
    )
    
    active_days = models.IntegerField(default=0)

    last_active_date = models.DateField(null=True, blank=True)

    registration_reward_paid = models.BooleanField(default=False)

    activity_bonus = models.DecimalField(
        max_digits=10,
        decimal_places=2,
        default=Decimal('40.00')
    )

    activity_reward_paid = models.BooleanField(default=False)

    created_at = models.DateTimeField(auto_now_add=True)
    
    class Meta:
        db_table = 'referrals'
        indexes = [
            models.Index(fields=['referrer']),
            models.Index(fields=['referred_user']),
        ]
    
    def __str__(self):
        return f"{self.referrer.username} -> {self.referred_user.username}"

class ReferralReward(models.Model):

    referral = models.ForeignKey(
        Referral,
        on_delete=models.CASCADE
    )

    amount = models.DecimalField(
        max_digits=10,
        decimal_places=2
    )

    reward_type = models.CharField(
        max_length=20,
        choices=[
            ('signup', 'Signup Bonus'),
            ('activity', '10 Day Activity Bonus'),
            ('first_withdrawal', 'First Withdrawal Bonus'),
        ]
    )

    credited_at = models.DateTimeField(auto_now_add=True)


class Winner(models.Model):

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE
    )

    result = models.ForeignKey(
        Result,
        on_delete=models.CASCADE
    )

    winning_number = models.PositiveIntegerField()

    prize_amount = models.DecimalField(
        max_digits=12,
        decimal_places=2
    )

    # 1 = picked the winning number first. Decides the prize share (see app/prize_split.py).
    rank = models.PositiveSmallIntegerField(null=True, blank=True)

    credited = models.BooleanField(default=False)

    credited_at = models.DateTimeField(
        null=True,
        blank=True
    )

    created_at = models.DateTimeField(
        auto_now_add=True
    )

    class Meta:
        ordering = ['-created_at']


class AdWatch(models.Model):
    """
    Track ad views per user per day
    Limit: 2 ads per day
    """
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='ad_watches'
    )
    
    watch_date = models.DateField(default=timezone.localdate)
    watched_at = models.DateTimeField(auto_now_add=True)
    ad_duration = models.IntegerField(default=60)  # seconds
    ad_url = models.CharField(max_length=500, default="ADSTERRA")
    is_completed = models.BooleanField(default=True)
    # True when Google's server-side verification (AdMob SSV) confirmed this ad was watched
    ssv_verified = models.BooleanField(default=False)
    
    class Meta:
        db_table = 'ad_watches'
        ordering = ['-watched_at']
        indexes = [
            models.Index(fields=['user', 'watch_date']),
        ]
    
    def __str__(self):
        return f"{self.user.username} - {self.watch_date}"


class AdRewardVerification(models.Model):
    """
    One AdMob server-side verification (SSV) callback: Google's signed proof that a user
    finished a rewarded ad. Each transaction is stored once (replays are ignored) and is
    used for at most one reward (`consumed_at`).
    """
    transaction_id = models.CharField(max_length=128, unique=True)
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, null=True, blank=True,
                             related_name='ad_verifications')
    ad_unit = models.CharField(max_length=64, blank=True, default='')
    reward_item = models.CharField(max_length=64, blank=True, default='')
    reward_amount = models.IntegerField(default=0)
    custom_data = models.CharField(max_length=256, blank=True, default='')
    received_at = models.DateTimeField(auto_now_add=True, db_index=True)
    consumed_at = models.DateTimeField(null=True, blank=True)
    ad_watch = models.OneToOneField(AdWatch, on_delete=models.SET_NULL, null=True, blank=True, related_name='verification')

    class Meta:
        db_table = 'ad_reward_verifications'
        ordering = ['-received_at']
        indexes = [models.Index(fields=['user', 'consumed_at', 'received_at'])]

    def __str__(self):
        return f"{self.user_id} · {self.transaction_id}"


class UserStats(models.Model):
    """
    Store user statistics and streaks
    """
    user = models.OneToOneField(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='user_stats'
    )
    
    current_streak = models.IntegerField(default=0)
    longest_streak = models.IntegerField(default=0)
    last_play_date = models.DateField(null=True, blank=True)
    total_plays = models.IntegerField(default=0)
    total_wins = models.IntegerField(default=0)
    
    updated_at = models.DateTimeField(auto_now=True)
    
    class Meta:
        db_table = 'user_stats'
        verbose_name_plural = 'User Stats'
    
    def __str__(self):
        return f"Stats for {self.user.username}"
    
    def update_streak(self):
        """
        Update user streak based on last play date
        """
        today = timezone.localdate()
    
        if self.last_play_date == today:
            return
    
        if self.last_play_date:
            from datetime import timedelta
            yesterday = today - timedelta(days=1)
    
            if self.last_play_date == yesterday:
                self.current_streak += 1
            else:
                self.current_streak = 1
        else:
            self.current_streak = 1
    
        self.last_play_date = today
    
        if self.current_streak > self.longest_streak:
            self.longest_streak = self.current_streak

class WithdrawalRequest(models.Model):
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name='withdrawal_requests')
    amount = models.DecimalField(max_digits=12, decimal_places=2)
    status = models.CharField(max_length=20, choices=[
        ('pending', 'Pending'),
        ('approved', 'Approved'),
        ('paid', 'Paid'),
        ('rejected', 'Rejected'),
    ], default='pending')
    payment_method = models.CharField(max_length=50, blank=True, null=True)
    payment_details = models.TextField(blank=True, null=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    approved_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name='approved_withdrawals')
    approved_at = models.DateTimeField(null=True, blank=True)
    paid_at = models.DateTimeField(null=True, blank=True)
    first_withdrawal_reward_given = models.BooleanField(default=False)

    class Meta:
        ordering = ['-created_at']

    def __str__(self):
        return f"{self.user.username} - ₹{self.amount} - {self.status}"


def payment_proof_path(instance, filename):
    """
    Random, unguessable file name. Uploaded files under /media/ are served without a login,
    so a name like "proof.pdf" or "Screenshot_20260617_222631.jpg" could be guessed by anyone.
    """
    ext = os.path.splitext(filename or '')[1].lower()[:10]
    return f'payment_proofs/{uuid.uuid4().hex}{ext}'


# ✅ NEW MODEL: Payment Proof
class PaymentProof(models.Model):
    withdrawal = models.OneToOneField(
        WithdrawalRequest,
        on_delete=models.CASCADE,
        related_name='payment_proof'
    )
    
    proof_file = models.FileField(
        upload_to=payment_proof_path,
        help_text="Screenshot, receipt, or PDF of payment"
    )
    
    file_type = models.CharField(
        max_length=20,
        choices=[
            ('screenshot', 'Screenshot'),
            ('receipt', 'Receipt'),
            ('pdf', 'PDF'),
            ('other', 'Other'),
        ],
        default='screenshot'
    )
    
    uploaded_at = models.DateTimeField(auto_now_add=True)
    uploaded_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        related_name='payment_proofs_uploaded'
    )
    
    notes = models.TextField(blank=True, null=True)
    
    class Meta:
        ordering = ['-uploaded_at']
    
    def __str__(self):
        return f"Proof for {self.withdrawal.user.username} - ₹{self.withdrawal.amount}"
    
    def get_file_extension(self):
        """Get file extension"""
        return os.path.splitext(self.proof_file.name)[1].lower()
    
class DailySpin(models.Model):
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE
    )

    spin_date = models.DateField(default=timezone.localdate)

    reward = models.CharField(
        max_length=30,
        choices=[
            ('none', 'Better Luck Next Time'),
            ('one_chance', '1 Extra Chance'),
            ('two_chances', '2 Extra Chances'),
        ]
    )

    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        unique_together = ['user', 'spin_date']

class ExtraPickChance(models.Model):
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE
    )

    earned_date = models.DateField()

    total_chances = models.IntegerField(default=0)

    used_chances = models.IntegerField(default=0)

    # NEW
    ads_required = models.IntegerField(default=0)

    ads_watched = models.IntegerField(default=0)

    @property
    def remaining(self):
        return self.total_chances - self.used_chances

    # ── each extra pick unlocks after its own ads ─────────
    # The spin adds `chances * ADS_PER_EXTRA_CHANCE` to ads_required at the time of the spin,
    # so ads per pick is read back from the row (an admin changing the setting later doesn't
    # move the goalposts for a spin already won).
    @property
    def ads_per_pick(self):
        return self.ads_required // self.total_chances if self.total_chances > 0 else 0

    @property
    def unlocked_chances(self):
        """How many extra picks are unlocked so far (used or not)."""
        if self.total_chances <= 0:
            return 0
        per = self.ads_per_pick
        if per <= 0:
            return self.total_chances  # no ads needed
        return min(self.total_chances, self.ads_watched // per)

    @property
    def ready_chances(self):
        """Unlocked extra picks not used yet."""
        return max(0, self.unlocked_chances - self.used_chances)

    @property
    def ads_to_next_unlock(self):
        """Ads still needed for the next locked extra pick (0 if all are unlocked)."""
        unlocked = self.unlocked_chances
        if unlocked >= self.total_chances:
            return 0
        return self.ads_per_pick * (unlocked + 1) - self.ads_watched

OTP_VALIDITY_SECONDS = 600   # 10 minutes
OTP_MAX_ATTEMPTS = 5


class OTPBase(models.Model):
    email = models.EmailField(db_index=True)
    code = models.CharField(max_length=6)
    created_at = models.DateTimeField(auto_now_add=True)
    is_used = models.BooleanField(default=False)
    attempts = models.PositiveSmallIntegerField(default=0)

    class Meta:
        abstract = True

    def is_expired(self):
        return (timezone.now() - self.created_at).total_seconds() >= OTP_VALIDITY_SECONDS

    def is_valid(self):
        return (
            not self.is_used
            and self.attempts < OTP_MAX_ATTEMPTS
            and not self.is_expired()
        )


class OTP(OTPBase):
    """Password reset OTP."""


class RegistrationOTP(OTPBase):
    """Registration OTP. user_data never contains a raw password, only its hash."""
    user_data = models.TextField(help_text="JSON serialized user registration data")


class DeviceFingerprint(models.Model):
    fingerprint = models.CharField(max_length=500, unique=True)
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    last_registered_at = models.DateTimeField(null=True, blank=True)
    registration_count = models.IntegerField(default=1)


class SpinReward(models.Model):
    user = models.OneToOneField(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE
    )

    extra_picks_remaining = models.IntegerField(default=0)

    extra_ads_required = models.IntegerField(default=0)

    extra_ads_watched = models.IntegerField(default=0)

    updated_at = models.DateTimeField(auto_now=True)

    def __str__(self):
        return f"{self.user.username}"

class WinnerAnnouncement(models.Model):
    result = models.ForeignKey(
        Result,
        on_delete=models.CASCADE
    )

    title = models.CharField(
        max_length=200
    )

    message = models.TextField()

    created_at = models.DateTimeField(
        auto_now_add=True
    )

    is_active = models.BooleanField(
        default=True
    )

    def __str__(self):
        return self.title
    
class WinnerAnnouncementSeen(models.Model):
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE
    )

    announcement = models.ForeignKey(
        WinnerAnnouncement,
        on_delete=models.CASCADE
    )

    seen_at = models.DateTimeField(
        auto_now_add=True
    )

    class Meta:
        unique_together = (
            'user',
            'announcement'
        )

    
class FakeWinner(models.Model):

    result = models.ForeignKey(
        Result,
        on_delete=models.CASCADE,
        related_name='fake_winners'
    )

    # Existing fields
    name = models.CharField(max_length=100)

    prize_amount = models.DecimalField(
        max_digits=12,
        decimal_places=2
    )

    rank = models.IntegerField()

    # Generated user details
    demo_user_id = models.PositiveBigIntegerField(null=True, blank=True)
    demo_pick_id = models.PositiveBigIntegerField(null=True, blank=True)

    first_name = models.CharField(max_length=100, blank=True, default='')
    last_name = models.CharField(max_length=100, blank=True, default='')
    username = models.CharField(max_length=150, blank=True, default='')
    email = models.EmailField(blank=True, default='')
    phone_number = models.CharField(max_length=20, blank=True, default='')

    picked_number = models.PositiveIntegerField(null=True, blank=True)

    submitted_at = models.DateTimeField(null=True, blank=True)

    is_winner = models.BooleanField(default=True)
    is_demo = models.BooleanField(default=True)

    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['rank']

    def __str__(self):
        return f"{self.rank}. {self.name}"


class LoginEvent(models.Model):
    """One row per successful sign-in (powers 'Login activity' for users)."""
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name='login_events')
    method = models.CharField(max_length=20, default='password')  # password / google
    ip = models.GenericIPAddressField(null=True, blank=True)
    device = models.CharField(max_length=200, blank=True, default='')
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ['-created_at']


class AdminAuditLog(models.Model):
    """Immutable record of every admin action."""
    admin = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, related_name='admin_actions')
    admin_username = models.CharField(max_length=150, blank=True, default='')
    action = models.CharField(max_length=60, db_index=True)
    target_type = models.CharField(max_length=40, blank=True, default='')
    target_id = models.CharField(max_length=60, blank=True, default='')
    summary = models.CharField(max_length=300, blank=True, default='')
    details = models.JSONField(default=dict, blank=True)
    ip = models.GenericIPAddressField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ['-created_at']


class AppSetting(models.Model):
    """Admin-editable runtime settings (overrides for values in settings.py)."""
    key = models.CharField(max_length=60, unique=True)
    value = models.JSONField(null=True, blank=True)
    updated_at = models.DateTimeField(auto_now=True)
    updated_by = models.CharField(max_length=150, blank=True, default='')


class AppVisit(models.Model):
    """
    One row per user per local day they opened the app. Powers the admin
    'Live users' view: who is active right now and daily visitors.
    The app pings on open/resume and every minute while it is in the foreground.
    """
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name='app_visits')
    date = models.DateField(default=timezone.localdate, db_index=True)
    first_seen = models.DateTimeField(default=timezone.now)
    last_seen = models.DateTimeField(default=timezone.now, db_index=True)
    left_at = models.DateTimeField(null=True, blank=True)  # set when the app goes to background
    opens = models.PositiveIntegerField(default=0)  # app launches / returns from background that day
    device = models.CharField(max_length=200, blank=True, default='')

    class Meta:
        ordering = ['-date', '-last_seen']
        constraints = [models.UniqueConstraint(fields=['user', 'date'], name='unique_app_visit_per_day')]

    def __str__(self):
        return f'{self.user} @ {self.date}'


# ── Mini games & coins ───────────────────────────────────
class GameWallet(models.Model):
    """Coin balance from mini games. 1000 coins convert to Rs 10 in the money wallet."""
    user = models.OneToOneField(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name='game_wallet')
    coins = models.PositiveIntegerField(default=0)
    lifetime_coins = models.PositiveIntegerField(default=0)
    converted_coins = models.PositiveIntegerField(default=0)
    # "Clear my history": the player's own history screen only shows plays after this moment.
    # Nothing is deleted, so coins, daily limits, scores/stages and the admin reports are unaffected.
    history_cleared_at = models.DateTimeField(null=True, blank=True)
    updated_at = models.DateTimeField(auto_now=True)


class GameProgress(models.Model):
    """Per-user, per-game scores and stage (what "Continue" resumes from)."""
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name='game_progress')
    game = models.CharField(max_length=40)
    best_score = models.PositiveIntegerField(default=0)
    last_score = models.PositiveIntegerField(default=0)
    stage = models.PositiveIntegerField(default=1)
    best_stage = models.PositiveIntegerField(default=1)
    plays = models.PositiveIntegerField(default=0)
    total_seconds = models.PositiveIntegerField(default=0)
    coins_earned = models.PositiveIntegerField(default=0)
    last_played = models.DateTimeField(null=True, blank=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=['user', 'game'], name='unique_game_progress')]


class GameSession(models.Model):
    """One play. Created by the server at start (with the coin plan) and closed once at finish."""
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name='game_sessions')
    game = models.CharField(max_length=40)
    stage = models.PositiveIntegerField(default=1)
    status = models.CharField(max_length=12, default='open', db_index=True)  # open / finished / abandoned
    plan = models.JSONField(default=list, blank=True)  # coin tokens the server allowed for this play
    started_at = models.DateTimeField(default=timezone.now, db_index=True)
    finished_at = models.DateTimeField(null=True, blank=True)
    play_date = models.DateField(default=timezone.localdate, db_index=True)
    duration = models.PositiveIntegerField(default=0)  # seconds, server-capped
    score = models.PositiveIntegerField(default=0)
    goal_met = models.BooleanField(default=False)
    coins_awarded = models.PositiveIntegerField(default=0)

    class Meta:
        ordering = ['-started_at']


class CoinLedger(models.Model):
    """Every coin movement: pickups, goal rewards, play-time bonus, conversions (negative)."""
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name='coin_ledger')
    amount = models.IntegerField()
    kind = models.CharField(max_length=12)  # pickup / goal / playtime / convert
    game = models.CharField(max_length=40, blank=True, default='')
    session = models.ForeignKey(GameSession, on_delete=models.SET_NULL, null=True, blank=True)
    note = models.CharField(max_length=120, blank=True, default='')
    date = models.DateField(default=timezone.localdate, db_index=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-created_at']


class DashboardEvent(models.Model):
    """Admin-made promo/event shown as an animated banner on the user dashboard between start_at and end_at."""
    title = models.CharField(max_length=80)
    subtitle = models.CharField(max_length=160, blank=True, default='')
    image = models.ImageField(upload_to='events/', null=True, blank=True)
    theme = models.CharField(max_length=20, default='aurora')    # colour preset, see app/events.py THEMES
    effect = models.CharField(max_length=20, default='sparkles')  # background animation, see EFFECTS
    cta_label = models.CharField(max_length=30, blank=True, default='')
    cta_target = models.CharField(max_length=30, blank=True, default='')  # in-app screen, see TARGETS
    start_at = models.DateTimeField(db_index=True)
    end_at = models.DateTimeField(db_index=True)
    is_active = models.BooleanField(default=True)
    priority = models.IntegerField(default=0)  # higher shows first
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name='+')
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['-priority', 'start_at']

    def __str__(self):
        return self.title


class RetentionRun(models.Model):
    """One clean-up pass of old history (automatic daily or started by an admin)."""
    trigger = models.CharField(max_length=10, default='auto')  # auto / manual
    started_by = models.CharField(max_length=150, blank=True, default='')
    days = models.PositiveIntegerField(default=30)
    started_at = models.DateTimeField(auto_now_add=True, db_index=True)
    finished_at = models.DateTimeField(null=True, blank=True)
    status = models.CharField(max_length=10, default='running')  # running / done / failed
    deleted = models.JSONField(default=dict, blank=True)
    error = models.CharField(max_length=300, blank=True, default='')

    class Meta:
        ordering = ['-started_at']


class Notification(models.Model):
    """
    In-app notification. user=None means "everyone" (one row for a broadcast); segment sends
    fan out to one row per user. Rows of one admin send share `batch`.
    """
    batch = models.UUIDField(default=uuid.uuid4, db_index=True)
    user = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.CASCADE, related_name='notifications')
    kind = models.CharField(max_length=20, default='admin')  # admin / result / win / payout / event / system
    title = models.CharField(max_length=100)
    body = models.CharField(max_length=500, blank=True, default='')
    target = models.CharField(max_length=30, blank=True, default='')  # in-app screen to open
    audience = models.CharField(max_length=30, blank=True, default='')
    recipients = models.PositiveIntegerField(default=1)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name='+')
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ['-created_at']


class NotificationRead(models.Model):
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name='+')
    notification = models.ForeignKey(Notification, on_delete=models.CASCADE, related_name='reads')
    read_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=['user', 'notification'], name='unique_notification_read')]


class UserLocation(models.Model):
    """
    Where a user is, roughly, for the admin profile view (fraud checks, regional insight).
    Two sources, kept separately:
      ip_*  - looked up from the IP address at sign-in / app open (GeoLite2, no permission needed)
      gps_* - the phone's own city/state/country, sent only if the user allowed location access
    Only place names are stored, never coordinates.
    """
    user = models.OneToOneField(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name='location')
    ip = models.GenericIPAddressField(null=True, blank=True)
    ip_city = models.CharField(max_length=100, blank=True, default='')
    ip_region = models.CharField(max_length=100, blank=True, default='')
    ip_country = models.CharField(max_length=100, blank=True, default='')
    ip_country_code = models.CharField(max_length=2, blank=True, default='')
    ip_updated_at = models.DateTimeField(null=True, blank=True)
    gps_city = models.CharField(max_length=100, blank=True, default='')
    gps_region = models.CharField(max_length=100, blank=True, default='')
    gps_country = models.CharField(max_length=100, blank=True, default='')
    gps_country_code = models.CharField(max_length=2, blank=True, default='')
    gps_updated_at = models.DateTimeField(null=True, blank=True)

    def __str__(self):
        return f'{self.user_id}: {self.gps_city or self.ip_city or "?"}'


class EmailOutbox(models.Model):
    """An email waiting to be sent or retried (app/mail_outbox.py). Deleted once it is sent."""
    to = models.JSONField()  # list of addresses
    subject = models.CharField(max_length=300)
    text = models.TextField()
    html = models.TextField()
    attachments = models.JSONField(default=list, blank=True)  # [[file name, path in media storage]]
    status = models.CharField(max_length=10, default='pending', choices=[('pending', 'Pending'), ('failed', 'Failed')])
    attempts = models.PositiveSmallIntegerField(default=0)
    next_attempt_at = models.DateTimeField(default=timezone.now)
    last_error = models.CharField(max_length=300, blank=True, default='')
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-created_at']
        verbose_name = 'unsent email'
        indexes = [models.Index(fields=['status', 'next_attempt_at'], name='email_outbox_due')]

    def __str__(self):
        return f'{self.subject} ({self.status})'
