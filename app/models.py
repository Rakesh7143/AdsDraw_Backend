from django.contrib.auth.models import AbstractUser
from django.db import models
import uuid
from django.conf import settings
from django.utils import timezone
from django.core.validators import MinValueValidator, MaxValueValidator
from decimal import Decimal
import os
from django.db import transaction
from faker import Faker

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
    
    class Meta:
        ordering = ['-date']
    
    def __str__(self):
        return f"Result for {self.date}"
    
    def calculate_winners(self):
        if not self.winning_number:
            return

        fake = Faker('en_IN')
        weights = [25, 20, 15, 10, 8, 7, 6, 5, 2, 2]

        with transaction.atomic():
            # Clear old winners in case this is a recalculation
            Winner.objects.filter(result=self).delete()
            FakeWinner.objects.filter(result=self).delete()

            picks = PickedNumber.objects.filter(
                picked_number=self.winning_number,
                watch_date=self.date
            ).select_related('user')

            real_count = picks.count()

            if real_count <= 5:
                REAL_PERCENT = Decimal('10')
            elif real_count <= 10:
                REAL_PERCENT = Decimal('15')
            elif real_count <= 20:
                REAL_PERCENT = Decimal('20')
            else:
                REAL_PERCENT = Decimal('25')

            FAKE_PERCENT = Decimal('100') - REAL_PERCENT
            total_pool = Decimal(str(self.prize_pool))

            real_pool = (total_pool * REAL_PERCENT / Decimal('100')).quantize(Decimal('0.01'))
            fake_pool = (total_pool * FAKE_PERCENT / Decimal('100')).quantize(Decimal('0.01'))

            self.total_winners = real_count
            prize_per_real_user = Decimal('0.00')

            if real_count > 0:
                prize_per_real_user = (real_pool / real_count).quantize(Decimal('0.01'))

                for pick in picks:
                    pick.is_winner = True
                    pick.prize_amount = prize_per_real_user
                    pick.save()

                    wallet, _ = Wallet.objects.get_or_create(user=pick.user)
                    wallet.available_balance += prize_per_real_user
                    wallet.total_earned += prize_per_real_user
                    wallet.save()

                    Winner.objects.create(
                        user=pick.user,
                        result=self,
                        winning_number=self.winning_number,
                        prize_amount=prize_per_real_user,
                        credited=True,
                        credited_at=timezone.now()
                    )

            # Fake winners — always generated, every single day
            total_weight = sum(weights)
            for index, weight in enumerate(weights, start=1):
                prize = (fake_pool * Decimal(weight) / Decimal(total_weight)).quantize(Decimal('0.01'))
                FakeWinner.objects.create(
                    result=self,
                    name=fake.name(),
                    prize_amount=prize,
                    rank=index
                )

            # Only count what was actually paid to real wallets
            if real_count > 0:
                self.total_distributed = prize_per_real_user * real_count
            else:
                self.total_distributed = Decimal('0.00')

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
    
    class Meta:
        db_table = 'ad_watches'
        ordering = ['-watched_at']
        indexes = [
            models.Index(fields=['user', 'watch_date']),
        ]
    
    def __str__(self):
        return f"{self.user.username} - {self.watch_date}"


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


# ✅ NEW MODEL: Payment Proof
class PaymentProof(models.Model):
    withdrawal = models.OneToOneField(
        WithdrawalRequest,
        on_delete=models.CASCADE,
        related_name='payment_proof'
    )
    
    proof_file = models.FileField(
        upload_to='payment_proofs/',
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

    name = models.CharField(max_length=100)

    prize_amount = models.DecimalField(
        max_digits=12,
        decimal_places=2
    )

    rank = models.IntegerField()

    created_at = models.DateTimeField(
        auto_now_add=True
    )

    class Meta:
        ordering = ['rank']

    def __str__(self):
        return f"{self.rank}. {self.name}"

