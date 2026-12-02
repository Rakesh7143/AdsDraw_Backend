from rest_framework import serializers
from django.contrib.auth import authenticate, get_user_model
from django.contrib.auth.signals import user_login_failed
from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError as DjangoValidationError
from django.db import transaction
from .models import *

import io
import re
import os
import uuid as _uuid

from django.core.files.base import ContentFile
from PIL import Image, ImageOps

PROFILE_PIC_MAX_BYTES = 5 * 1024 * 1024   # upload limit
PROFILE_PIC_SIZE = 512                     # stored as max 512x512 JPEG
IMAGE_MAX_PIXELS = 50_000_000              # a tiny file can unpack to a huge picture; refuse before decoding it
USERNAME_PATTERN = re.compile(r'[\w.@+-]+')
PROFILE_PIC_EXTENSIONS = {'.jpg', '.jpeg', '.png', '.webp', '.heic', '.heif'}

User = get_user_model()


class RegisterSerializer(serializers.ModelSerializer):
    password = serializers.CharField(write_only=True, min_length=6)
    password_confirm = serializers.CharField(write_only=True, min_length=6)

    referral_code = serializers.CharField(
        required=False,
        allow_blank=True
    )

    
    class Meta:
        model = User
        fields = [
            'first_name',
            'last_name',
            'username',
            'email',
            'phone_number',
            'profile_pic',
            'referral_code',
            'password',
            'password_confirm'
        ]
        extra_kwargs = {
            'username': {'required': True},
            'email': {'required': False},
            'phone_number': {'required': False},
            'first_name': {'required': False},
            'last_name': {'required': False},
            'profile_pic': {'required': False},
        }

    def validate_username(self, value):
        value = (value or '').strip()
        if len(value) < 3:
            raise serializers.ValidationError("Username must be at least 3 characters.")
        if not USERNAME_PATTERN.fullmatch(value):
            raise serializers.ValidationError("Use only letters, numbers and . _ @ + -")
        return value

    def validate_first_name(self, value):
        return ' '.join((value or '').split())

    def validate_last_name(self, value):
        return ' '.join((value or '').split())

    def validate(self, data):

        if data['password'] != data['password_confirm']:
            raise serializers.ValidationError({
                "password": "Passwords do not match."
            })

        try:
            validate_password(data['password'])
        except DjangoValidationError as exc:
            raise serializers.ValidationError({"password": list(exc.messages)})

        # Normalise optional unique fields: store NULL, never '' (email is unique)
        data['email'] = (data.get('email') or '').strip().lower() or None

        if User.objects.filter(
            username__iexact=data['username']
        ).exists():
            raise serializers.ValidationError({
                "username": "Username already exists."
            })

        if data.get('email'):
            if User.objects.filter(
                email__iexact=data['email']
            ).exists():
                raise serializers.ValidationError({
                    "email": "Email already exists."
                })

        if data.get('phone_number'):
            if User.objects.filter(
                phone_number=data['phone_number']
            ).exists():
                raise serializers.ValidationError({
                    "phone_number": "Mobile number already exists."
                })

        referral_code = data.get('referral_code')

        if referral_code:
            if not User.objects.filter(
                referral_id=referral_code
            ).exists():
                raise serializers.ValidationError({
                    "referral_code": "Invalid referral code."
                })

        return data

    def create(self, validated_data):
        validated_data.pop('password_confirm', None)
        validated_data.pop('referral_code', None)
        password = validated_data.pop('password')
        return create_user_account(validated_data, raw_password=password)


def create_user_account(data, raw_password=None, password_hash=None):
    """
    Create a user together with its Wallet and UserStats in one transaction.
    Exactly one of raw_password / password_hash must be given.
    """
    with transaction.atomic():
        user = User(
            first_name=data.get('first_name') or '',
            last_name=data.get('last_name') or '',
            username=data['username'],
            email=data.get('email') or None,
            phone_number=data.get('phone_number') or None,
            profile_pic=data.get('profile_pic'),
        )
        if password_hash:
            user.password = password_hash
        else:
            user.set_password(raw_password)
        user.save()

        Wallet.objects.create(user=user)
        UserStats.objects.create(user=user)

    from . import mailer
    mailer.welcome(user)
    return user


class LoginSerializer(serializers.Serializer):
    login_input = serializers.CharField()  # username or email
    password = serializers.CharField(write_only=True)
    
    def validate(self, data):
        login_input = data['login_input'].strip()
        password = data['password']
        
        user = None
        if '@' in login_input:
            user = User.objects.filter(email__iexact=login_input).first()
        else:
            user = User.objects.filter(username__iexact=login_input).first()

        # Through Django's authenticate() so django-axes counts wrong passwords per account
        # (by the real username, so switching between email and username doesn't reset it)
        # and refuses a locked account. Needs the plain Django request, not DRF's wrapper.
        drf_request = self.context.get('request')
        request = getattr(drf_request, '_request', drf_request)
        if user:
            authed = authenticate(request, username=user.get_username(), password=password)
            if authed is not None:
                # axes clears the count on Django's login() signal, which a JWT login never sends.
                from django.conf import settings
                if getattr(settings, 'AXES_ENABLED', False):
                    from axes.utils import reset as axes_reset
                    axes_reset(username=authed.get_username())
                data['user'] = authed
                return data
        elif request is not None:
            user_login_failed.send(sender=__name__, credentials={'username': login_input}, request=request)

        raise serializers.ValidationError("Invalid username/email or password.")


class UserProfileSerializer(serializers.ModelSerializer):
    upi_id = serializers.SerializerMethodField()
    upi_scanner_url = serializers.SerializerMethodField()
    is_admin = serializers.SerializerMethodField()

    class Meta:
        model = User
        fields = [
            'id', 'first_name', 'last_name', 'username', 'email',
            'phone_number', 'profile_pic', 'referral_id', 'upi_id', 'upi_scanner_url', 'is_admin', 'email_updates',
            'date_joined',
        ]
        # email is verified by OTP at signup and referral_id is linked to referred
        # users, so neither may be changed through the profile endpoint.
        read_only_fields = ['id', 'email', 'referral_id', 'date_joined']

    def validate_phone_number(self, value):
        value = (value or '').strip() or None
        if value and User.objects.filter(phone_number=value).exclude(pk=self.instance.pk if self.instance else None).exists():
            raise serializers.ValidationError("Mobile number already exists.")
        return value

    def validate_first_name(self, value):
        return ' '.join((value or '').split())

    def validate_last_name(self, value):
        return ' '.join((value or '').split())

    def validate_username(self, value):
        value = (value or '').strip()
        if not value:
            raise serializers.ValidationError("Username is required.")
        if len(value) < 3:
            raise serializers.ValidationError("Username must be at least 3 characters.")
        if not USERNAME_PATTERN.fullmatch(value):
            raise serializers.ValidationError("Use only letters, numbers and . _ @ + -")
        if User.objects.filter(username__iexact=value).exclude(pk=self.instance.pk if self.instance else None).exists():
            raise serializers.ValidationError("Username already exists.")
        return value

    def validate_profile_pic(self, image):
        """Check the upload, fix rotation and store a small square-ish JPEG."""
        if image is None:
            return None
        ext = os.path.splitext(image.name or '')[1].lower()
        if ext and ext not in PROFILE_PIC_EXTENSIONS:
            raise serializers.ValidationError("Profile picture must be a JPG, PNG or WEBP image.")
        if image.size > PROFILE_PIC_MAX_BYTES:
            raise serializers.ValidationError("Profile picture must be 5MB or smaller.")
        try:
            img = Image.open(image)
            too_large = img.width * img.height > IMAGE_MAX_PIXELS
            if not too_large:
                img = ImageOps.exif_transpose(img).convert('RGB')
        except Exception:
            raise serializers.ValidationError("Uploaded file is not a valid image.")
        if too_large:
            raise serializers.ValidationError("That image is too large. Choose a smaller one.")
        img.thumbnail((PROFILE_PIC_SIZE, PROFILE_PIC_SIZE), Image.LANCZOS)
        buf = io.BytesIO()
        img.save(buf, format='JPEG', quality=88, optimize=True)
        return ContentFile(buf.getvalue(), name=f"{_uuid.uuid4().hex}.jpg")

    def update(self, instance, validated_data):
        old_pic = instance.profile_pic.name if instance.profile_pic else None
        remove = str(self.initial_data.get('remove_profile_pic', '')).lower() in ('1', 'true', 'yes')
        if remove and 'profile_pic' not in validated_data:
            validated_data['profile_pic'] = None
        # Save only what changed: a full save would write back everything this request read earlier
        # (password, is_active, ...), undoing e.g. a block made while the photo was uploading.
        for field, value in validated_data.items():
            setattr(instance, field, value)
        if validated_data:
            instance.save(update_fields=list(validated_data))
        new_pic = instance.profile_pic.name if instance.profile_pic else None
        if old_pic and old_pic != new_pic:
            instance.profile_pic.storage.delete(old_pic)
        return instance

    def get_is_admin(self, obj):
        # Only superusers may open the admin console (matches IsSuperUser on admin APIs)
        return bool(obj.is_superuser)

    def get_upi_id(self, obj):
        wallet = getattr(obj, 'wallet', None)
        return wallet.upi_id if wallet else None

    def get_upi_scanner_url(self, obj):
        wallet = getattr(obj, 'wallet', None)
        if wallet and wallet.upi_scanner:
            # Use request context if available; otherwise build absolute URL later
            request = self.context.get('request')
            if request:
                return request.build_absolute_uri(wallet.upi_scanner.url)
            return wallet.upi_scanner.url
        return None



class UserStatsSerializer(serializers.ModelSerializer):
    class Meta:
        model = UserStats
        fields = [
            'current_streak',
            'longest_streak',
            'last_play_date',
            'total_plays',
            'total_wins'
        ]


class AdWatchLimitSerializer(serializers.Serializer):
    """
    Serializer to check ad watch limit
    """
    can_watch_ad = serializers.BooleanField()
    ads_watched_today = serializers.IntegerField()
    daily_limit = serializers.IntegerField()
    remaining_ads = serializers.IntegerField()
    next_available_at = serializers.DateTimeField(required=False, allow_null=True)
    message = serializers.CharField(required=False, allow_blank=True)


class DashboardStatsSerializer(serializers.Serializer):
    """
    Complete dashboard stats for frontend
    """
    user_id = serializers.IntegerField()
    username = serializers.CharField()
    first_name = serializers.CharField()
    email = serializers.EmailField(allow_blank=True)
    referral_id = serializers.CharField()
    profile_pic = serializers.CharField(allow_null=True, required=False)
    is_admin = serializers.BooleanField(default=False)

    # Wallet
    wallet_balance = serializers.DecimalField(max_digits=10, decimal_places=2)
    total_earnings = serializers.DecimalField(max_digits=10, decimal_places=2)
    
    # Stats
    current_streak = serializers.IntegerField()
    longest_streak = serializers.IntegerField()
    total_plays = serializers.IntegerField()
    total_wins = serializers.IntegerField()
    
    # Today's data
    today_pick = serializers.IntegerField(required=False, allow_null=True)
    today_pick_status = serializers.CharField()
    
    # Ad info
    ads_watched_today = serializers.IntegerField()
    can_watch_ad = serializers.BooleanField()
    
    # Referral
    referral_count = serializers.IntegerField()
    referral_bonus = serializers.DecimalField(max_digits=10, decimal_places=2)
    
    # Previous result
    previous_winning_number = serializers.IntegerField(required=False, allow_null=True)



class RecordAdWatchSerializer(serializers.Serializer):
    """
    Record ad watch by user
    Validates ad duration and completion status
    """
    ad_duration = serializers.IntegerField(
        default=60,
        min_value=30,
        max_value=300,
        required=False
    )
    is_completed = serializers.BooleanField(
        default=True,
        required=False
    )
    
    def validate_ad_duration(self, value):
        """
        Validate ad duration is within acceptable range
        """
        if value < 30:
            raise serializers.ValidationError(
                "Ad duration must be at least 30 seconds"
            )
        if value > 300:
            raise serializers.ValidationError(
                "Ad duration cannot exceed 300 seconds (5 minutes)"
            )
        return value
    
    def validate(self, data):
        """
        Validate the entire serializer data
        """
        if not isinstance(data.get('is_completed'), bool):
            raise serializers.ValidationError(
                {"is_completed": "Must be a boolean value"}
            )
        return data


class RecentWinnerSerializer(serializers.Serializer):
    """
    Recent winners for dashboard
    """
    user_initials = serializers.CharField()
    user_name = serializers.CharField()
    winning_number = serializers.IntegerField()
    prize_amount = serializers.DecimalField(max_digits=12, decimal_places=2)


class DailyWinnerSerializer(serializers.ModelSerializer):

    user_name = serializers.SerializerMethodField()
    username = serializers.SerializerMethodField()
    result_date = serializers.SerializerMethodField()

    class Meta:
        model = Winner
        fields = [
            'id',
            'user_name',
            'username',
            'winning_number',
            'prize_amount',
            'result_date',
            'credited',
            'credited_at',
        ]

    def get_user_name(self, obj):
        return obj.user.get_full_name() or obj.user.username

    def get_username(self, obj):
        return obj.user.username

    def get_result_date(self, obj):
        return obj.result.date.strftime('%d %b %Y')

class WithdrawalRequestSerializer(serializers.ModelSerializer):
    user_name = serializers.SerializerMethodField()
    user_username = serializers.SerializerMethodField()
    wallet_balance = serializers.SerializerMethodField()

    upi_id = serializers.SerializerMethodField()
    upi_scanner_url = serializers.SerializerMethodField()


    class Meta:
        model = WithdrawalRequest
        fields = '__all__'

    def get_user_name(self, obj):
        return obj.user.get_full_name() or obj.user.username

    def get_user_username(self, obj):
        return obj.user.username

    def get_wallet_balance(self, obj):
        wallet = getattr(obj.user, 'wallet', None)
        return float(wallet.available_balance) if wallet else 0.0
    
    def get_upi_id(self, obj):
        # the UPI ID the user asked to be paid on, not whatever the profile says now
        wallet = getattr(obj.user, 'wallet', None)
        return obj.payment_details or (wallet.upi_id if wallet else None)

    def get_upi_scanner_url(self, obj):
        wallet = getattr(obj.user, 'wallet', None)
        if wallet and wallet.upi_scanner:
            request = self.context.get('request')
            if request:
                return request.build_absolute_uri(wallet.upi_scanner.url)
            return wallet.upi_scanner.url
        return None
    
class PaymentProofSerializer(serializers.ModelSerializer):
    file_name = serializers.SerializerMethodField()
    
    class Meta:
        model = PaymentProof
        fields = ['id', 'withdrawal', 'proof_file', 'file_type', 'file_name', 'uploaded_at', 'notes']
    
    def get_file_name(self, obj):
        return obj.proof_file.name.split('/')[-1]


class WithdrawalRequestDetailSerializer(serializers.ModelSerializer):
    payment_proof = PaymentProofSerializer(read_only=True)
    user_email = serializers.CharField(source='user.email', read_only=True)
    user_name = serializers.CharField(source='user.get_full_name', read_only=True)
    upi_id = serializers.SerializerMethodField()
    upi_scanner = serializers.SerializerMethodField()
    
    class Meta:
        model = WithdrawalRequest
        fields = [
            'id', 'user', 'user_email', 'user_name', 'amount', 'status',
            'payment_method', 'payment_details', 'created_at', 'updated_at',
            'approved_by', 'approved_at', 'paid_at', 'payment_proof',
            'upi_id', 'upi_scanner'
        ]
    
    def get_upi_id(self, obj):
        # the UPI ID the user asked to be paid on, not whatever the profile says now
        wallet = getattr(obj.user, 'wallet', None)
        return obj.payment_details or (wallet.upi_id if wallet else None)
    
    def get_upi_scanner(self, obj):
        wallet = getattr(obj.user, 'wallet', None)
        if wallet and wallet.upi_scanner:
            request = self.context.get('request')
            if request:
                return request.build_absolute_uri(wallet.upi_scanner.url)
        return None