import json
from datetime import timedelta
from decimal import Decimal
from unittest import mock

from django.contrib.auth.hashers import check_password
from django.core import mail
from django.core.cache import cache
from django.test import TestCase, override_settings
from django.utils import timezone
from rest_framework.test import APIClient

from .models import (
    OTP,
    AdWatch,
    CustomUser,
    DeviceFingerprint,
    ExtraPickChance,
    PickedNumber,
    Referral,
    ReferralReward,
    RegistrationOTP,
    Result,
    UserStats,
    Wallet,
    Winner,
    WithdrawalRequest,
)

TEST_SETTINGS = dict(
    CACHES={'default': {'BACKEND': 'django.core.cache.backends.locmem.LocMemCache'}},
    MIN_SECONDS_BETWEEN_ADS=0,
    PASSWORD_HASHERS=['django.contrib.auth.hashers.MD5PasswordHasher'],
)
STRONG_PASSWORD = 'Str0ng!Passw0rd'


def make_user(username, **extra):
    user = CustomUser.objects.create_user(username=username, password=STRONG_PASSWORD, **extra)
    Wallet.objects.create(user=user)
    UserStats.objects.create(user=user)
    return user


@override_settings(**TEST_SETTINGS)
class BaseTestCase(TestCase):
    def setUp(self):
        cache.clear()
        self.client = APIClient()

    def as_user(self, user):
        client = APIClient()
        client.force_authenticate(user)
        return client

    def watch_ads(self, user, count):
        today = timezone.localdate()
        for _ in range(count):
            AdWatch.objects.create(user=user, watch_date=today, is_completed=True)


class RegistrationTests(BaseTestCase):
    def register_payload(self, **overrides):
        data = {
            'username': 'newuser',
            'email': 'New@Example.com',
            'password': STRONG_PASSWORD,
            'password_confirm': STRONG_PASSWORD,
        }
        data.update(overrides)
        return data

    def test_direct_registration_disabled_by_default(self):
        response = self.client.post('/api/auth/register/', self.register_payload(), format='json')
        self.assertEqual(response.status_code, 410)
        self.assertFalse(CustomUser.objects.exists())

    def test_otp_flow_stores_hashed_password_and_creates_user(self):
        response = self.client.post('/api/auth/register/initiate/', self.register_payload(), format='json')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(mail.outbox), 1)

        reg_otp = RegistrationOTP.objects.get()
        stored = json.loads(reg_otp.user_data)
        self.assertNotIn('password', stored)
        self.assertNotIn(STRONG_PASSWORD, reg_otp.user_data)
        self.assertTrue(check_password(STRONG_PASSWORD, stored['password_hash']))

        response = self.client.post('/api/auth/register/verify-otp/', {
            'email': 'new@example.com', 'code': reg_otp.code, 'device_fingerprint': 'dev-1',
        }, format='json')
        self.assertEqual(response.status_code, 201)
        user = CustomUser.objects.get(username='newuser')
        self.assertEqual(user.email, 'new@example.com')
        self.assertTrue(user.check_password(STRONG_PASSWORD))
        self.assertTrue(Wallet.objects.filter(user=user).exists())
        self.assertEqual(DeviceFingerprint.objects.get(fingerprint='dev-1').registration_count, 1)

        # The OTP cannot be reused
        response = self.client.post('/api/auth/register/verify-otp/', {
            'email': 'new@example.com', 'code': reg_otp.code,
        }, format='json')
        self.assertEqual(response.status_code, 400)

    def test_weak_password_rejected(self):
        response = self.client.post(
            '/api/auth/register/initiate/',
            self.register_payload(password='123456', password_confirm='123456'),
            format='json',
        )
        self.assertEqual(response.status_code, 400)

    def test_otp_locked_after_too_many_wrong_attempts(self):
        self.client.post('/api/auth/register/initiate/', self.register_payload(), format='json')
        reg_otp = RegistrationOTP.objects.get()
        wrong = '000000' if reg_otp.code != '000000' else '111111'
        for _ in range(5):
            reg_otp.refresh_from_db()
            # call the helper directly to avoid the per-minute throttle
            from .views import consume_otp
            from django.db import transaction
            with transaction.atomic():
                consume_otp(RegistrationOTP, 'new@example.com', wrong)
        reg_otp.refresh_from_db()
        self.assertEqual(reg_otp.attempts, 5)
        self.assertFalse(reg_otp.is_valid())

    def test_otp_older_than_a_day_is_expired(self):
        otp = OTP.objects.create(email='a@example.com', code='123456')
        # .seconds would wrap around after one day; total_seconds must not
        OTP.objects.filter(pk=otp.pk).update(created_at=timezone.now() - timedelta(days=1, minutes=2))
        otp.refresh_from_db()
        self.assertFalse(otp.is_valid())

    def test_device_limit_blocks_registration(self):
        DeviceFingerprint.objects.create(fingerprint='dev-x', registration_count=3)
        response = self.client.post('/api/auth/check-device/', {'device_fingerprint': 'dev-x'}, format='json')
        self.assertEqual(response.status_code, 403)

        DeviceFingerprint.objects.create(
            fingerprint='dev-y', registration_count=1, last_registered_at=timezone.now()
        )
        response = self.client.post('/api/auth/check-device/', {'device_fingerprint': 'dev-y'}, format='json')
        self.assertEqual(response.status_code, 403)

    def test_multiple_users_without_email(self):
        from .serializers import create_user_account
        create_user_account({'username': 'a', 'email': ''}, raw_password=STRONG_PASSWORD)
        create_user_account({'username': 'b', 'email': ''}, raw_password=STRONG_PASSWORD)
        self.assertEqual(CustomUser.objects.filter(email__isnull=True).count(), 2)

    def test_profile_cannot_change_referral_id_or_email(self):
        user = make_user('p1', email='p1@example.com')
        original_code = user.referral_id
        response = self.as_user(user).put('/api/auth/profile/', {
            'referral_id': 'HACKED', 'email': 'other@example.com', 'first_name': 'Pat',
        }, format='json')
        self.assertEqual(response.status_code, 200)
        user.refresh_from_db()
        self.assertEqual(user.referral_id, original_code)
        self.assertEqual(user.email, 'p1@example.com')
        self.assertEqual(user.first_name, 'Pat')


@mock.patch('app.views.is_picking_time_open', return_value=True)
class PickNumberTests(BaseTestCase):
    def setUp(self):
        super().setUp()
        self.user = make_user('picker')
        self.api = self.as_user(self.user)

    def test_pick_requires_two_ads(self, _):
        self.watch_ads(self.user, 1)
        response = self.api.post('/api/pick-number/', {'picked_number': 7}, format='json')
        self.assertEqual(response.status_code, 403)

    def test_invalid_number_rejected(self, _):
        self.watch_ads(self.user, 2)
        for bad in ['abc', 0, 100, None]:
            response = self.api.post('/api/pick-number/', {'picked_number': bad}, format='json')
            self.assertEqual(response.status_code, 400, bad)

    def test_single_pick_then_blocked(self, _):
        self.watch_ads(self.user, 2)
        self.assertEqual(self.api.post('/api/pick-number/', {'picked_number': 7}, format='json').status_code, 200)
        self.assertEqual(self.api.post('/api/pick-number/', {'picked_number': 8}, format='json').status_code, 400)
        self.assertEqual(PickedNumber.objects.filter(user=self.user).count(), 1)

    def test_two_extra_chances_give_three_picks(self, _):
        today = timezone.localdate()
        ExtraPickChance.objects.create(
            user=self.user, earned_date=today, total_chances=2, ads_required=4, ads_watched=4
        )
        self.watch_ads(self.user, 6)
        for number in (1, 2, 3):
            response = self.api.post('/api/pick-number/', {'picked_number': number}, format='json')
            self.assertEqual(response.status_code, 200, number)
        response = self.api.post('/api/pick-number/', {'picked_number': 4}, format='json')
        self.assertEqual(response.status_code, 400)

    def test_extra_chance_locked_until_ads_watched(self, _):
        today = timezone.localdate()
        ExtraPickChance.objects.create(
            user=self.user, earned_date=today, total_chances=1, ads_required=2, ads_watched=0
        )
        self.watch_ads(self.user, 2)
        self.assertEqual(self.api.post('/api/pick-number/', {'picked_number': 1}, format='json').status_code, 200)
        response = self.api.post('/api/pick-number/', {'picked_number': 2}, format='json')
        self.assertEqual(response.status_code, 400)
        self.assertIn('more ad', response.json()['error'])

    def test_normal_ads_do_not_unlock_extra_chance(self, _):
        today = timezone.localdate()
        extra = ExtraPickChance.objects.create(
            user=self.user, earned_date=today, total_chances=1, ads_required=2
        )
        for _ in range(2):
            self.assertEqual(self.api.post('/api/ads/record-watch/', {}, format='json').status_code, 201)
        extra.refresh_from_db()
        self.assertEqual(extra.ads_watched, 0)
        for _ in range(2):
            self.assertEqual(self.api.post('/api/ads/record-watch/', {}, format='json').status_code, 201)
        extra.refresh_from_db()
        self.assertEqual(extra.ads_watched, 2)
        # limit reached
        self.assertEqual(self.api.post('/api/ads/record-watch/', {}, format='json').status_code, 403)

    @override_settings(MIN_SECONDS_BETWEEN_ADS=30)
    def test_ads_cannot_be_recorded_back_to_back(self, _):
        self.assertEqual(self.api.post('/api/ads/record-watch/', {}, format='json').status_code, 201)
        self.assertEqual(self.api.post('/api/ads/record-watch/', {}, format='json').status_code, 429)

    def test_picking_closed_after_announcement(self, _):
        Result.objects.create(date=timezone.localdate(), winning_number=5, status='announced')
        self.watch_ads(self.user, 2)
        response = self.api.post('/api/pick-number/', {'picked_number': 5}, format='json')
        self.assertEqual(response.status_code, 403)


class DrawTests(BaseTestCase):
    def setUp(self):
        super().setUp()
        self.admin = make_user('admin', is_superuser=True, is_staff=True)
        self.admin_api = self.as_user(self.admin)
        self.player = make_user('player')
        PickedNumber.objects.create(user=self.player, picked_number=42, watch_date=timezone.localdate())

    def test_setting_number_does_not_credit_and_announce_credits_once(self):
        for number in (42, 13, 42):
            response = self.admin_api.post('/api/admin/set-winning-number/', {'winning_number': number}, format='json')
            self.assertEqual(response.status_code, 200)
        wallet = Wallet.objects.get(user=self.player)
        self.assertEqual(wallet.available_balance, Decimal('0'))
        self.assertFalse(Winner.objects.exists())

        with mock.patch('app.views.is_picking_time_open', return_value=False):
            response = self.admin_api.post('/api/admin/announce-winners/', format='json')
            self.assertEqual(response.status_code, 200)
            # announcing again is not possible
            response = self.admin_api.post('/api/admin/announce-winners/', format='json')
            self.assertEqual(response.status_code, 400)

        wallet.refresh_from_db()
        self.assertGreater(wallet.available_balance, 0)
        self.assertEqual(Winner.objects.filter(user=self.player).count(), 1)
        self.assertEqual(wallet.available_balance, Winner.objects.get(user=self.player).prize_amount)

        response = self.admin_api.post('/api/admin/set-winning-number/', {'winning_number': 13}, format='json')
        self.assertEqual(response.status_code, 400)

    def test_cannot_announce_while_picking_open(self):
        self.admin_api.post('/api/admin/set-winning-number/', {'winning_number': 42}, format='json')
        with mock.patch('app.views.is_picking_time_open', return_value=True):
            response = self.admin_api.post('/api/admin/announce-winners/', format='json')
        self.assertEqual(response.status_code, 400)

    def test_invalid_winning_number(self):
        response = self.admin_api.post('/api/admin/set-winning-number/', {'winning_number': 'abc'}, format='json')
        self.assertEqual(response.status_code, 400)

    def test_non_admin_forbidden(self):
        response = self.as_user(self.player).post(
            '/api/admin/set-winning-number/', {'winning_number': 1}, format='json')
        self.assertEqual(response.status_code, 403)


class WithdrawalTests(BaseTestCase):
    def setUp(self):
        super().setUp()
        self.admin = make_user('admin', is_superuser=True, is_staff=True)
        self.admin_api = self.as_user(self.admin)
        self.user = make_user('earner', email='earner@example.com')
        Wallet.objects.filter(user=self.user).update(
            available_balance=Decimal('1000.00'), total_earned=Decimal('1000.00'), upi_id='earner@upi'
        )
        self.api = self.as_user(self.user)

    def wallet(self):
        return Wallet.objects.get(user=self.user)

    def request_withdrawal(self, amount='400'):
        response = self.api.post('/api/withdrawal/', {'amount': amount}, format='json')
        self.assertEqual(response.status_code, 200, response.content)
        return response.json()['withdrawal_id']

    def admin_action(self, action, withdrawal_id):
        return self.admin_api.post('/api/admin/payment-requests/', {'action': action, 'id': withdrawal_id},
                                   format='json')

    def test_validation(self):
        for bad in ['abc', '-5', '100', '5000', '400.555']:
            response = self.api.post('/api/withdrawal/', {'amount': bad}, format='json')
            self.assertEqual(response.status_code, 400, bad)

    def test_only_one_open_request(self):
        withdrawal_id = self.request_withdrawal()
        self.admin_action('approve', withdrawal_id)
        response = self.api.post('/api/withdrawal/', {'amount': '300'}, format='json')
        self.assertEqual(response.status_code, 400)

    def test_approve_deducts_and_full_balance_can_be_paid(self):
        withdrawal_id = self.request_withdrawal('1000')
        self.assertEqual(self.admin_action('approve', withdrawal_id).status_code, 200)
        self.assertEqual(self.wallet().available_balance, Decimal('0'))
        self.assertEqual(self.admin_action('pay', withdrawal_id).status_code, 200)
        self.assertEqual(WithdrawalRequest.objects.get(pk=withdrawal_id).status, 'paid')
        # approving twice is impossible
        self.assertEqual(self.admin_action('approve', withdrawal_id).status_code, 400)

    def test_reject_after_approve_refunds(self):
        withdrawal_id = self.request_withdrawal()
        self.admin_action('approve', withdrawal_id)
        self.assertEqual(self.wallet().available_balance, Decimal('600.00'))
        response = self.admin_api.post(f'/api/admin/withdrawal/{withdrawal_id}/reject/', {'reason': 'bad UPI'},
                                       format='json')
        self.assertEqual(response.status_code, 200)
        wallet = self.wallet()
        self.assertEqual(wallet.available_balance, Decimal('1000.00'))
        self.assertEqual(wallet.total_withdrawn, Decimal('0'))

    def test_proof_upload_on_pending_request_deducts_wallet(self):
        from django.core.files.uploadedfile import SimpleUploadedFile
        withdrawal_id = self.request_withdrawal()
        proof = SimpleUploadedFile('proof.pdf', b'%PDF-1.4 test', content_type='application/pdf')
        with mock.patch('app.views.send_payment_confirmation_email', return_value=True) as send:
            response = self.admin_api.post(f'/api/admin/withdrawal/{withdrawal_id}/upload-proof/',
                                           {'proof_file': proof}, format='multipart')
        self.assertEqual(response.status_code, 201, response.content)
        self.assertEqual(WithdrawalRequest.objects.get(pk=withdrawal_id).status, 'paid')
        self.assertEqual(self.wallet().available_balance, Decimal('600.00'))
        send.assert_called_once()

    def test_proof_upload_on_rejected_request_fails(self):
        from django.core.files.uploadedfile import SimpleUploadedFile
        withdrawal_id = self.request_withdrawal()
        self.admin_action('reject', withdrawal_id)
        proof = SimpleUploadedFile('proof.pdf', b'%PDF-1.4 test', content_type='application/pdf')
        response = self.admin_api.post(f'/api/admin/withdrawal/{withdrawal_id}/upload-proof/',
                                       {'proof_file': proof}, format='multipart')
        self.assertEqual(response.status_code, 400)
        self.assertEqual(self.wallet().available_balance, Decimal('1000.00'))

    def test_wallet_api_uses_wallet_balance(self):
        response = self.api.get('/api/wallet/')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()['wallet']['available_balance'], 1000.0)


class ReferralTests(BaseTestCase):
    def setUp(self):
        super().setUp()
        self.referrer = make_user('referrer')
        self.friend = make_user('friend')

    def test_signup_bonus_paid_once(self):
        from .services import process_referral_bonus
        self.assertTrue(process_referral_bonus(self.friend, self.referrer.referral_id))
        self.assertFalse(process_referral_bonus(self.friend, self.referrer.referral_id))
        wallet = Wallet.objects.get(user=self.referrer)
        self.assertEqual(wallet.available_balance, Decimal('10.00'))
        self.assertEqual(ReferralReward.objects.filter(reward_type='signup').count(), 1)

    def test_self_referral_rejected(self):
        from .services import process_referral_bonus
        self.assertFalse(process_referral_bonus(self.referrer, self.referrer.referral_id))

    def test_late_referral_code_rejected(self):
        CustomUser.objects.filter(pk=self.friend.pk).update(date_joined=timezone.now() - timedelta(days=3))
        self.friend.refresh_from_db()
        response = self.as_user(self.friend).post('/api/referral-register/',
                                                  {'referrer_code': self.referrer.referral_id}, format='json')
        self.assertEqual(response.status_code, 400)

    def test_activity_counted_once_per_day_and_bonus_paid(self):
        from .services import process_referral_bonus, record_referral_activity
        process_referral_bonus(self.friend, self.referrer.referral_id)
        today = timezone.localdate()

        PickedNumber.objects.create(user=self.friend, picked_number=1, watch_date=today)
        for _ in range(5):
            record_referral_activity(self.friend, today)
        self.assertEqual(Referral.objects.get().active_days, 1)

        for offset in range(1, 10):
            day = today + timedelta(days=offset)
            PickedNumber.objects.create(user=self.friend, picked_number=1, watch_date=day)
            record_referral_activity(self.friend, day)

        referral = Referral.objects.get()
        self.assertEqual(referral.active_days, 10)
        self.assertTrue(referral.activity_reward_paid)
        self.assertEqual(Wallet.objects.get(user=self.referrer).available_balance, Decimal('50.00'))

    def test_first_withdrawal_bonus_paid_once(self):
        from .services import approve_withdrawal, process_referral_bonus
        process_referral_bonus(self.friend, self.referrer.referral_id)
        Wallet.objects.filter(user=self.friend).update(available_balance=Decimal('1000'), upi_id='f@upi')
        admin = make_user('admin', is_superuser=True)
        for _ in range(2):
            withdrawal = WithdrawalRequest.objects.create(user=self.friend, amount=Decimal('300'))
            approve_withdrawal(withdrawal.pk, admin)
        self.assertEqual(ReferralReward.objects.filter(reward_type='first_withdrawal').count(), 1)
        self.assertEqual(Wallet.objects.get(user=self.referrer).available_balance, Decimal('510.00'))

    def test_referral_stats_endpoints_work(self):
        from .services import process_referral_bonus
        process_referral_bonus(self.friend, self.referrer.referral_id)
        api = self.as_user(self.referrer)
        stats = api.get('/api/referral-stats-v2/').json()
        self.assertEqual(stats['stats']['total_referrals'], 1)
        self.assertEqual(stats['stats']['total_earnings'], 10.0)
        board = api.get('/api/leaderboard/').json()
        self.assertEqual(board['leaderboard'][0]['username'], 'referrer')


class PasswordResetTests(BaseTestCase):
    def test_reset_flow(self):
        user = make_user('forgetful', email='forget@example.com')
        response = self.client.post('/api/auth/forgot-password/', {'email': 'Forget@Example.com'}, format='json')
        self.assertEqual(response.status_code, 200)
        otp = OTP.objects.get()
        response = self.client.post('/api/auth/reset-password/', {
            'email': 'forget@example.com', 'code': otp.code, 'new_password': 'An0ther!Strong',
        }, format='json')
        self.assertEqual(response.status_code, 200)
        user.refresh_from_db()
        self.assertTrue(user.check_password('An0ther!Strong'))
        otp.refresh_from_db()
        self.assertTrue(otp.is_used)

    def test_unknown_email_gives_generic_answer(self):
        response = self.client.post('/api/auth/forgot-password/', {'email': 'nobody@example.com'}, format='json')
        self.assertEqual(response.status_code, 200)
        self.assertFalse(OTP.objects.exists())
