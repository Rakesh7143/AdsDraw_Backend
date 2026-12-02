import json
import tempfile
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
    EmailOutbox,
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
    RESULT_AUTO_ANNOUNCE=False,  # draw automation is tested explicitly with fixed times
    MIN_SECONDS_BETWEEN_ADS=0,
    RETENTION_AUTORUN=False,  # clean-up runs are tested explicitly
    PASSWORD_HASHERS=['django.contrib.auth.hashers.MD5PasswordHasher'],
    EMAIL_ASYNC=False,  # send app emails immediately so tests can read mail.outbox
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
        registration_id = response.data['registration_id']

        reg_otp = RegistrationOTP.objects.get()
        stored = json.loads(reg_otp.user_data)
        self.assertNotIn('password', stored)
        self.assertNotIn(STRONG_PASSWORD, reg_otp.user_data)
        self.assertTrue(check_password(STRONG_PASSWORD, stored['password_hash']))

        response = self.client.post('/api/auth/register/verify-otp/', {
            'email': 'new@example.com', 'code': reg_otp.code, 'device_fingerprint': 'dev-1', 'registration_id': registration_id,
        }, format='json')
        self.assertEqual(response.status_code, 201)
        user = CustomUser.objects.get(username='newuser')
        self.assertEqual(user.email, 'new@example.com')
        self.assertTrue(user.check_password(STRONG_PASSWORD))
        self.assertTrue(Wallet.objects.filter(user=user).exists())
        self.assertEqual(DeviceFingerprint.objects.get(fingerprint='dev-1').registration_count, 1)

        # The OTP cannot be reused
        response = self.client.post('/api/auth/register/verify-otp/', {
            'email': 'new@example.com', 'code': reg_otp.code, 'registration_id': registration_id,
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

        with mock.patch('app.draw_service.picking_open', return_value=False):
            response = self.admin_api.post('/api/admin/announce-winners/', format='json')
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.data['announced_by'], 'admin')
            # announcing again is not possible
            response = self.admin_api.post('/api/admin/announce-winners/', format='json')
            self.assertEqual(response.status_code, 409)

        wallet.refresh_from_db()
        self.assertGreater(wallet.available_balance, 0)
        self.assertEqual(Winner.objects.filter(user=self.player).count(), 1)
        self.assertEqual(wallet.available_balance, Winner.objects.get(user=self.player).prize_amount)

        response = self.admin_api.post('/api/admin/set-winning-number/', {'winning_number': 13}, format='json')
        self.assertEqual(response.status_code, 400)

    def test_cannot_announce_while_picking_open(self):
        self.admin_api.post('/api/admin/set-winning-number/', {'winning_number': 42}, format='json')
        with mock.patch('app.draw_service.picking_open', return_value=True):
            response = self.admin_api.post('/api/admin/announce-winners/', format='json')
        self.assertEqual(response.status_code, 400)

    def test_invalid_winning_number(self):
        response = self.admin_api.post('/api/admin/set-winning-number/', {'winning_number': 'abc'}, format='json')
        self.assertEqual(response.status_code, 400)

    def test_non_admin_forbidden(self):
        response = self.as_user(self.player).post(
            '/api/admin/set-winning-number/', {'winning_number': 1}, format='json')
        self.assertEqual(response.status_code, 403)


@override_settings(MEDIA_ROOT=__import__("tempfile").mkdtemp())  # never write test files into the real media folder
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
        with mock.patch('app.views.mailer.withdrawal_paid', return_value=True) as send:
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
        from .services import approve_withdrawal, mark_withdrawal_paid, process_referral_bonus, reject_withdrawal_request
        process_referral_bonus(self.friend, self.referrer.referral_id)
        Wallet.objects.filter(user=self.friend).update(available_balance=Decimal('1000'), upi_id='f@upi')
        admin = make_user('admin', is_superuser=True)
        # Approved but then rejected (and refunded): no bonus.
        rejected = WithdrawalRequest.objects.create(user=self.friend, amount=Decimal('300'))
        approve_withdrawal(rejected.pk, admin)
        reject_withdrawal_request(rejected.pk)
        self.assertFalse(ReferralReward.objects.filter(reward_type='first_withdrawal').exists())
        self.assertEqual(Wallet.objects.get(user=self.referrer).available_balance, Decimal('10.00'))
        for _ in range(2):
            withdrawal = WithdrawalRequest.objects.create(user=self.friend, amount=Decimal('300'))
            mark_withdrawal_paid(withdrawal.pk, admin)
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


@override_settings(GOOGLE_CLIENT_IDS=['web-client.apps.googleusercontent.com'])
class GoogleAuthTests(BaseTestCase):
    URL = '/api/auth/google/'

    def google_info(self, **overrides):
        info = {
            'aud': 'web-client.apps.googleusercontent.com',
            'email': 'NewUser@Gmail.com',
            'email_verified': True,
            'given_name': 'New',
            'family_name': 'User',
        }
        info.update(overrides)
        return info

    def post(self, info, **data):
        with mock.patch('app.views.google_id_token.verify_oauth2_token', return_value=info):
            return self.client.post(self.URL, {'id_token': 'fake', **data}, format='json')

    def test_new_user_is_created_with_wallet_and_tokens(self):
        res = self.post(self.google_info(), device_fingerprint='fp-1')
        self.assertEqual(res.status_code, 201)
        self.assertTrue(res.data['is_new_user'])
        self.assertIn('access', res.data)
        self.assertIn('refresh', res.data)
        user = CustomUser.objects.get(email='newuser@gmail.com')
        self.assertFalse(user.has_usable_password())
        self.assertTrue(Wallet.objects.filter(user=user).exists())
        self.assertTrue(UserStats.objects.filter(user=user).exists())
        self.assertTrue(DeviceFingerprint.objects.filter(fingerprint='fp-1', user=user).exists())

    def test_existing_user_logs_in(self):
        self.post(self.google_info())
        res = self.post(self.google_info())
        self.assertEqual(res.status_code, 200)
        self.assertFalse(res.data['is_new_user'])
        self.assertEqual(CustomUser.objects.filter(email='newuser@gmail.com').count(), 1)

    def test_wrong_audience_rejected(self):
        res = self.post(self.google_info(aud='someone-else.apps.googleusercontent.com'))
        self.assertEqual(res.status_code, 401)
        self.assertFalse(CustomUser.objects.filter(email='newuser@gmail.com').exists())

    def test_unverified_email_rejected(self):
        res = self.post(self.google_info(email_verified=False))
        self.assertEqual(res.status_code, 400)

    def test_invalid_token_rejected(self):
        with mock.patch('app.views.google_id_token.verify_oauth2_token', side_effect=ValueError('bad')):
            res = self.client.post(self.URL, {'id_token': 'fake'}, format='json')
        self.assertEqual(res.status_code, 401)

    def test_missing_token_rejected(self):
        res = self.client.post(self.URL, {}, format='json')
        self.assertEqual(res.status_code, 400)


@override_settings(MEDIA_ROOT=__import__('tempfile').mkdtemp())
class ProfileTests(BaseTestCase):
    URL = '/api/auth/profile/'

    def setUp(self):
        super().setUp()
        self.user = make_user('alice', email='alice@example.com')
        self.api = self.as_user(self.user)

    def image_file(self, size=(1200, 900), fmt='PNG', name='pic.png'):
        import io
        from PIL import Image
        from django.core.files.uploadedfile import SimpleUploadedFile
        buf = io.BytesIO()
        Image.new('RGB', size, (20, 200, 120)).save(buf, format=fmt)
        return SimpleUploadedFile(name, buf.getvalue(), content_type=f'image/{fmt.lower()}')

    def test_update_details(self):
        res = self.api.put(self.URL, {'first_name': ' Alice ', 'last_name': 'S', 'username': 'alice2',
                                      'phone_number': '9876543210'}, format='json')
        self.assertEqual(res.status_code, 200, res.data)
        self.user.refresh_from_db()
        self.assertEqual((self.user.first_name, self.user.username), ('Alice', 'alice2'))

    def test_email_cannot_change(self):
        self.api.put(self.URL, {'email': 'hacker@example.com'}, format='json')
        self.user.refresh_from_db()
        self.assertEqual(self.user.email, 'alice@example.com')

    def test_duplicate_username_rejected(self):
        make_user('bob')
        res = self.api.put(self.URL, {'username': 'BOB'}, format='json')
        self.assertEqual(res.status_code, 400)
        self.assertIn('username', res.data['errors'])

    def test_upload_is_resized_to_jpeg_and_old_file_deleted(self):
        res = self.api.put(self.URL, {'profile_pic': self.image_file()}, format='multipart')
        self.assertEqual(res.status_code, 200, res.data)
        self.user.refresh_from_db()
        first = self.user.profile_pic.name
        self.assertTrue(first.endswith('.jpg'))
        from PIL import Image
        with Image.open(self.user.profile_pic.path) as im:
            self.assertLessEqual(max(im.size), 512)
        self.assertTrue(res.data['user']['profile_pic'].startswith('http'))

        self.api.put(self.URL, {'profile_pic': self.image_file()}, format='multipart')
        self.user.refresh_from_db()
        self.assertNotEqual(self.user.profile_pic.name, first)
        self.assertFalse(self.user.profile_pic.storage.exists(first))

    def test_remove_photo(self):
        self.api.put(self.URL, {'profile_pic': self.image_file()}, format='multipart')
        self.user.refresh_from_db()
        name = self.user.profile_pic.name
        res = self.api.put(self.URL, {'remove_profile_pic': 'true'}, format='multipart')
        self.assertEqual(res.status_code, 200)
        self.user.refresh_from_db()
        self.assertFalse(self.user.profile_pic)
        self.assertFalse(self.user.profile_pic.storage.exists(name))

    def test_non_image_rejected(self):
        from django.core.files.uploadedfile import SimpleUploadedFile
        bad = SimpleUploadedFile('x.png', b'not an image', content_type='image/png')
        res = self.api.put(self.URL, {'profile_pic': bad}, format='multipart')
        self.assertEqual(res.status_code, 400)


class AdminUserManagementTests(BaseTestCase):
    def setUp(self):
        super().setUp()
        self.admin = CustomUser.objects.create_superuser(username='boss', email='boss@example.com', password=STRONG_PASSWORD)
        self.api = self.as_user(self.admin)
        self.alice = make_user('alice', email='alice@example.com', first_name='Alice')

    def test_non_admin_is_forbidden(self):
        res = self.as_user(self.alice).get('/api/admin/users/')
        self.assertEqual(res.status_code, 403)
        res = self.as_user(self.alice).post(f'/api/admin/users/{self.alice.id}/set-password/', {}, format='json')
        self.assertEqual(res.status_code, 403)

    def test_list_search_and_filters(self):
        make_user('bob', email='bob@example.com')
        res = self.api.get('/api/admin/users/?search=ali')
        self.assertEqual([u['username'] for u in res.data], ['alice'])
        self.assertIn('wallet_balance', res.data[0])
        CustomUser.objects.filter(username='bob').update(is_active=False)
        res = self.api.get('/api/admin/users/?status=blocked')
        self.assertEqual([u['username'] for u in res.data], ['bob'])

    def test_create_user_with_generated_password(self):
        res = self.api.post('/api/admin/users/create/', {'username': 'newbie', 'email': 'new@example.com', 'first_name': 'New'}, format='json')
        self.assertEqual(res.status_code, 201, res.data)
        temp = res.data['temporary_password']
        user = CustomUser.objects.get(username='newbie')
        self.assertTrue(user.check_password(temp))
        self.assertTrue(Wallet.objects.filter(user=user).exists())
        self.assertTrue(UserStats.objects.filter(user=user).exists())

    def test_create_user_duplicate_and_weak_password(self):
        res = self.api.post('/api/admin/users/create/', {'username': 'ALICE', 'password': '123'}, format='json')
        self.assertEqual(res.status_code, 400)
        self.assertIn('username', res.data['errors'])
        self.assertIn('password', res.data['errors'])

    def test_edit_and_block_user(self):
        res = self.api.patch(f'/api/admin/users/{self.alice.id}/', {'first_name': 'Alicia', 'is_active': False}, format='json')
        self.assertEqual(res.status_code, 200, res.data)
        self.alice.refresh_from_db()
        self.assertEqual(self.alice.first_name, 'Alicia')
        self.assertFalse(self.alice.is_active)
        res = self.api.patch(f'/api/admin/users/{self.admin.id}/', {'is_active': False}, format='json')
        self.assertEqual(res.status_code, 403)

    def test_detail_includes_referrals(self):
        bob = make_user('bob', email='bob@example.com')
        Referral.objects.create(referrer=self.alice, referred_user=bob)
        res = self.api.get(f'/api/admin/users/{self.alice.id}/')
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.data['user']['referral_count'], 1)
        self.assertEqual(res.data['user']['referrals'][0]['username'], 'bob')

    def test_set_password_generated_and_custom(self):
        res = self.api.post(f'/api/admin/users/{self.alice.id}/set-password/', {}, format='json')
        self.assertEqual(res.status_code, 200)
        self.alice.refresh_from_db()
        self.assertTrue(self.alice.check_password(res.data['temporary_password']))
        res = self.api.post(f'/api/admin/users/{self.alice.id}/set-password/', {'password': 'N3w!Secret#Pass'}, format='json')
        self.assertEqual(res.status_code, 200)
        self.assertNotIn('temporary_password', res.data)
        self.alice.refresh_from_db()
        self.assertTrue(self.alice.check_password('N3w!Secret#Pass'))

    def test_reset_link_flow(self):
        res = self.api.post(f'/api/admin/users/{self.alice.id}/reset-link/', {}, format='json')
        self.assertEqual(res.status_code, 200, res.data)
        path = '/' + res.data['link'].split('/', 3)[3]
        page = self.client.get(path)
        self.assertEqual(page.status_code, 200)
        self.assertContains(page, 'Set a new password')
        from django.test import Client
        browser = Client()  # CSRF-enforcing browser flow
        browser.get(path)
        done = browser.post(path, {'password1': 'Brand!New#Pass9', 'password2': 'Brand!New#Pass9'})
        self.assertContains(done, 'Password updated')
        self.alice.refresh_from_db()
        self.assertTrue(self.alice.check_password('Brand!New#Pass9'))
        # one-time: the same link no longer works
        self.assertContains(self.client.get(path), 'Link expired')

    def test_reset_link_email(self):
        res = self.api.post(f'/api/admin/users/{self.alice.id}/reset-link/', {'send_email': True}, format='json')
        self.assertEqual(res.status_code, 200, res.data)
        self.assertTrue(res.data['emailed'])
        self.assertEqual(len(mail.outbox), 1)
        self.assertIn(res.data['link'], mail.outbox[0].body)

    def test_referrals_overview(self):
        bob = make_user('bob', email='bob@example.com')
        carl = make_user('carl', email='carl@example.com')
        Referral.objects.create(referrer=self.alice, referred_user=bob, active_days=4)
        Referral.objects.create(referrer=self.alice, referred_user=carl, activity_reward_paid=True)
        res = self.api.get('/api/admin/referrals/?sort=referrals')
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.data['summary']['total_referrals'], 2)
        g = res.data['referrers'][0]
        self.assertEqual(g['referrer']['username'], 'alice')
        self.assertEqual(g['total_referrals'], 2)
        self.assertEqual(g['active_referrals'], 1)
        res = self.api.get('/api/admin/referrals/?status=pending')
        self.assertEqual(res.data['referrers'][0]['total_referrals'], 1)


class AdminFlagTests(BaseTestCase):
    def test_profile_and_dashboard_expose_is_admin(self):
        user = make_user('plain', email='plain@example.com')
        boss = CustomUser.objects.create_superuser(username='boss2', email='boss2@example.com', password=STRONG_PASSWORD)
        Wallet.objects.get_or_create(user=boss); UserStats.objects.get_or_create(user=boss)
        self.assertFalse(self.as_user(user).get('/api/auth/profile/').data['user']['is_admin'])
        self.assertTrue(self.as_user(boss).get('/api/auth/profile/').data['user']['is_admin'])
        self.assertFalse(self.as_user(user).get('/api/dashboard/stats/').data['is_admin'])
        self.assertTrue(self.as_user(boss).get('/api/dashboard/stats/').data['is_admin'])

    def test_is_admin_is_read_only(self):
        user = make_user('sneaky', email='sneaky@example.com')
        self.as_user(user).put('/api/auth/profile/', {'is_admin': True}, format='json')
        user.refresh_from_db()
        self.assertFalse(user.is_superuser)

    def test_dashboard_includes_profile_pic_field(self):
        user = make_user('pic', email='pic@example.com')
        self.assertIn('profile_pic', self.as_user(user).get('/api/dashboard/stats/').data)



@override_settings(RESULT_AUTO_ANNOUNCE=True, RESULT_ANNOUNCE_HOUR=17, RESULT_ANNOUNCE_MINUTE=5, PICK_CLOSE_HOUR=17)
class AutoAnnounceTests(BaseTestCase):
    """5:05 PM automatic result: runs only if the admin has NOT set a lucky number."""

    def setUp(self):
        super().setUp()
        from datetime import datetime, time as dtime
        self.day = timezone.localdate()
        tz = timezone.get_current_timezone()
        at = lambda h, m, s=0: timezone.make_aware(datetime.combine(self.day, dtime(h, m, s)), tz)
        self.before = at(17, 4, 59)    # picking closed, but before the auto time
        self.after = at(17, 5, 30)
        self.player = make_user('lucky')
        PickedNumber.objects.create(user=self.player, picked_number=42, watch_date=self.day)

    def test_nothing_happens_before_5_05(self):
        from app.draw_service import run_auto_announce
        self.assertIsNone(run_auto_announce(self.before))
        self.assertFalse(Result.objects.filter(date=self.day, status='announced').exists())

    def test_skips_when_admin_set_a_number(self):
        from app.draw_service import run_auto_announce
        Result.objects.create(date=self.day, winning_number=42, prize_pool=Decimal('1000'))
        self.assertIsNone(run_auto_announce(self.after))
        r = Result.objects.get(date=self.day)
        self.assertEqual((r.status, r.winning_number), ('pending', 42))  # untouched
        self.assertFalse(Winner.objects.exists())

    def test_admin_number_set_at_the_last_moment_wins_the_race(self):
        """Even if the fast check is passed, the locked re-check refuses to auto-announce."""
        from app.draw_service import publish_result, DrawError
        Result.objects.create(date=self.day, winning_number=7, prize_pool=Decimal('500'))
        with self.assertRaises(DrawError) as ctx:
            publish_result(self.day, auto=True, now=self.after)
        self.assertEqual(ctx.exception.status, 409)
        self.assertEqual(Result.objects.get(date=self.day).status, 'pending')

    def test_admin_can_still_announce_own_number_after_5_05(self):
        from app.draw_service import publish_result
        Result.objects.create(date=self.day, winning_number=42, prize_pool=Decimal('1000'))
        outcome = publish_result(self.day, auto=False, now=self.after)
        self.assertEqual((outcome.result.announced_by, outcome.result.winning_number), ('admin', 42))
        self.assertEqual(Winner.objects.filter(user=self.player).count(), 1)

    def test_random_draw_when_no_number_and_any_number_can_win(self):
        """The draw ignores picks: if the random number is a picked number, that player wins."""
        from app.draw_service import run_auto_announce
        with mock.patch('app.draw_service.secrets.randbelow', return_value=41):  # 1 + 41 = 42
            outcome = run_auto_announce(self.after)
        r = Result.objects.get(date=self.day)
        self.assertTrue(outcome.drawn_randomly)
        self.assertEqual((r.winning_number, r.source, r.announced_by), (42, 'auto_random', 'auto'))
        self.assertEqual(Winner.objects.filter(user=self.player).count(), 1)

    def test_prize_pool_set_by_admin_is_used_by_auto_draw(self):
        from app.draw_service import run_auto_announce
        Result.objects.create(date=self.day, prize_pool=Decimal('777'))  # pool set, no number
        run_auto_announce(self.after)
        r = Result.objects.get(date=self.day)
        self.assertEqual((r.status, r.prize_pool), ('announced', Decimal('777')))

    def test_random_number_is_always_in_range(self):
        from app.draw_service import fair_random_number
        seen = {fair_random_number() for _ in range(3000)}
        self.assertTrue(seen <= set(range(1, 100)))
        self.assertGreater(len(seen), 90)

    def test_idempotent_and_manual_after_auto_is_rejected(self):
        from app.draw_service import publish_result, run_auto_announce, DrawError
        with mock.patch('app.draw_service.secrets.randbelow', return_value=41):
            self.assertIsNotNone(run_auto_announce(self.after))
        self.assertIsNone(run_auto_announce(self.after))
        with self.assertRaises(DrawError) as ctx:
            publish_result(self.day, auto=False, now=self.after)
        self.assertEqual(ctx.exception.status, 409)
        self.assertEqual(Winner.objects.filter(user=self.player).count(), 1)
        self.player.wallet.refresh_from_db()
        self.assertEqual(self.player.wallet.available_balance, Winner.objects.get(user=self.player).prize_amount)

    def test_auto_disabled_does_nothing(self):
        from app.draw_service import run_auto_announce
        with self.settings(RESULT_AUTO_ANNOUNCE=False):
            self.assertIsNone(run_auto_announce(self.after))

    def test_management_command(self):
        from io import StringIO
        from django.core.management import call_command
        out = StringIO()
        with mock.patch('app.draw_service.timezone.now', return_value=self.after):
            call_command('announce_results', stdout=out)
        self.assertIn('Announced', out.getvalue())
        self.assertEqual(Result.objects.get(date=self.day).announced_by, 'auto')

    def test_admin_draw_status(self):
        admin = CustomUser.objects.create_superuser(username='drawboss', email='db@example.com', password=STRONG_PASSWORD)
        api = self.as_user(admin)
        with mock.patch('app.draw_service.timezone.now', return_value=self.before):  # 17:04:59
            res = api.get('/api/admin/draw-status/')
            self.assertEqual(res.status_code, 200)
            self.assertTrue(res.data['auto_will_run'])
            self.assertEqual(res.data['seconds_to_auto'], 1)
            Result.objects.create(date=self.day, winning_number=5, prize_pool=Decimal('100'))
            res = api.get('/api/admin/draw-status/')
            self.assertFalse(res.data['auto_will_run'])


class AdminActivityAndClearTests(BaseTestCase):
    def setUp(self):
        super().setUp()
        self.admin = CustomUser.objects.create_superuser(username='act_admin', email='aa@example.com', password=STRONG_PASSWORD)
        self.api = self.as_user(self.admin)
        self.user = make_user('active_user', email='au@example.com')
        today = timezone.localdate()
        self.old_day = today - timedelta(days=3)
        PickedNumber.objects.create(user=self.user, picked_number=5, watch_date=today)
        PickedNumber.objects.create(user=self.user, picked_number=9, watch_date=self.old_day)
        AdWatch.objects.create(user=self.user, watch_date=today, is_completed=True)
        result = Result.objects.create(date=self.old_day, winning_number=9, prize_pool=Decimal('100'), status='announced')
        old_pick = PickedNumber.objects.get(user=self.user, watch_date=self.old_day)
        old_pick.is_winner = True
        old_pick.save()
        Winner.objects.create(user=self.user, result=result, winning_number=9, prize_amount=Decimal('10'), credited=True)
        WithdrawalRequest.objects.create(user=self.user, amount=Decimal('300'), status='pending')

    def test_user_timeline_has_all_kinds_and_summary(self):
        res = self.api.get(f'/api/admin/activity/?user_id={self.user.id}')
        self.assertEqual(res.status_code, 200)
        kinds = {e['type'] for e in res.data['items']}
        self.assertTrue({'pick', 'win', 'ad', 'payout', 'joined'} <= kinds, kinds)
        self.assertEqual(res.data['summary']['picks'], 2)
        times = [e['at'] for e in res.data['items']]
        self.assertEqual(times, sorted(times, reverse=True))

    def test_type_filter(self):
        res = self.api.get(f'/api/admin/activity/?user_id={self.user.id}&type=ad')
        self.assertEqual({e['type'] for e in res.data['items']}, {'ad'})

    def test_clear_requires_exact_username(self):
        res = self.api.post(f'/api/admin/users/{self.user.id}/clear-data/', {'types': ['ad_watches'], 'confirm': 'wrong'}, format='json')
        self.assertEqual(res.status_code, 400)
        self.assertEqual(AdWatch.objects.filter(user=self.user).count(), 1)

    def test_clear_keeps_financial_records_and_todays_picks(self):
        preview = self.api.get(f'/api/admin/users/{self.user.id}/clear-data/')
        counts = {c['key']: c['count'] for c in preview.data['categories']}
        self.assertEqual(counts['old_picks'], 0)  # the only old pick is a winning pick -> protected
        res = self.api.post(f'/api/admin/users/{self.user.id}/clear-data/',
                            {'types': ['ad_watches', 'old_picks'], 'confirm': 'active_user'}, format='json')
        self.assertEqual(res.status_code, 200, res.data)
        self.assertEqual(AdWatch.objects.filter(user=self.user).count(), 0)
        self.assertEqual(PickedNumber.objects.filter(user=self.user).count(), 2)  # today's + winning pick kept
        self.assertEqual(Winner.objects.filter(user=self.user).count(), 1)
        self.assertEqual(WithdrawalRequest.objects.filter(user=self.user).count(), 1)
        self.assertTrue(Wallet.objects.filter(user=self.user).exists())

    def test_platform_cleanup_respects_minimum_age(self):
        old = OTP.objects.create(email='x@example.com', code='123456')
        OTP.objects.filter(pk=old.pk).update(created_at=timezone.now() - timedelta(days=40))
        OTP.objects.create(email='y@example.com', code='654321')
        res = self.api.post('/api/admin/cleanup/', {'days': 1, 'types': ['otps']}, format='json')  # clamped to 7
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.data['days'], 7)
        self.assertEqual(OTP.objects.count(), 1)

    def test_non_admin_forbidden(self):
        self.assertEqual(self.as_user(self.user).get('/api/admin/activity/').status_code, 403)
        self.assertEqual(self.as_user(self.user).post(f'/api/admin/users/{self.user.id}/clear-data/', {}, format='json').status_code, 403)
        self.assertEqual(self.as_user(self.user).get('/api/admin/activity/users/').status_code, 403)

    def test_date_range_filters_timeline(self):
        today = timezone.localdate()
        PickedNumber.objects.filter(user=self.user, watch_date=self.old_day).update(
            submitted_at=timezone.now() - timedelta(days=3))
        res = self.api.get(f'/api/admin/activity/?user_id={self.user.id}&type=pick&from={today}&to={today}')
        self.assertEqual(res.status_code, 200)
        self.assertEqual(len(res.data['items']), 1)
        self.assertEqual(res.data['type_counts']['pick'], 1)
        bad = self.api.get(f'/api/admin/activity/?from={today}&to={self.old_day}')
        self.assertEqual(bad.status_code, 400)

    def test_user_detail_payload(self):
        today = timezone.localdate()
        frm = today - timedelta(days=6)
        res = self.api.get(f'/api/admin/activity/?user_id={self.user.id}&detail=1&from={frm}&to={today}')
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.data['user']['username'], 'active_user')
        self.assertEqual(len(res.data['series']), 7)
        self.assertEqual(res.data['range_summary']['ads'], 1)
        self.assertEqual(res.data['range_summary']['won_amount'], 10.0)

    def test_user_directory_counts_and_filters(self):
        res = self.api.get('/api/admin/activity/users/?sort=active')
        self.assertEqual(res.status_code, 200)
        first = res.data['users'][0]
        self.assertEqual(first['username'], 'active_user')
        self.assertEqual(first['counts']['picks'], 2)
        self.assertEqual(first['counts']['ads'], 1)
        idle = self.api.get('/api/admin/activity/users/?show=idle')
        self.assertNotIn('active_user', [u['username'] for u in idle.data['users']])
        found = self.api.get('/api/admin/activity/users/?search=active_u')
        self.assertEqual([u['username'] for u in found.data['users']], ['active_user'])


class AdminDailyResultsTests(BaseTestCase):
    def test_labels_real_and_generated_winners(self):
        admin = CustomUser.objects.create_superuser(username='res_admin', email='ra@example.com', password=STRONG_PASSWORD)
        player = make_user('winner1')
        day = timezone.localdate() - timedelta(days=1)
        PickedNumber.objects.create(user=player, picked_number=11, watch_date=day)
        result = Result.objects.create(date=day, winning_number=11, prize_pool=Decimal('1000'))
        result.calculate_winners()
        result.status = 'announced'
        result.save()
        res = self.as_user(admin).get(f'/api/admin/results/?date={day.isoformat()}')
        self.assertEqual(res.status_code, 200)
        kinds = [w['kind'] for w in res.data['winners']]
        self.assertEqual(kinds.count('real'), 1)
        self.assertEqual(res.data['totals']['real_winners'], 1)
        self.assertEqual(res.data['totals']['paid_to_players'], float(Winner.objects.get(user=player).prize_amount))
        self.assertIn(day.isoformat(), res.data['recent_dates'])
        # user app sees the same entries (same count)
        user_view = self.as_user(player).get(f'/api/winners/by-date/?date={day.isoformat()}')
        self.assertEqual(len(user_view.data['winners']), len(res.data['winners']))

    def test_non_admin_forbidden(self):
        self.assertEqual(self.as_user(make_user('nobody')).get('/api/admin/results/').status_code, 403)



class SecurityAndTrustTests(BaseTestCase):
    def setUp(self):
        super().setUp()
        self.user = make_user('trusty', email='trusty@example.com')
        self.api = self.as_user(self.user)
        self.admin = CustomUser.objects.create_superuser(username='sec_admin', email='sa@example.com', password=STRONG_PASSWORD)
        self.admin_api = self.as_user(self.admin)

    # ── rate limiting ──
    def test_account_lockout_after_five_failures(self):
        for _ in range(5):
            self.client.post('/api/auth/login/', {'login_input': 'trusty', 'password': 'wrong'}, format='json')
        res = self.client.post('/api/auth/login/', {'login_input': 'trusty', 'password': STRONG_PASSWORD}, format='json')
        self.assertEqual(res.status_code, 429)  # locked even with the right password

    def test_successful_login_records_activity(self):
        res = self.client.post('/api/auth/login/', {'login_input': 'trusty', 'password': STRONG_PASSWORD}, format='json', HTTP_X_DEVICE_NAME='Pixel 8')
        self.assertEqual(res.status_code, 200)
        events = self.as_user(self.user).get('/api/auth/login-activity/').data['events']
        self.assertEqual(events[0]['device'], 'Pixel 8')

    def test_withdrawal_requests_are_rate_limited(self):
        codes = [self.api.post('/api/withdrawal/', {'amount': 1}, format='json').status_code for _ in range(7)]
        self.assertEqual(codes.count(429), 2)  # 5 per hour allowed

    def test_endpoint_rules_point_at_real_urls(self):
        from django.urls import get_resolver
        from app.throttles import ENDPOINT_RULES
        names = {p.name for p in get_resolver().url_patterns[1].url_patterns}
        self.assertEqual(set(ENDPOINT_RULES) - names, set())

    # ── settings + audit ──
    def test_admin_settings_validate_apply_and_audit(self):
        from app.models import AdminAuditLog
        from app.security import conf
        bad = self.admin_api.put('/api/admin/settings/', {'changes': {'MIN_WITHDRAWAL_AMOUNT': '-5'}}, format='json')
        self.assertEqual(bad.status_code, 400)
        ok = self.admin_api.put('/api/admin/settings/', {'changes': {'MIN_WITHDRAWAL_AMOUNT': '500', 'BROADCAST_MESSAGE': 'Hi'}}, format='json')
        self.assertEqual(ok.status_code, 200, ok.data)
        self.assertEqual(conf('MIN_WITHDRAWAL_AMOUNT'), Decimal('500.00'))
        self.assertTrue(AdminAuditLog.objects.filter(action='settings.update').exists())
        cfg = self.client.get('/api/app-config/').data
        self.assertEqual(cfg['broadcast'], 'Hi')
        self.assertEqual(self.api.put('/api/admin/settings/', {'changes': {}}, format='json').status_code, 403)

    def test_auto_ad_timing_is_admin_editable_and_public(self):
        ads = self.client.get('/api/app-config/').data['ads']
        self.assertEqual(ads, {'auto_enabled': True, 'interval_minutes': 60, 'max_per_day': 0, 'open_delay_seconds': 0})
        too_short = self.admin_api.put('/api/admin/settings/', {'changes': {'AUTO_AD_INTERVAL_MINUTES': 5}}, format='json')
        self.assertEqual(too_short.status_code, 400)
        self.assertIn('AUTO_AD_INTERVAL_MINUTES', too_short.data['errors'])
        ok = self.admin_api.put('/api/admin/settings/', {'changes': {
            'AUTO_AD_INTERVAL_MINUTES': '30', 'AUTO_AD_MAX_PER_DAY': 6, 'AUTO_AD_OPEN_DELAY_SECONDS': 20, 'AUTO_ADS_ENABLED': False}}, format='json')
        self.assertEqual(ok.status_code, 200, ok.data)
        ads = self.client.get('/api/app-config/').data['ads']
        self.assertEqual(ads, {'auto_enabled': False, 'interval_minutes': 30, 'max_per_day': 6, 'open_delay_seconds': 20})
        from app.models import AdminAuditLog
        self.assertIn('AUTO_AD_INTERVAL_MINUTES: 60 → 30', AdminAuditLog.objects.filter(action='settings.update').first().summary)
        self.assertEqual(self.api.put('/api/admin/settings/', {'changes': {'AUTO_AD_INTERVAL_MINUTES': 15}}, format='json').status_code, 403)

    def test_admin_actions_are_audited(self):
        from app.models import AdminAuditLog
        self.admin_api.post(f'/api/admin/users/{self.user.id}/set-password/', {}, format='json')
        self.admin_api.patch(f'/api/admin/users/{self.user.id}/', {'is_active': False}, format='json')
        actions = set(AdminAuditLog.objects.values_list('action', flat=True))
        self.assertTrue({'user.password_set', 'user.block'} <= actions, actions)
        log = self.admin_api.get('/api/admin/audit-log/?search=trusty').data
        self.assertGreaterEqual(len(log['items']), 2)

    # ── maintenance ──
    def test_maintenance_blocks_users_not_admins(self):
        from app.security import save_settings
        from rest_framework_simplejwt.tokens import RefreshToken
        save_settings({'MAINTENANCE_MODE': True}, by='t')
        user_tok = str(RefreshToken.for_user(self.user).access_token)
        admin_tok = str(RefreshToken.for_user(self.admin).access_token)
        self.assertEqual(self.client.get('/api/wallet/', HTTP_AUTHORIZATION=f'Bearer {user_tok}').status_code, 503)
        self.assertEqual(self.client.get('/api/wallet/', HTTP_AUTHORIZATION=f'Bearer {admin_tok}').status_code, 200)
        self.assertTrue(self.client.get('/api/app-config/').data['maintenance']['enabled'])

    # ── account ──
    def test_change_password(self):
        res = self.api.post('/api/auth/change-password/', {'current_password': 'nope', 'new_password': 'N3w!Pass#word'}, format='json')
        self.assertEqual(res.status_code, 400)
        res = self.api.post('/api/auth/change-password/', {'current_password': STRONG_PASSWORD, 'new_password': 'N3w!Pass#word'}, format='json')
        self.assertEqual(res.status_code, 200)
        self.assertIn('refresh', res.data)
        self.user.refresh_from_db()
        self.assertTrue(self.user.check_password('N3w!Pass#word'))

    def test_export_and_delete_account_keeps_financial_records(self):
        WithdrawalRequest.objects.create(user=self.user, amount=Decimal('300'), status='paid')
        export = self.api.get('/api/auth/export/')
        self.assertEqual(export.data['profile']['username'], 'trusty')
        self.assertEqual(self.api.post('/api/auth/delete-account/', {'confirm': 'nope', 'password': STRONG_PASSWORD}, format='json').status_code, 400)
        res = self.api.post('/api/auth/delete-account/', {'confirm': 'DELETE', 'password': STRONG_PASSWORD}, format='json')
        self.assertEqual(res.status_code, 200)
        self.user.refresh_from_db()
        self.assertFalse(self.user.is_active)
        self.assertIsNone(self.user.email)
        self.assertTrue(self.user.username.startswith('deleted_'))
        self.assertEqual(WithdrawalRequest.objects.filter(user=self.user).count(), 1)

    def test_delete_blocked_while_payout_pending(self):
        WithdrawalRequest.objects.create(user=self.user, amount=Decimal('300'), status='pending')
        res = self.api.post('/api/auth/delete-account/', {'confirm': 'DELETE', 'password': STRONG_PASSWORD}, format='json')
        self.assertEqual(res.status_code, 400)

    # ── fairness ──
    def test_full_pool_shared_between_real_winners_and_no_generated_winners(self):
        from app.models import FakeWinner
        day = timezone.localdate() - timedelta(days=1)
        a, b = make_user('wa'), make_user('wb')
        for u in (a, b):
            PickedNumber.objects.create(user=u, picked_number=8, watch_date=day)
        r = Result.objects.create(date=day, winning_number=8, prize_pool=Decimal('1000'))
        r.calculate_winners()
        r.status = 'announced'
        r.save()
        self.assertEqual(FakeWinner.objects.filter(result=r).count(), 0)
        self.assertEqual(Winner.objects.get(user=a).prize_amount, Decimal('555.56'))   # first picker: 25/45
        self.assertEqual(Winner.objects.get(user=b).prize_amount, Decimal('444.44'))   # second: 20/45
        self.assertEqual(r.total_distributed, Decimal('1000.00'))
        listed = self.api.get(f'/api/winners/by-date/?date={day.isoformat()}').data['winners']
        self.assertEqual(len(listed), 2)

    def test_winner_share_setting_is_respected_and_public(self):
        from app.security import save_settings
        save_settings({'WINNER_SHARE_PERCENT': 60}, by='t')
        day = timezone.localdate() - timedelta(days=2)
        PickedNumber.objects.create(user=self.user, picked_number=3, watch_date=day)
        r = Result.objects.create(date=day, winning_number=3, prize_pool=Decimal('100'))
        r.calculate_winners()
        self.assertEqual(Winner.objects.get(user=self.user).prize_amount, Decimal('60.00'))
        self.assertEqual(self.client.get('/api/app-config/').data['rules']['winner_share_percent'], 60)

    def test_withdrawal_history_includes_proof_fields(self):
        WithdrawalRequest.objects.create(user=self.user, amount=Decimal('300'), status='paid')
        row = self.api.get('/api/withdrawal-history/?all=1').data[0]
        self.assertIn('proof_url', row)
        self.assertIn('paid_at', row)

    # ── winners page (same list as admin Daily results, labelled) ──
    def test_winners_day_labels_real_and_generated_entries(self):
        from app.models import FakeWinner
        from app.security import save_settings
        day = timezone.localdate() - timedelta(days=3)
        PickedNumber.objects.create(user=self.user, picked_number=5, watch_date=day)
        r = Result.objects.create(date=day, winning_number=5, prize_pool=Decimal('100'))
        r.calculate_winners()
        r.status = 'announced'
        r.save()
        FakeWinner.objects.create(result=r, name='Sample Name', prize_amount=Decimal('50'), rank=1)

        d = self.api.get(f'/api/winners/day/?date={day.isoformat()}').data
        kinds = [w['kind'] for w in d['winners']]
        self.assertEqual(kinds, ['real', 'generated'])
        self.assertTrue(d['winners'][0]['is_you'])
        self.assertFalse(d['winners'][1]['credited'])
        self.assertEqual(d['totals']['real_winners'], 1)
        self.assertEqual(d['totals']['generated_entries'], 1)
        self.assertNotIn('user_id', d['winners'][0])

        save_settings({'SHOW_GENERATED_WINNERS': False}, by='t')
        d = self.api.get(f'/api/winners/day/?date={day.isoformat()}').data
        self.assertEqual([w['kind'] for w in d['winners']], ['real'])

    def test_winners_day_not_announced_and_bad_date(self):
        self.assertFalse(self.api.get('/api/winners/day/?date=2020-01-01').data['announced'])
        self.assertEqual(self.api.get('/api/winners/day/?date=nope').status_code, 400)


@override_settings(**TEST_SETTINGS)
class PresenceAndLiveUsersTests(BaseTestCase):
    def setUp(self):
        super().setUp()
        from rest_framework_simplejwt.tokens import RefreshToken
        self.RefreshToken = RefreshToken
        self.admin = CustomUser.objects.create_superuser(username='live_admin', email='la@example.com', password=STRONG_PASSWORD)
        self.alice = make_user('alice_live')
        self.bob = make_user('bob_live')

    def ping(self, user, event):
        return self.as_user(user).post('/api/presence/ping/', {'event': event}, format='json')

    def live(self, days=30):
        return self.as_user(self.admin).get(f'/api/admin/live-users/?days={days}')

    def test_ping_requires_login(self):
        self.assertEqual(self.client.post('/api/presence/ping/', {'event': 'open'}, format='json').status_code, 401)

    def test_open_heartbeat_background_cycle(self):
        from .models import AppVisit
        self.ping(self.alice, 'open')
        self.ping(self.alice, 'heartbeat')
        self.ping(self.alice, 'open')
        v = AppVisit.objects.get(user=self.alice)
        self.assertEqual(v.opens, 2)  # heartbeats don't count as opens
        self.assertEqual(self.live().data['summary']['active_now'], 1)

        self.ping(self.alice, 'background')
        self.assertEqual(self.live().data['summary']['active_now'], 0)
        self.assertEqual(self.live().data['summary']['today_visitors'], 1)  # still visited today

    def test_stale_users_are_not_active(self):
        from .models import AppVisit
        self.ping(self.bob, 'open')
        AppVisit.objects.filter(user=self.bob).update(last_seen=timezone.now() - timedelta(minutes=10))
        data = self.live().data
        self.assertEqual(data['summary']['active_now'], 0)
        self.assertEqual(data['active_users'], [])

    def test_admins_are_excluded(self):
        self.ping(self.admin, 'open')
        self.ping(self.alice, 'open')
        data = self.live().data
        self.assertEqual(data['summary']['active_now'], 1)
        self.assertEqual([u['id'] for u in data['active_users']], [self.alice.id])

    def test_logged_in_counts_unexpired_not_blacklisted_sessions(self):
        self.RefreshToken.for_user(self.alice)
        self.RefreshToken.for_user(self.alice)  # second device
        bob_token = self.RefreshToken.for_user(self.bob)
        self.RefreshToken.for_user(self.admin)
        s = self.live().data['summary']
        self.assertEqual((s['logged_in_users'], s['logged_in_sessions']), (2, 3))

        bob_token.blacklist()  # bob logged out
        s = self.live().data['summary']
        self.assertEqual((s['logged_in_users'], s['logged_in_sessions']), (1, 2))

    def test_daily_series_is_zero_filled(self):
        from .models import AppVisit
        today = timezone.localdate()
        AppVisit.objects.create(user=self.alice, date=today - timedelta(days=2), opens=3)
        AppVisit.objects.create(user=self.bob, date=today - timedelta(days=2), opens=1)
        self.ping(self.alice, 'open')
        data = self.live(7).data
        self.assertEqual(len(data['series']), 7)
        by_date = {r['date']: r for r in data['series']}
        self.assertEqual(by_date[(today - timedelta(days=2)).isoformat()]['visitors'], 2)
        self.assertEqual(by_date[(today - timedelta(days=2)).isoformat()]['opens'], 4)
        self.assertEqual(by_date[(today - timedelta(days=1)).isoformat()]['visitors'], 0)
        self.assertEqual(data['summary']['today_visitors'], 1)
        self.assertEqual(data['summary']['peak']['visitors'], 2)

    def test_live_users_is_admin_only(self):
        self.assertEqual(self.as_user(self.alice).get('/api/admin/live-users/').status_code, 403)

    def test_dashboard_overview_includes_live_counts(self):
        self.ping(self.alice, 'open')
        data = self.as_user(self.admin).get('/api/admin/dashboard/').data
        self.assertEqual(data['active_now'], 1)
        self.assertIn('logged_in_users', data)


@override_settings(**TEST_SETTINGS, GAME_DAILY_COINS_MIN=100, GAME_DAILY_COINS_MAX=100, GAME_FIRST_WIN_COINS=40,
                   GAME_WIN_COINS_MIN=5, GAME_WIN_COINS_MAX=30, GAME_PLAYTIME_BONUS_COINS=10)
class MiniGamesTests(BaseTestCase):
    def setUp(self):
        super().setUp()
        self.user = make_user('gamer')
        self.c = self.as_user(self.user)

    def start(self, slug='sixer-storm', mode='continue'):
        return self.c.post(f'/api/games/{slug}/start/', {'mode': mode}, format='json')

    def play(self, slug='sixer-storm', seconds=120, plan=None, mode='continue', **report):
        """Start a play, pretend it began `seconds` ago, then finish it."""
        from .models import GameSession
        sid = self.start(slug, mode).data['session']
        upd = {'started_at': timezone.now() - timedelta(seconds=seconds)}
        if plan is not None:
            upd['plan'] = plan
        GameSession.objects.filter(pk=sid).update(**upd)
        body = {'score': 50, 'duration': seconds, 'goal_met': False, 'collected': []}
        body.update(report)
        return self.c.post(f'/api/games/session/{sid}/finish/', body, format='json')

    def test_home_lists_seven_games(self):
        data = self.c.get('/api/games/').data
        self.assertEqual(len(data['games']), 7)
        self.assertEqual(data['wallet']['coins'], 0)
        self.assertEqual(data['wallet']['to_next'], 1000)

    def test_pickups_must_be_in_the_server_plan(self):
        plan = [{'id': 0, 'at': 60, 'value': 10}]
        r = self.play(plan=plan, collected=[0, 1, 7])   # 1 and 7 were never offered
        self.assertEqual(r.data['coins']['pickup'], 10)
        self.assertEqual(r.data['wallet']['coins'], 10)

    def test_pickup_before_its_time_is_ignored(self):
        r = self.play(seconds=20, plan=[{'id': 0, 'at': 90, 'value': 50}], collected=[0])
        self.assertEqual(r.data['coins']['total'], 0)

    def test_duration_cannot_exceed_server_clock(self):
        from .models import GameSession
        r = self.play(seconds=30, duration=5000, score=10**9)
        s = GameSession.objects.get(user=self.user)
        self.assertLessEqual(s.duration, 40)
        self.assertLess(r.data['score'], 1000)   # score clamped to a believable rate

    def test_first_win_of_the_day_pays_40_once_then_5_to_30(self):
        r1 = self.play(goal_met=True)
        self.assertEqual(r1.data['coins']['goal'], 40)
        self.assertTrue(r1.data['first_win'])
        for _ in range(2):
            r = self.play(goal_met=True)
            self.assertTrue(5 <= r.data['coins']['goal'] <= 30, r.data['coins'])
            self.assertFalse(r.data['first_win'])

    def test_first_win_bonus_is_once_a_day_across_all_games(self):
        self.assertEqual(self.play(slug='sixer-storm', goal_met=True).data['coins']['goal'], 40)
        r = self.play(slug='dune-drift-derby', goal_met=True)
        self.assertLessEqual(r.data['coins']['goal'], 30)

    def test_nothing_ever_pays_more_than_40(self):
        from .games import TOKEN_VALUES, _coin_plan
        self.assertLessEqual(max(v for v, _ in TOKEN_VALUES), 10)          # pickups stay small
        for _ in range(200):
            self.assertTrue(all(t['value'] <= 10 for t in _coin_plan(100)))
        for _ in range(4):
            self.assertLessEqual(self.play(goal_met=True).data['coins']['goal'], 40)

    def test_goal_too_fast_is_rejected(self):
        r = self.play(seconds=8, goal_met=True)
        self.assertEqual(r.data['coins']['goal'], 0)
        self.assertFalse(r.data['goal_met'])

    @override_settings(GAME_WIN_COINS_MIN=30, GAME_WIN_COINS_MAX=30)
    def test_daily_limit_stops_all_coins(self):
        got = [self.play(slug=slug, goal_met=True).data for slug in ('sixer-storm', 'dune-drift-derby', 'throttle-trail', 'feather-glide')]
        self.assertEqual([g['coins']['goal'] for g in got], [40, 30, 30, 0])   # 40 + 30 + 30 = the 100 limit
        self.assertTrue(got[2]['daily_cap_reached'])
        data = self.c.get('/api/games/').data
        self.assertEqual(data['wallet']['coins'], 100)
        self.assertFalse(data['today']['coins_open'])
        self.assertEqual(self.start().data['plan'], [])  # no tokens once the day is done
        r = self.play(seconds=1200, plan=[{'id': 0, 'at': 60, 'value': 10}], collected=[0])
        self.assertEqual(r.data['coins']['total'], 0)    # pickups and play-time bonus are inside the limit too

    def test_player_never_sees_the_limit_or_todays_total(self):
        leaks = ('limit', 'cap', 'earned', 'room', 'goal_coins', 'goal_reward_left_today')
        home = self.c.get('/api/games/').data
        start = self.start().data
        fin = self.play(goal_met=True).data

        def keys(obj):
            if isinstance(obj, dict):
                for k, v in obj.items():
                    yield k
                    yield from keys(v)
            elif isinstance(obj, list):
                for v in obj:
                    yield from keys(v)
        for payload in (home, start, fin):
            self.assertFalse(set(keys(payload)) & set(leaks), set(keys(payload)) & set(leaks))
        self.assertEqual(set(home['today']), {'coins_open', 'first_win_open', 'seconds_played'})

    def test_hidden_limit_is_per_player_per_day_and_in_range(self):
        from datetime import date
        from .games import daily_limit
        with override_settings(GAME_DAILY_COINS_MIN=80, GAME_DAILY_COINS_MAX=100):
            values = {daily_limit(uid, date(2026, 11, 20)) for uid in range(1, 200)}
            self.assertTrue(all(80 <= v <= 100 for v in values))
            self.assertGreater(len(values), 5)                                  # differs between players
            self.assertEqual(daily_limit(7, date(2026, 11, 20)), daily_limit(7, date(2026, 11, 20)))  # stable all day

    def test_finish_only_once(self):
        from .models import GameSession
        sid = self.start().data['session']
        GameSession.objects.filter(pk=sid).update(started_at=timezone.now() - timedelta(seconds=60))
        body = {'score': 5, 'duration': 60}
        self.assertEqual(self.c.post(f'/api/games/session/{sid}/finish/', body, format='json').status_code, 200)
        self.assertEqual(self.c.post(f'/api/games/session/{sid}/finish/', body, format='json').status_code, 409)

    def test_cannot_finish_another_users_session(self):
        sid = self.start().data['session']
        other = self.as_user(make_user('gamer2'))
        self.assertEqual(other.post(f'/api/games/session/{sid}/finish/', {'score': 1, 'duration': 30}, format='json').status_code, 404)

    def test_new_session_abandons_the_open_one(self):
        from .models import GameSession
        first = self.start().data['session']
        self.start()
        self.assertEqual(GameSession.objects.get(pk=first).status, 'abandoned')

    def test_playtime_bonus_once_per_day(self):
        coins = 0
        for _ in range(4):   # 4 x 20 min (the per-play maximum) = 80 min
            coins += self.play(seconds=1200).data['coins']['bonus']
        self.assertEqual(coins, 10)

    def test_stage_continue_and_new_game(self):
        self.assertEqual(self.play(goal_met=True).data['stage'], 2)
        self.assertEqual(self.start(mode='continue').data['stage'], 2)
        self.assertEqual(self.start(mode='new').data['stage'], 1)

    def test_scores_tracked(self):
        self.play(score=40)
        self.play(score=25)
        g = next(x for x in self.c.get('/api/games/').data['games'] if x['slug'] == 'sixer-storm')
        self.assertEqual((g['best_score'], g['last_score'], g['plays']), (40, 25, 2))

    def test_convert_needs_1000_and_credits_wallet(self):
        from .models import GameWallet
        self.assertEqual(self.c.post('/api/games/convert/', {}, format='json').status_code, 400)
        GameWallet.objects.update_or_create(user=self.user, defaults={'coins': 2350})
        r = self.c.post('/api/games/convert/', {}, format='json')
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.data['converted_coins'], 2000)
        self.assertEqual(r.data['rupees'], 20.0)
        self.assertEqual(r.data['wallet']['coins'], 350)
        self.user.wallet.refresh_from_db()
        self.assertEqual(self.user.wallet.available_balance, Decimal('20.00'))

    def test_requires_login(self):
        self.assertEqual(self.client.get('/api/games/').status_code, 401)

    def test_my_history(self):
        from .models import GameSession
        self.play(score=40, goal_met=True)
        self.play(score=25)
        self.play(slug='star-sweep', score=300)
        # one play two days ago, so the streak is broken by yesterday
        old = GameSession.objects.filter(user=self.user, game='star-sweep').first()
        GameSession.objects.filter(pk=old.pk).update(play_date=timezone.localdate() - timedelta(days=2))
        d = self.c.get('/api/games/history/?days=7').data
        self.assertEqual(len(d['daily']), 7)
        self.assertEqual(d['daily'][-1]['plays'], 2)
        self.assertEqual(d['daily'][-3]['plays'], 1)
        self.assertGreaterEqual(d['daily'][-1]['coins'], 30)
        self.assertEqual((d['totals']['plays'], d['totals']['goals_met'], d['totals']['streak_days']), (3, 1, 1))
        cricket = next(g for g in d['games'] if g['slug'] == 'sixer-storm')
        self.assertEqual((cricket['plays'], cricket['best_score'], cricket['recent_scores']), (2, 40, [40, 25]))
        self.assertEqual(len(d['recent']), 3)
        # only my own plays
        other = self.as_user(make_user('gamer_other'))
        self.assertEqual(other.get('/api/games/history/').data['totals']['plays'], 0)

    def test_clear_my_history(self):
        from .models import GameProgress, GameSession, GameWallet
        self.play(score=40, goal_met=True)
        self.play(slug='star-sweep', score=300)
        coins = GameWallet.objects.get(user=self.user).coins
        self.assertEqual(self.client.post('/api/games/history/clear/').status_code, 401)
        r = self.c.post('/api/games/history/clear/')
        self.assertEqual(r.status_code, 200)
        d = self.c.get('/api/games/history/?days=7').data
        self.assertIsNotNone(d['cleared_at'])
        self.assertEqual((d['totals']['plays'], d['totals']['coins_earned'], d['totals']['streak_days'], len(d['recent'])), (0, 0, 0, 0))
        self.assertEqual(sum(x['plays'] + x['coins'] for x in d['daily']), 0)
        self.assertTrue(all(g['plays'] == 0 and g['best_score'] == 0 and g['recent_scores'] == [] for g in d['games']))
        # nothing is deleted: coins, plays on record and hub progress are untouched
        self.assertEqual(GameWallet.objects.get(user=self.user).coins, coins)
        self.assertEqual(GameSession.objects.filter(user=self.user, status='finished').count(), 2)
        self.assertEqual(GameProgress.objects.get(user=self.user, game='sixer-storm').best_score, 40)
        # plays after the clear show up again
        self.play(score=12)
        d = self.c.get('/api/games/history/?days=7').data
        cricket = next(g for g in d['games'] if g['slug'] == 'sixer-storm')
        self.assertEqual((d['totals']['plays'], cricket['plays'], cricket['best_score'], cricket['recent_scores']), (1, 1, 12, [12]))


@override_settings(**TEST_SETTINGS, GAME_DAILY_COINS_MIN=100, GAME_DAILY_COINS_MAX=100, GAME_FIRST_WIN_COINS=40,
                   GAME_WIN_COINS_MIN=5, GAME_WIN_COINS_MAX=30, GAME_PLAYTIME_BONUS_COINS=10)
class AdminGamesTests(BaseTestCase):
    def setUp(self):
        super().setUp()
        from .models import GameSession, GameWallet
        self.GameSession, self.GameWallet = GameSession, GameWallet
        self.admin = self.as_user(CustomUser.objects.create_superuser(username='games_admin', email='ga@example.com', password=STRONG_PASSWORD))
        self.ann = make_user('ann_plays', first_name='Ann')
        self.ben = make_user('ben_plays')
        # ann: 3 cricket plays (one goal) + 1 race; ben: 1 cricket play
        self.play(self.ann, 'sixer-storm', score=40, goal_met=True)
        self.play(self.ann, 'sixer-storm', score=20)
        self.play(self.ann, 'sixer-storm', score=10)
        self.play(self.ann, 'dune-drift-derby', score=900)
        self.play(self.ben, 'sixer-storm', score=55)

    def play(self, user, slug, seconds=120, **report):
        c = self.as_user(user)
        sid = c.post(f'/api/games/{slug}/start/', {'mode': 'continue'}, format='json').data['session']
        self.GameSession.objects.filter(pk=sid).update(started_at=timezone.now() - timedelta(seconds=seconds), plan=[])
        body = {'score': 5, 'duration': seconds, 'goal_met': False, 'collected': []}
        body.update(report)
        return c.post(f'/api/games/session/{sid}/finish/', body, format='json')

    def test_admin_only(self):
        for url in ('/api/admin/games/', '/api/admin/games/players/', '/api/admin/games/plays/', '/api/admin/games/conversions/',
                    f'/api/admin/games/players/{self.ann.id}/'):
            self.assertEqual(self.as_user(self.ann).get(url).status_code, 403, url)

    def test_overview_ranks_most_played_and_totals(self):
        d = self.admin.get('/api/admin/games/').data
        self.assertEqual(d['summary']['total_plays'], 5)
        self.assertEqual(d['summary']['players'], 2)
        top = d['games'][0]
        self.assertEqual((top['slug'], top['plays'], top['players'], top['best_score']), ('sixer-storm', 4, 2, 55))
        self.assertEqual(top['best_by']['username'], 'ben_plays')
        self.assertEqual(top['share'], 80.0)
        self.assertEqual(len(d['games']), 7)
        self.assertGreaterEqual(d['summary']['coins_issued'], 30)     # ann's goal reward
        self.assertEqual(d['summary']['coins_outstanding'], d['summary']['coins_issued'])

    def test_players_list_search_and_favourite(self):
        d = self.admin.get('/api/admin/games/players/?sort=plays').data
        self.assertEqual([p['username'] for p in d['players']], ['ann_plays', 'ben_plays'])
        ann = d['players'][0]
        self.assertEqual((ann['plays'], ann['favourite']['slug'], ann['favourite']['plays']), (4, 'sixer-storm', 3))
        self.assertGreaterEqual(ann['coins'], 30)
        d = self.admin.get('/api/admin/games/players/?search=ben').data
        self.assertEqual([p['username'] for p in d['players']], ['ben_plays'])

    def test_player_detail(self):
        d = self.admin.get(f'/api/admin/games/players/{self.ann.id}/').data
        self.assertEqual(d['totals']['plays'], 4)
        self.assertEqual(d['totals']['goals_met'], 1)
        self.assertEqual(len(d['plays']), 4)
        self.assertEqual(d['games'][0]['slug'], 'sixer-storm')
        self.assertEqual(d['games'][0]['best_score'], 40)
        self.assertTrue(any(c['kind'] == 'goal' for c in d['coins']))
        self.assertEqual(self.admin.get('/api/admin/games/players/999999/').status_code, 404)

    def test_play_history_filters(self):
        d = self.admin.get('/api/admin/games/plays/').data
        self.assertEqual(len(d['plays']), 5)
        self.assertFalse(d['has_more'])
        d = self.admin.get('/api/admin/games/plays/?game=dune-drift-derby').data
        self.assertEqual([(p['user']['username'], p['score']) for p in d['plays']], [('ann_plays', 900)])
        self.assertEqual(len(self.admin.get('/api/admin/games/plays/?search=ben').data['plays']), 1)

    def test_new_views_admin_only(self):
        for url in ('/api/admin/games/day/', f'/api/admin/games/players/{self.ann.id}/plays/'):
            self.assertEqual(self.as_user(self.ann).get(url).status_code, 403, url)

    def test_day_view_lists_todays_players_with_time_and_coins(self):
        self.play(self.ben, 'hoop-blitz', seconds=600)            # ben now has the most time today
        d = self.admin.get('/api/admin/games/day/').data
        self.assertTrue(d['is_today'])
        self.assertEqual((d['summary']['players'], d['summary']['plays']), (2, 6))
        self.assertEqual(d['summary']['top_game']['slug'], 'sixer-storm')
        self.assertEqual(sum(d['hourly']), 6)
        self.assertEqual([p['username'] for p in d['players']], ['ben_plays', 'ann_plays'])
        ben, ann = d['players']
        self.assertEqual((ben['plays'], ben['games'][0]['slug']), (2, 'hoop-blitz'))
        self.assertGreater(ben['seconds'], ann['seconds'])
        self.assertEqual((ann['plays'], ann['best_score'], ann['goals_met']), (4, 900, 1))
        self.assertGreaterEqual(ann['coins'], 30)
        self.assertIn('phone', ann)
        self.assertTrue(ann['first_at'] <= ann['last_at'])
        d = self.admin.get('/api/admin/games/day/?sort=score').data
        self.assertEqual(d['players'][0]['username'], 'ann_plays')
        d = self.admin.get('/api/admin/games/day/?search=ann').data
        self.assertEqual([p['username'] for p in d['players']], ['ann_plays'])
        self.assertEqual(d['summary']['players'], 2)                 # summary is the whole day, not the search

    def test_day_view_other_day_and_bad_date(self):
        yesterday = (timezone.localdate() - timedelta(days=1)).isoformat()
        self.GameSession.objects.filter(user=self.ben).update(play_date=yesterday)
        d = self.admin.get(f'/api/admin/games/day/?date={yesterday}').data
        self.assertFalse(d['is_today'])
        self.assertEqual([p['username'] for p in d['players']], ['ben_plays'])
        self.assertEqual(self.admin.get('/api/admin/games/day/').data['previous']['players'], 1)
        self.assertEqual(self.admin.get('/api/admin/games/day/?date=17-11-2026').status_code, 400)

    def test_player_plays_date_and_game_filters(self):
        today = timezone.localdate()
        old = today - timedelta(days=3)
        first = self.GameSession.objects.filter(user=self.ann, game='dune-drift-derby').first()
        self.GameSession.objects.filter(pk=first.pk).update(play_date=old)
        url = f'/api/admin/games/players/{self.ann.id}/plays/'

        d = self.admin.get(url).data                                 # all time
        self.assertEqual((d['totals']['plays'], d['totals']['days_active']), (4, 2))
        self.assertEqual(d['first_played'], old.isoformat())
        self.assertEqual([x['date'] for x in d['daily']], [today.isoformat(), old.isoformat()])
        self.assertTrue(all('score' in p and 'coins' in p and 'date' in p for p in d['plays']))

        d = self.admin.get(f'{url}?from={today}&to={today}').data
        self.assertEqual((d['totals']['plays'], d['totals']['best_score']), (3, 40))
        self.assertGreaterEqual(d['totals']['coins'], 30)
        d = self.admin.get(f'{url}?from={old}&to={old}').data
        self.assertEqual([p['score'] for p in d['plays']], [900])
        d = self.admin.get(f'{url}?game=sixer-storm').data
        self.assertEqual((d['totals']['plays'], d['games'][0]['slug']), (3, 'sixer-storm'))

        self.assertEqual(self.admin.get(f'{url}?from={today}&to={old}').status_code, 400)
        self.assertEqual(self.admin.get(f'{url}?from=yesterday').status_code, 400)
        self.assertEqual(self.admin.get('/api/admin/games/players/999999/plays/').status_code, 404)

    def test_conversion_history(self):
        self.assertEqual(self.admin.get('/api/admin/games/conversions/').data['count'], 0)
        self.GameWallet.objects.filter(user=self.ben).update(coins=2100)
        self.as_user(self.ben).post('/api/games/convert/', {}, format='json')
        d = self.admin.get('/api/admin/games/conversions/').data
        self.assertEqual((d['count'], d['total_coins'], d['total_rupees']), (1, 2000, 20.0))
        row = d['conversions'][0]
        self.assertEqual((row['user']['username'], row['amount'], row['rupees']), ('ben_plays', -2000, 20.0))
        s = self.admin.get('/api/admin/games/').data['summary']
        self.assertEqual((s['coins_converted'], s['rupees_paid'], s['conversions']), (2000, 20.0, 1))
        d = self.admin.get(f'/api/admin/games/players/{self.ben.id}/').data
        self.assertEqual((d['rupees_converted'], d['money_balance'], len(d['conversions'])), (20.0, 20.0, 1))


@override_settings(**TEST_SETTINGS)
class PicksExportTests(BaseTestCase):
    def setUp(self):
        super().setUp()
        self.boss = CustomUser.objects.create_superuser(username='export_admin', email='ex@example.com', password=STRONG_PASSWORD)
        self.admin = self.as_user(self.boss)
        self.amy = make_user('amy_pick', first_name='Amy', last_name='Shah', email='amy@example.com')
        self.raj = make_user('raj_pick')
        today = timezone.localdate()
        self.d1, self.d2 = today - timedelta(days=2), today - timedelta(days=1)
        # day 1: announced, winning number 7 -> amy won, raj lost
        Result.objects.create(date=self.d1, winning_number=7, status='announced', prize_pool=Decimal('100'), total_winners=1, total_distributed=Decimal('50'))
        PickedNumber.objects.create(user=self.amy, picked_number=7, watch_date=self.d1, is_winner=True, prize_amount=Decimal('50'))
        PickedNumber.objects.create(user=self.raj, picked_number=12, watch_date=self.d1)
        # day 2: not announced yet -> pending
        PickedNumber.objects.create(user=self.amy, picked_number=33, watch_date=self.d2)
        # outside the range
        PickedNumber.objects.create(user=self.raj, picked_number=5, watch_date=today - timedelta(days=10))

    def link(self, **body):
        return self.admin.post('/api/admin/picks/export-link/', body, format='json')

    def download(self, start, end):
        r = self.link(**{'from': start.isoformat(), 'to': end.isoformat()})
        self.assertEqual(r.status_code, 200, r.data)
        url = r.data['url']
        return self.client.get(url[url.index('/api/'):])

    def test_workbook_contents(self):
        from io import BytesIO
        from openpyxl import load_workbook
        resp = self.download(self.d1, self.d2)
        self.assertEqual(resp.status_code, 200)
        self.assertIn('spreadsheetml', resp['Content-Type'])
        self.assertIn(f'picks_{self.d1}_to_{self.d2}.xlsx', resp['Content-Disposition'])
        wb = load_workbook(BytesIO(resp.content))
        self.assertEqual(wb.sheetnames, ['Picks', 'Users', 'By number', 'Daily results'])
        rows = list(wb['Picks'].iter_rows(min_row=2, values_only=True))
        self.assertEqual(len(rows), 3)   # the pick 10 days ago is excluded
        outcome = {(r[3], r[7]): (r[8], r[9], r[10]) for r in rows}
        self.assertEqual(outcome[('amy_pick', 7)], (7, 'Won', 50.0))
        self.assertEqual(outcome[('raj_pick', 12)], (7, 'Lost', 0.0))
        self.assertEqual(outcome[('amy_pick', 33)], (None, 'Pending', 0.0))
        self.assertEqual(rows[0][4], 'Amy Shah')
        users = {r[1]: r for r in wb['Users'].iter_rows(min_row=2, values_only=True) if r and r[0]}
        self.assertEqual(users['amy_pick'][6:10], (2, 1, 0, 1))      # picks, wins, losses, pending
        self.assertEqual(users['raj_pick'][6:10], (1, 0, 1, 0))
        self.assertEqual(users['amy_pick'][11], 50.0)
        days = [r for r in wb['Daily results'].iter_rows(min_row=2, values_only=True) if r and r[1] is not None or (r and r[4])]
        self.assertEqual(days[0][1:3], (7, 'Announced'))
        from .models import AdminAuditLog
        self.assertTrue(AdminAuditLog.objects.filter(action='picks_export', admin=self.boss).exists())

    def test_single_day_file_and_by_number_sheet(self):
        from io import BytesIO
        from openpyxl import load_workbook
        PickedNumber.objects.create(user=self.raj, picked_number=7, watch_date=self.d1, is_winner=True, prize_amount=Decimal('50'))
        resp = self.download(self.d1, self.d1)
        self.assertIn(f'picks_{self.d1}.xlsx', resp['Content-Disposition'])
        rows = list(load_workbook(BytesIO(resp.content))['By number'].iter_rows(min_row=2, values_only=True))
        top = rows[0]   # most-picked number first
        self.assertEqual(top[1:3], (7, 2))
        self.assertEqual(sorted(top[3].split(', ')), ['amy_pick', 'raj_pick'])
        self.assertIn('Amy Shah', top[4])
        self.assertEqual((top[5], top[6], top[7]), (7, 'Won', 50.0))
        self.assertEqual(rows[1][1:3] + rows[1][6:7], (12, 1, 'Lost'))

    def test_link_rows_count_and_validation(self):
        self.assertEqual(self.link(**{'from': self.d1.isoformat(), 'to': self.d2.isoformat()}).data['rows'], 3)
        self.assertEqual(self.link(**{'from': self.d2.isoformat(), 'to': self.d1.isoformat()}).status_code, 400)
        self.assertEqual(self.link(**{'from': 'bad', 'to': self.d1.isoformat()}).status_code, 400)
        self.assertEqual(self.link(**{'from': '2020-01-01', 'to': '2022-01-01'}).status_code, 400)

    def test_only_admins_get_links(self):
        r = self.as_user(self.amy).post('/api/admin/picks/export-link/', {'from': self.d1.isoformat(), 'to': self.d2.isoformat()}, format='json')
        self.assertEqual(r.status_code, 403)

    def test_bad_expired_or_demoted_token(self):
        from unittest import mock
        self.assertEqual(self.client.get('/api/admin/picks/export/?token=nope').status_code, 403)
        url = self.link(**{'from': self.d1.isoformat(), 'to': self.d2.isoformat()}).data['url']
        path = url[url.index('/api/'):]
        with mock.patch('app.picks_export.LINK_MAX_AGE', -1):
            self.assertEqual(self.client.get(path).status_code, 410)
        CustomUser.objects.filter(pk=self.boss.pk).update(is_superuser=False)
        self.assertEqual(self.client.get(path).status_code, 403)

    def test_empty_range_still_downloads(self):
        resp = self.download(timezone.localdate(), timezone.localdate())
        self.assertEqual(resp.status_code, 200)


class AdminAccountsAndBlockOwnershipTests(BaseTestCase):
    """Admins section, admin-only-self rules, block ownership and the user actions (edit/password/block/clear/delete)."""

    def setUp(self):
        super().setUp()
        self.boss = CustomUser.objects.create_superuser(username='boss', email='boss@example.com', password=STRONG_PASSWORD)
        self.other = CustomUser.objects.create_superuser(username='other_admin', email='oa@example.com', password=STRONG_PASSWORD)
        self.api = self.as_user(self.boss)
        self.api2 = self.as_user(self.other)
        self.user = make_user('plain_user', email='pu@example.com')

    # ── lists ──
    def test_admins_hidden_from_users_and_activity(self):
        names = [u['username'] for u in self.api.get('/api/admin/users/').data]
        self.assertIn('plain_user', names)
        self.assertNotIn('boss', names)
        self.assertNotIn('other_admin', names)
        directory = [u['username'] for u in self.api.get('/api/admin/activity/users/').data['users']]
        self.assertEqual(directory, ['plain_user'])
        feed_users = {e['user']['username'] for e in self.api.get('/api/admin/activity/').data['items']}
        self.assertNotIn('boss', feed_users)

    def test_admins_list_puts_me_first(self):
        res = self.api2.get('/api/admin/admins/')
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.data['admins'][0]['username'], 'other_admin')
        self.assertTrue(res.data['admins'][0]['is_me'])
        self.assertEqual({a['username'] for a in res.data['admins']}, {'boss', 'other_admin'})

    # ── adding admins ──
    def test_add_admin_requires_own_password(self):
        body = {'username': 'new_admin', 'password': 'An0ther!Pass', 'confirm_password': 'wrong'}
        self.assertEqual(self.api.post('/api/admin/admins/', body, format='json').status_code, 403)
        body['confirm_password'] = STRONG_PASSWORD
        res = self.api.post('/api/admin/admins/', body, format='json')
        self.assertEqual(res.status_code, 201, res.data)
        new = CustomUser.objects.get(username='new_admin')
        self.assertTrue(new.is_superuser and new.is_staff)
        self.assertEqual(new.admin_added_by, self.boss)
        self.assertTrue(Wallet.objects.filter(user=new).exists())
        self.assertEqual(self.as_user(self.user).post('/api/admin/admins/', body, format='json').status_code, 403)

    # ── admin passwords: only the admin themself ──
    def test_cannot_touch_other_admin(self):
        oid = self.other.id
        self.assertEqual(self.api.post(f'/api/admin/users/{oid}/set-password/', {'password': 'Hack3d!Pass'}, format='json').status_code, 403)
        self.assertEqual(self.api.post(f'/api/admin/users/{oid}/reset-link/', {}, format='json').status_code, 403)
        self.assertEqual(self.api.patch(f'/api/admin/users/{oid}/', {'email': 'mine@example.com'}, format='json').status_code, 403)
        self.assertEqual(self.api.patch(f'/api/admin/users/{oid}/', {'is_active': False}, format='json').status_code, 403)
        self.assertEqual(self.api.post(f'/api/admin/users/{oid}/clear-data/', {'types': ['spins'], 'confirm': 'other_admin'}, format='json').status_code, 403)
        self.assertEqual(self.api.delete('/api/admin/users/', {'user_id': oid}, format='json').status_code, 403)
        self.other.refresh_from_db()
        self.assertTrue(self.other.check_password(STRONG_PASSWORD))
        self.assertEqual(self.other.email, 'oa@example.com')

    def test_admin_changes_only_own_password_with_current(self):
        # the generic set-password tool refuses admins, even yourself
        self.assertEqual(self.api.post(f'/api/admin/users/{self.boss.id}/set-password/', {}, format='json').status_code, 403)
        bad = self.api.post('/api/admin/admins/me/password/', {'current_password': 'nope', 'new_password': 'N3w!Passw0rd'}, format='json')
        self.assertEqual(bad.status_code, 400)
        ok = self.api.post('/api/admin/admins/me/password/', {'current_password': STRONG_PASSWORD, 'new_password': 'N3w!Passw0rd'}, format='json')
        self.assertEqual(ok.status_code, 200, ok.data)
        self.assertIn('access', ok.data)
        self.boss.refresh_from_db()
        self.assertTrue(self.boss.check_password('N3w!Passw0rd'))
        self.other.refresh_from_db()
        self.assertTrue(self.other.check_password(STRONG_PASSWORD))

    # ── block ownership ──
    def test_only_blocking_admin_can_unblock(self):
        url = f'/api/admin/users/{self.user.id}/'
        res = self.api.patch(url, {'is_active': False}, format='json')
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.data['user']['blocked_by']['username'], 'boss')
        self.assertFalse(self.api2.get(url).data['user']['can_unblock'])
        denied = self.api2.patch(url, {'is_active': True}, format='json')
        self.assertEqual(denied.status_code, 403)
        self.assertIn('@boss', denied.data['error'])
        self.user.refresh_from_db()
        self.assertFalse(self.user.is_active)
        ok = self.api.patch(url, {'is_active': True}, format='json')
        self.assertEqual(ok.status_code, 200)
        self.user.refresh_from_db()
        self.assertTrue(self.user.is_active)
        self.assertIsNone(self.user.blocked_by)

    def test_block_from_deleted_admin_can_be_lifted_by_anyone(self):
        self.api.patch(f'/api/admin/users/{self.user.id}/', {'is_active': False}, format='json')
        self.boss.delete()
        self.assertEqual(self.api2.patch(f'/api/admin/users/{self.user.id}/', {'is_active': True}, format='json').status_code, 200)

    # ── the regular user actions still work ──
    def test_user_actions_edit_password_clear_delete(self):
        uid = self.user.id
        edit = self.api.patch(f'/api/admin/users/{uid}/', {'first_name': 'Plain', 'phone_number': '9876543210'}, format='json')
        self.assertEqual(edit.status_code, 200, edit.data)
        self.assertEqual(edit.data['user']['first_name'], 'Plain')
        pw = self.api.post(f'/api/admin/users/{uid}/set-password/', {}, format='json')
        self.assertEqual(pw.status_code, 200)
        self.user.refresh_from_db()
        self.assertTrue(self.user.check_password(pw.data['temporary_password']))
        link = self.api.post(f'/api/admin/users/{uid}/reset-link/', {}, format='json')
        self.assertEqual(link.status_code, 200)
        AdWatch.objects.create(user=self.user, watch_date=timezone.localdate(), is_completed=True)
        clear = self.api.post(f'/api/admin/users/{uid}/clear-data/', {'types': ['ad_watches'], 'confirm': 'plain_user'}, format='json')
        self.assertEqual(clear.status_code, 200)
        self.assertEqual(AdWatch.objects.filter(user=self.user).count(), 0)
        gone = self.api.delete('/api/admin/users/', {'user_id': uid}, format='json')
        self.assertEqual(gone.status_code, 200)
        self.assertFalse(CustomUser.objects.filter(pk=uid).exists())


class DrawTimingSettingsTests(BaseTestCase):
    def setUp(self):
        super().setUp()
        self.admin = CustomUser.objects.create_superuser(username='timer_admin', email='ta@example.com', password=STRONG_PASSWORD)
        self.api = self.as_user(self.admin)

    def test_result_time_with_minutes_controls_picking(self):
        from app.draw_service import picking_open
        res = self.api.put('/api/admin/settings/', {'changes': {
            'PICK_CLOSE_HOUR': 15, 'PICK_CLOSE_MINUTE': 30, 'RESULT_ANNOUNCE_HOUR': 15, 'RESULT_ANNOUNCE_MINUTE': 40}}, format='json')
        self.assertEqual(res.status_code, 200, res.data)
        tz = timezone.get_current_timezone()
        day = timezone.localdate()
        from datetime import datetime as dt, time as t
        self.assertTrue(picking_open(timezone.make_aware(dt.combine(day, t(15, 29)), tz)))
        self.assertFalse(picking_open(timezone.make_aware(dt.combine(day, t(15, 30)), tz)))
        cfg = self.client.get('/api/app-config/').data['rules']
        self.assertEqual(cfg['pick_close_time'], '15:30')
        self.assertEqual(cfg['result_time'], '15:40')
        self.assertNotIn('auto_draw', cfg)          # how results are announced is not public

    def test_results_never_reveal_how_the_number_was_chosen(self):
        from .models import Result
        Result.objects.create(date=timezone.localdate() - timedelta(days=1), winning_number=7, status='announced',
                              source='auto_random', prize_pool=Decimal('1500'))
        user = CustomUser.objects.create_user(username='res_u', email='res@example.com', password=STRONG_PASSWORD)
        api = APIClient()
        api.force_authenticate(user)
        for row in api.get('/api/results/history/').data['results']:
            self.assertNotIn('method', row)
        day = (timezone.localdate() - timedelta(days=1)).isoformat()
        self.assertNotIn('method', api.get(f'/api/winners/day/?date={day}').data)

    def test_auto_draw_cannot_be_before_result_time(self):
        res = self.api.put('/api/admin/settings/', {'changes': {
            'PICK_CLOSE_HOUR': 18, 'PICK_CLOSE_MINUTE': 0, 'RESULT_ANNOUNCE_HOUR': 17, 'RESULT_ANNOUNCE_MINUTE': 5}}, format='json')
        self.assertEqual(res.status_code, 400)
        self.assertIn('RESULT_ANNOUNCE_HOUR', res.data['errors'])


class DashboardEventTests(BaseTestCase):
    def setUp(self):
        super().setUp()
        self.admin = CustomUser.objects.create_superuser(username='ev_admin', email='ev@example.com', password=STRONG_PASSWORD)
        self.api = self.as_user(self.admin)
        self.user = make_user('ev_user', email='evu@example.com')

    def _png(self):
        import io as _io
        from PIL import Image as _Image
        from django.core.files.uploadedfile import SimpleUploadedFile
        buf = _io.BytesIO()
        _Image.new('RGBA', (300, 300), (255, 0, 0, 128)).save(buf, format='PNG')
        return SimpleUploadedFile('logo.png', buf.getvalue(), content_type='image/png')

    def _create(self, **over):
        now = timezone.now()
        data = {'title': 'Diwali Bonanza', 'subtitle': 'Double coins all week', 'theme': 'sunset', 'effect': 'confetti',
                'cta_label': 'Play now', 'cta_target': 'games',
                'start_at': (now - timedelta(hours=1)).isoformat(), 'end_at': (now + timedelta(days=2)).isoformat()}
        data.update(over)
        return self.api.post('/api/admin/events/', data, format='multipart')

    def test_create_with_image_and_user_sees_live_event(self):
        res = self._create(image=self._png())
        self.assertEqual(res.status_code, 201, res.data)
        self.assertEqual(res.data['event']['status'], 'live')
        self.assertTrue(res.data['event']['image'].endswith('.png'))  # transparency kept
        live = self.as_user(self.user).get('/api/events/')
        self.assertEqual([e['title'] for e in live.data['events']], ['Diwali Bonanza'])
        from app.models import DashboardEvent
        DashboardEvent.objects.get().image.delete(save=False)

    def test_scheduled_paused_and_ended_events_are_hidden_from_users(self):
        now = timezone.now()
        self._create(title='Later', start_at=(now + timedelta(days=1)).isoformat(), end_at=(now + timedelta(days=2)).isoformat())
        self._create(title='Paused', is_active='false')
        from app.models import DashboardEvent
        DashboardEvent.objects.create(title='Old', start_at=now - timedelta(days=3), end_at=now - timedelta(days=1))
        self.assertEqual(self.as_user(self.user).get('/api/events/').data['events'], [])
        counts = self.api.get('/api/admin/events/').data['counts']
        self.assertEqual(counts, {'live': 0, 'scheduled': 1, 'paused': 1, 'ended': 1})

    def test_validation_and_edit_and_delete(self):
        now = timezone.now()
        bad = self._create(title='', end_at=(now - timedelta(days=5)).isoformat())
        self.assertEqual(bad.status_code, 400)
        self.assertIn('title', bad.data['errors'])
        self.assertIn('end_at', bad.data['errors'])
        eid = self._create().data['event']['id']
        upd = self.api.patch(f'/api/admin/events/{eid}/', {'is_active': 'false', 'title': 'Renamed'}, format='multipart')
        self.assertEqual(upd.status_code, 200, upd.data)
        self.assertEqual(upd.data['event']['status'], 'paused')
        self.assertEqual(self.api.delete(f'/api/admin/events/{eid}/').status_code, 200)
        self.assertEqual(self.as_user(self.user).post('/api/admin/events/', {}, format='multipart').status_code, 403)


class RetentionResetAndDynamicSettingsTests(BaseTestCase):
    def setUp(self):
        super().setUp()
        self.admin = CustomUser.objects.create_superuser(username='ret_admin', email='ra@example.com', password=STRONG_PASSWORD)
        self.api = self.as_user(self.admin)
        self.user = make_user('ret_user', email='ru@example.com')

    def _age(self, model, field, obj, days):
        model.objects.filter(pk=obj.pk).update(**{field: timezone.now() - timedelta(days=days)})

    def test_old_history_removed_payments_and_transactions_kept(self):
        from app.models import CoinLedger, GameSession, LoginEvent
        from app.retention import run_retention
        old_game = GameSession.objects.create(user=self.user, game='hoop-blitz')
        new_game = GameSession.objects.create(user=self.user, game='hoop-blitz')
        self._age(GameSession, 'started_at', old_game, 40)
        pickup = CoinLedger.objects.create(user=self.user, amount=10, kind='pickup')
        convert = CoinLedger.objects.create(user=self.user, amount=-1000, kind='convert')
        self._age(CoinLedger, 'created_at', pickup, 40)
        self._age(CoinLedger, 'created_at', convert, 40)
        login = LoginEvent.objects.create(user=self.user)
        self._age(LoginEvent, 'created_at', login, 40)
        ad = AdWatch.objects.create(user=self.user, watch_date=timezone.localdate(), is_completed=True)
        self._age(AdWatch, 'watched_at', ad, 40)
        wr = WithdrawalRequest.objects.create(user=self.user, amount=Decimal('300'), status='paid')
        WithdrawalRequest.objects.filter(pk=wr.pk).update(created_at=timezone.now() - timedelta(days=90))
        old_day = timezone.localdate() - timedelta(days=60)
        PickedNumber.objects.create(user=self.user, picked_number=4, watch_date=old_day)  # picks are OFF by default

        run = run_retention('manual', by='test')
        self.assertEqual(run.status, 'done')
        self.assertEqual(run.deleted['games'], 1)
        self.assertFalse(GameSession.objects.filter(pk=old_game.pk).exists())
        self.assertTrue(GameSession.objects.filter(pk=new_game.pk).exists())
        self.assertFalse(CoinLedger.objects.filter(pk=pickup.pk).exists())
        self.assertTrue(CoinLedger.objects.filter(pk=convert.pk).exists())   # transaction kept
        self.assertFalse(LoginEvent.objects.filter(pk=login.pk).exists())
        self.assertFalse(AdWatch.objects.filter(pk=ad.pk).exists())
        self.assertTrue(WithdrawalRequest.objects.filter(pk=wr.pk).exists())  # payment kept
        self.assertTrue(PickedNumber.objects.filter(user=self.user, watch_date=old_day).exists())

    def test_admin_retention_preview_settings_and_run(self):
        from app.models import LoginEvent
        login = LoginEvent.objects.create(user=self.user)
        self._age(LoginEvent, 'created_at', login, 20)
        prev = self.api.get('/api/admin/retention/?days=10').data
        self.assertEqual(next(c for c in prev['categories'] if c['key'] == 'logins')['count'], 1)
        self.assertEqual(next(c for c in self.api.get('/api/admin/retention/').data['categories'] if c['key'] == 'logins')['count'], 0)
        bad = self.api.put('/api/admin/settings/', {'changes': {'DATA_RETENTION_CATEGORIES': 'logins,bogus'}}, format='json')
        self.assertEqual(bad.status_code, 400)
        ok = self.api.put('/api/admin/settings/', {'changes': {'DATA_RETENTION_DAYS': 10, 'DATA_RETENTION_CATEGORIES': ['logins']}}, format='json')
        self.assertEqual(ok.status_code, 200, ok.data)
        res = self.api.post('/api/admin/retention/', {}, format='json')
        self.assertEqual(res.status_code, 200, res.data)
        self.assertEqual(res.data['deleted'], {'logins': 1})
        self.assertEqual(self.as_user(self.user).post('/api/admin/retention/', {}, format='json').status_code, 403)

    def test_auto_run_once_per_day(self):
        from app.models import RetentionRun
        from app.retention import maybe_run_retention
        with self.settings(RETENTION_AUTORUN=True), mock.patch('app.retention.RUN_AFTER_HOUR', 0):
            self.assertTrue(maybe_run_retention(background=False))
            self.assertFalse(maybe_run_retention(background=False))
        self.assertEqual(RetentionRun.objects.filter(trigger='auto').count(), 1)

    def test_reset_all_settings(self):
        from app.security import conf
        self.api.put('/api/admin/settings/', {'changes': {'GAME_DAILY_COINS_MAX': 150, 'MAINTENANCE_MODE': True, 'APP_VERSION_NAME': '2.0.0'}}, format='json')
        listed = {c['key'] for c in self.api.get('/api/admin/settings/reset/').data['customized']}
        self.assertEqual(listed, {'GAME_DAILY_COINS_MAX', 'MAINTENANCE_MODE', 'APP_VERSION_NAME'})
        self.assertEqual(self.api.post('/api/admin/settings/reset/', {'confirm': 'nope'}, format='json').status_code, 400)
        res = self.api.post('/api/admin/settings/reset/', {'confirm': 'RESET'}, format='json')
        self.assertEqual(res.status_code, 200)
        self.assertEqual(set(res.data['reset']), listed)
        self.assertEqual(conf('GAME_DAILY_COINS_MAX'), 100)
        self.assertFalse(conf('MAINTENANCE_MODE'))
        self.assertEqual(self.api.get('/api/admin/settings/reset/').data['customized'], [])

    def test_dynamic_coin_limit_and_app_version(self):
        from app.games import _today_stats
        self.assertTrue(80 <= _today_stats(self.user)['limit'] <= 100)
        self.api.put('/api/admin/settings/', {'changes': {'GAME_DAILY_COINS_MIN': 120, 'GAME_DAILY_COINS_MAX': 120, 'APP_VERSION_NAME': '1.0.9'}}, format='json')
        self.assertEqual(_today_stats(self.user)['limit'], 120)
        self.assertEqual(self.client.get('/api/app-config/').data['app_version'], '1.0.9')

    def test_coin_ranges_must_be_low_to_high(self):
        r = self.api.put('/api/admin/settings/', {'changes': {'GAME_DAILY_COINS_MIN': 150}}, format='json')   # above max 100
        self.assertEqual(r.status_code, 400)
        r = self.api.put('/api/admin/settings/', {'changes': {'GAME_WIN_COINS_MIN': 20, 'GAME_WIN_COINS_MAX': 10}}, format='json')
        self.assertEqual(r.status_code, 400)
        r = self.api.put('/api/admin/settings/', {'changes': {'GAME_FIRST_WIN_COINS': 41}}, format='json')    # 40 is the ceiling
        self.assertEqual(r.status_code, 400)


class NotificationsRiskAnalyticsTests(BaseTestCase):
    def setUp(self):
        super().setUp()
        self.admin = CustomUser.objects.create_superuser(username='n_admin', email='na@example.com', password=STRONG_PASSWORD)
        self.api = self.as_user(self.admin)
        self.u1 = make_user('n_user1', email='n1@example.com')
        self.u2 = make_user('n_user2', email='n2@example.com')

    # ── notifications ──
    def test_broadcast_inbox_read_flow(self):
        res = self.api.post('/api/admin/notifications/', {'title': 'Big weekend', 'body': 'Double coins!', 'audience': 'all', 'target': 'games'}, format='json')
        self.assertEqual(res.status_code, 200, res.data)
        self.assertEqual(res.data['recipients'], 2)  # admins excluded
        c1 = self.as_user(self.u1)
        inbox = c1.get('/api/notifications/').data
        self.assertEqual(inbox['unread_count'], 1)
        self.assertEqual(inbox['items'][0]['title'], 'Big weekend')
        nid = inbox['items'][0]['id']
        self.assertEqual(c1.post('/api/notifications/read/', {'ids': [nid]}, format='json').data['unread_count'], 0)
        self.assertEqual(self.as_user(self.u2).get('/api/notifications/unread-count/').data['unread_count'], 1)
        hist = self.api.get('/api/admin/notifications/').data['history'][0]
        self.assertEqual((hist['recipients'], hist['read']), (2, 1))

    def test_segment_send_only_reaches_that_audience(self):
        res = self.api.post('/api/admin/notifications/', {'title': 'Hi', 'audience': 'users', 'usernames': 'n_user2'}, format='json')
        self.assertEqual(res.data['recipients'], 1)
        self.assertEqual(self.as_user(self.u1).get('/api/notifications/').data['items'], [])
        self.assertEqual(len(self.as_user(self.u2).get('/api/notifications/').data['items']), 1)
        bad = self.api.post('/api/admin/notifications/', {'title': '', 'audience': 'nope'}, format='json')
        self.assertEqual(bad.status_code, 400)
        self.assertEqual(self.as_user(self.u1).post('/api/admin/notifications/', {'title': 'x'}, format='json').status_code, 403)

    def test_payout_paid_creates_user_notice(self):
        from app.services import approve_withdrawal, mark_withdrawal_paid
        Wallet.objects.filter(user=self.u1).update(available_balance=Decimal('500'), total_earned=Decimal('500'))
        w = WithdrawalRequest.objects.create(user=self.u1, amount=Decimal('300'), status='pending')
        with self.captureOnCommitCallbacks(execute=True):
            mark_withdrawal_paid(w.id, self.admin)
        titles = [i['title'] for i in self.as_user(self.u1).get('/api/notifications/').data['items']]
        self.assertEqual(titles, ['Money sent! 🎉'])  # no separate "approved" when paid directly
        w2 = WithdrawalRequest.objects.create(user=self.u1, amount=Decimal('100'), status='pending')
        with self.captureOnCommitCallbacks(execute=True):
            approve_withdrawal(w2.id, self.admin)
        self.assertEqual(self.as_user(self.u1).get('/api/notifications/').data['items'][0]['title'], 'Withdrawal approved')

    def test_result_announcement_notifies_everyone_and_winner(self):
        from app.draw_service import _notify_result
        day = timezone.localdate() - timedelta(days=1)
        result = Result.objects.create(date=day, winning_number=7, prize_pool=Decimal('100'), status='announced')
        Winner.objects.create(user=self.u1, result=result, winning_number=7, prize_amount=Decimal('50'), credited=True)
        with self.captureOnCommitCallbacks(execute=True):
            _notify_result(result, day)
        t1 = [i['title'] for i in self.as_user(self.u1).get('/api/notifications/').data['items']]
        t2 = [i['title'] for i in self.as_user(self.u2).get('/api/notifications/').data['items']]
        self.assertIn('You won! 🏆', t1)
        self.assertIn('Result is out: #7', t1)
        self.assertEqual(t2, ['Result is out: #7'])

    # ── payout risk ──
    def test_risk_flags_shared_upi_and_new_account(self):
        Wallet.objects.filter(user=self.u1).update(upi_id='same@upi', total_earned=Decimal('400'))
        Wallet.objects.filter(user=self.u2).update(upi_id='SAME@upi')
        w = WithdrawalRequest.objects.create(user=self.u1, amount=Decimal('300'), status='pending')
        res = self.api.get(f'/api/admin/withdrawal/{w.id}/risk/')
        self.assertEqual(res.status_code, 200)
        keys = {s['key'] for s in res.data['signals']}
        self.assertTrue({'shared_upi', 'new_account'} <= keys, keys)
        self.assertEqual(res.data['level'], 'high')
        self.assertEqual(res.data['signals'][0]['users'][0]['username'], 'n_user2')
        listed = self.api.get('/api/admin/payment-requests/?status=pending').data['results'][0]
        self.assertEqual(listed['risk']['level'], 'high')

    def test_risk_low_for_established_clean_account(self):
        CustomUser.objects.filter(pk=self.u1.pk).update(date_joined=timezone.now() - timedelta(days=90))
        Wallet.objects.filter(user=self.u1).update(upi_id='clean@upi', total_earned=Decimal('900'))
        old = WithdrawalRequest.objects.create(user=self.u1, amount=Decimal('300'), status='paid')
        AdWatch.objects.create(user=self.u1, watch_date=timezone.localdate(), is_completed=True)
        w = WithdrawalRequest.objects.create(user=self.u1, amount=Decimal('300'), status='pending')
        self.u1.refresh_from_db()
        res = self.api.get(f'/api/admin/withdrawal/{w.id}/risk/')
        self.assertEqual(res.data['level'], 'low', res.data['signals'])
        self.assertIsNotNone(old)

    # ── analytics ──
    def test_analytics_shape_and_admin_only(self):
        AdWatch.objects.create(user=self.u1, watch_date=timezone.localdate(), is_completed=True)
        res = self.api.get('/api/admin/analytics/?days=7')
        self.assertEqual(res.status_code, 200)
        self.assertEqual(len(res.data['series']), 7)
        self.assertEqual(res.data['kpis']['ads'], 1)
        self.assertEqual(res.data['audience']['total_users'], 2)
        self.assertEqual(len(res.data['hours']), 24)
        self.assertEqual(res.data['funnel'][0]['users'], 2)
        self.assertEqual(self.as_user(self.u1).get('/api/admin/analytics/').status_code, 403)


class AdminWinnersTests(BaseTestCase):
    def setUp(self):
        super().setUp()
        self.admin = CustomUser.objects.create_superuser(username='w_admin', email='wa@example.com', password=STRONG_PASSWORD)
        self.api = self.as_user(self.admin)
        self.a = make_user('alpha', email='al@example.com')
        self.b = make_user('bravo', email='br@example.com')
        today = timezone.localdate()
        self.d1, self.d2, self.d3 = today - timedelta(days=40), today - timedelta(days=5), today - timedelta(days=1)
        r1 = Result.objects.create(date=self.d1, winning_number=7, prize_pool=Decimal('100'), status='announced', total_winners=1)
        r2 = Result.objects.create(date=self.d2, winning_number=9, prize_pool=Decimal('200'), status='announced', total_winners=2)
        Result.objects.create(date=self.d3, winning_number=3, prize_pool=Decimal('50'), status='announced', total_winners=0)
        Winner.objects.create(user=self.a, result=r1, winning_number=7, prize_amount=Decimal('100'), credited=True)
        Winner.objects.create(user=self.a, result=r2, winning_number=9, prize_amount=Decimal('100'), credited=True)
        Winner.objects.create(user=self.b, result=r2, winning_number=9, prize_amount=Decimal('100'), credited=False)

    def test_all_time_summary_and_list(self):
        d = self.api.get('/api/admin/winners/').data
        s = d['summary']
        self.assertEqual((s['winners'], s['unique_winners'], s['total_prize']), (3, 2, 300.0))
        self.assertEqual((s['draws_with_winners'], s['draws_announced'], s['draws_without_winners']), (2, 3, 1))
        self.assertEqual((s['pending'], s['pending_amount']), (1, 100.0))
        self.assertEqual(d['items'][0]['date'], self.d2.isoformat())  # newest first
        alpha = next(i for i in d['items'] if i['username'] == 'alpha')
        self.assertEqual(alpha['total_wins'], 2)

    def test_date_range_and_filters(self):
        frm = (timezone.localdate() - timedelta(days=7)).isoformat()
        d = self.api.get(f'/api/admin/winners/?from={frm}&to={timezone.localdate().isoformat()}').data
        self.assertEqual(d['summary']['winners'], 2)
        self.assertEqual(self.api.get('/api/admin/winners/?status=pending').data['summary']['winners'], 1)
        self.assertEqual(self.api.get('/api/admin/winners/?number=7').data['summary']['winners'], 1)
        self.assertEqual(self.api.get('/api/admin/winners/?repeat=1').data['summary']['unique_winners'], 1)
        self.assertEqual(self.api.get('/api/admin/winners/?search=brav').data['items'][0]['username'], 'bravo')
        self.assertEqual(self.api.get('/api/admin/winners/?min_prize=50&max_prize=10').status_code, 400)

    def test_draws_and_top_views(self):
        draws = self.api.get('/api/admin/winners/?view=draws').data['items']
        self.assertEqual([(x['winning_number'], x['winners'], x['pending']) for x in draws], [(9, 2, 1), (7, 1, 0)])
        top = self.api.get('/api/admin/winners/?view=top').data['items']
        self.assertEqual((top[0]['username'], top[0]['wins'], top[0]['total']), ('alpha', 2, 200.0))
        self.assertEqual(self.as_user(self.a).get('/api/admin/winners/').status_code, 403)


class AxesLoginLockoutTests(BaseTestCase):
    """django-axes: wrong passwords are counted per account, on the app login and the Django admin website."""

    def setUp(self):
        super().setUp()
        self.user = make_user('locky', email='locky@example.com')

    def login(self, login_input, password):
        return self.client.post('/api/auth/login/', {'login_input': login_input, 'password': password}, format='json')

    def test_lock_follows_the_account_not_the_typed_name(self):
        for _ in range(4):
            self.assertEqual(self.login('locky', 'wrong').status_code, 401)
        self.assertEqual(self.login('locky', 'wrong').status_code, 429)  # the 5th wrong password locks it
        cache.clear()  # drop the app's own per-identifier lock + rate limits: only axes remains
        # Switching to the email (a different identifier) must not get around the lock.
        res = self.login('locky@example.com', STRONG_PASSWORD)
        self.assertEqual(res.status_code, 429)
        self.assertIn('Too many failed attempts', res.json()['message'])
        self.assertEqual(res['Retry-After'], '900')

    def test_successful_login_resets_the_count(self):
        for _ in range(3):
            self.login('locky', 'wrong')
        self.assertEqual(self.login('locky', STRONG_PASSWORD).status_code, 200)
        cache.clear()  # reset the 7/min login rate limit; axes keeps its own count in the database
        for _ in range(4):
            self.login('locky', 'wrong')
        self.assertEqual(self.login('locky', STRONG_PASSWORD).status_code, 200)

    def test_other_accounts_are_not_affected(self):
        make_user('neighbour')
        for _ in range(5):
            self.login('locky', 'wrong')
        self.assertEqual(self.login('neighbour', STRONG_PASSWORD).status_code, 200)

    def test_unknown_account_still_fails_normally(self):
        self.assertEqual(self.login('nobody_here', 'whatever').status_code, 401)

    def test_django_admin_site_login_is_locked_too(self):
        from django.conf import settings as dj_settings
        from django.test import Client
        CustomUser.objects.create_superuser(username='siteboss', email='sb@example.com', password=STRONG_PASSWORD)
        url = '/' + dj_settings.ADMIN_URL + 'login/'
        browser = Client()
        for _ in range(5):
            browser.post(url, {'username': 'siteboss', 'password': 'wrong'})
        res = browser.post(url, {'username': 'siteboss', 'password': STRONG_PASSWORD})
        self.assertEqual(res.status_code, 429)


class AdminIPAllowlistTests(BaseTestCase):
    def setUp(self):
        super().setUp()
        self.boss = CustomUser.objects.create_superuser(username='ipboss', email='ip@example.com', password=STRONG_PASSWORD)

    @override_settings(ADMIN_API_ALLOWED_IPS=['10.0.0.0/8', '203.0.113.7'])
    def test_admin_api_only_from_listed_ips(self):
        api = self.as_user(self.boss)
        res = api.get('/api/admin/admins/', REMOTE_ADDR='198.51.100.1')
        self.assertEqual(res.status_code, 403)
        self.assertEqual(api.get('/api/admin/admins/', REMOTE_ADDR='10.20.30.40').status_code, 200)
        self.assertEqual(api.get('/api/admin/admins/', REMOTE_ADDR='203.0.113.7').status_code, 200)
        # Normal user endpoints are never limited by the admin list.
        self.assertNotEqual(api.get('/api/app-config/', REMOTE_ADDR='198.51.100.1').status_code, 403)

    @override_settings(ADMIN_SITE_ALLOWED_IPS=['10.0.0.1'])
    def test_admin_site_hidden_from_other_ips(self):
        from django.conf import settings as dj_settings
        from django.test import Client
        url = '/' + dj_settings.ADMIN_URL + 'login/'
        self.assertEqual(Client(REMOTE_ADDR='198.51.100.1').get(url).status_code, 404)
        self.assertEqual(Client(REMOTE_ADDR='10.0.0.1').get(url).status_code, 200)

    def test_no_list_means_no_limit(self):
        self.assertEqual(self.as_user(self.boss).get('/api/admin/admins/', REMOTE_ADDR='198.51.100.1').status_code, 200)


class AdminDeleteOwnAccountTests(BaseTestCase):
    URL = '/api/admin/admins/me/delete/'

    def setUp(self):
        super().setUp()
        self.boss = CustomUser.objects.create_superuser(username='delboss', email='db@example.com', password=STRONG_PASSWORD)
        self.api = self.as_user(self.boss)

    def test_last_admin_cannot_delete_themself(self):
        res = self.api.post(self.URL, {'password': STRONG_PASSWORD, 'confirm': 'DELETE'}, format='json')
        self.assertEqual(res.status_code, 409)
        self.boss.refresh_from_db()
        self.assertTrue(self.boss.is_superuser and self.boss.is_active)

    def test_needs_password_and_confirmation(self):
        CustomUser.objects.create_superuser(username='second', email='s@example.com', password=STRONG_PASSWORD)
        self.assertEqual(self.api.post(self.URL, {'password': STRONG_PASSWORD, 'confirm': 'nope'}, format='json').status_code, 400)
        res = self.api.post(self.URL, {'password': 'wrong', 'confirm': 'DELETE'}, format='json')
        self.assertEqual(res.status_code, 400)
        self.assertIn('password', res.data['errors'])
        self.boss.refresh_from_db()
        self.assertTrue(self.boss.is_superuser)

    def test_delete_own_account(self):
        from .models import AdminAuditLog
        other = CustomUser.objects.create_superuser(username='second', email='s@example.com', password=STRONG_PASSWORD)
        victim = make_user('was_blocked')
        victim.is_active = False
        victim.blocked_by = self.boss
        victim.save()

        res = self.api.post(self.URL, {'password': STRONG_PASSWORD, 'confirm': 'delete'}, format='json')
        self.assertEqual(res.status_code, 200, res.data)

        self.boss.refresh_from_db()
        self.assertFalse(self.boss.is_active or self.boss.is_superuser or self.boss.is_staff)
        self.assertEqual(self.boss.username, f'deleted_{self.boss.pk}')
        self.assertIsNone(self.boss.email)
        self.assertFalse(self.boss.has_usable_password())
        # Users they blocked stay blocked, but any remaining admin may now unblock them.
        victim.refresh_from_db()
        self.assertFalse(victim.is_active)
        self.assertIsNone(victim.blocked_by_id)
        self.assertTrue(AdminAuditLog.objects.filter(action='admin.delete_self', admin_username='delboss').exists())
        # The deleted admin can't sign in, and is gone from the admin list.
        login = self.client.post('/api/auth/login/', {'login_input': 'db@example.com', 'password': STRONG_PASSWORD}, format='json')
        self.assertEqual(login.status_code, 401)
        names = {a['username'] for a in self.as_user(other).get('/api/admin/admins/').data['admins']}
        self.assertEqual(names, {'second'})

    def test_regular_users_cannot_use_it(self):
        user = make_user('regular')
        self.assertEqual(self.as_user(user).post(self.URL, {'password': STRONG_PASSWORD, 'confirm': 'DELETE'}, format='json').status_code, 403)


class DynamicProtectionSettingsTests(BaseTestCase):
    """Admin › Settings › Attack protection: changes apply at once, no restart."""

    def setUp(self):
        super().setUp()
        self.boss = CustomUser.objects.create_superuser(username='protboss', email='pb@example.com', password=STRONG_PASSWORD)
        self.admin = self.as_user(self.boss)
        self.user = make_user('dyn', email='dyn@example.com')

    def save(self, **changes):
        res = self.admin.put('/api/admin/settings/', {'changes': changes}, format='json')
        self.assertEqual(res.status_code, 200, res.data)
        return res

    def login(self, password):
        return self.client.post('/api/auth/login/', {'login_input': 'dyn', 'password': password}, format='json')

    def test_protection_settings_are_listed_for_admins(self):
        keys = {s['key'] for s in self.admin.get('/api/admin/settings/').data['settings'] if s['group'] == 'protection'}
        self.assertTrue({'LOGIN_LOCKOUT_ENABLED', 'LOGIN_LOCKOUT_ATTEMPTS', 'FLOOD_API_PER_MINUTE', 'CROWDSEC_BLOCKING', 'BLOCKED_IPS'} <= keys)

    def test_lockout_attempts_follow_the_setting(self):
        self.save(LOGIN_LOCKOUT_ATTEMPTS=3)
        for _ in range(2):
            self.assertEqual(self.login('wrong').status_code, 401)
        self.assertEqual(self.login('wrong').status_code, 429)

    def test_lockout_can_be_switched_off(self):
        self.save(LOGIN_LOCKOUT_ENABLED=False)
        for _ in range(6):
            self.assertEqual(self.login('wrong').status_code, 401)
            cache.delete('throttle_login_127.0.0.1')
        cache.clear()
        self.assertEqual(self.login(STRONG_PASSWORD).status_code, 200)

    def test_lock_minutes_in_message(self):
        self.save(LOGIN_LOCKOUT_ATTEMPTS=3, LOGIN_LOCKOUT_MINUTES=45)
        for _ in range(3):
            res = self.login('wrong')
        self.assertIn('45 minutes', res.json()['message'])
        self.assertEqual(res['Retry-After'], str(45 * 60))

    def test_flood_limit_follows_the_setting(self):
        self.save(FLOOD_SIGNIN_PER_MINUTE=5)
        res = [self.client.post('/api/auth/forgot-password/', {'email': 'x@example.com'}, format='json', REMOTE_ADDR='45.33.20.9') for _ in range(6)]
        self.assertEqual(res[-1].status_code, 429)
        self.assertIn('Too many requests. Please wait', res[-1].json()['message'])  # from the flood limiter
        self.assertTrue(res[-1].has_header('Retry-After'))
        # Other IPs are not affected.
        self.assertNotEqual(self.client.post('/api/auth/forgot-password/', {'email': 'x@example.com'}, format='json', REMOTE_ADDR='45.33.20.10').status_code, 429)

    def test_flood_limit_off(self):
        self.save(FLOOD_LIMIT_ENABLED=False, FLOOD_SIGNIN_PER_MINUTE=5)
        codes = {self.client.get('/api/app-config/', REMOTE_ADDR='45.33.20.9').status_code for _ in range(8)}
        self.assertNotIn(429, codes)

    def test_blocked_and_trusted_ips(self):
        self.save(BLOCKED_IPS='198.51.100.0/24')
        res = self.client.get('/api/app-config/', REMOTE_ADDR='198.51.100.77')
        self.assertEqual(res.status_code, 403)
        self.assertEqual(self.client.get('/api/app-config/', REMOTE_ADDR='203.0.113.5').status_code, 200)
        # Trusted wins: un-block one address inside the blocked range.
        self.save(TRUSTED_IPS='198.51.100.77')
        self.assertEqual(self.client.get('/api/app-config/', REMOTE_ADDR='198.51.100.77').status_code, 200)

    def test_ip_lists_are_validated_and_tidied(self):
        bad = self.admin.put('/api/admin/settings/', {'changes': {'BLOCKED_IPS': '1.2.3.4, not-an-ip'}}, format='json')
        self.assertEqual(bad.status_code, 400)
        self.assertIn('BLOCKED_IPS', bad.data['errors'])
        self.save(BLOCKED_IPS='1.2.3.4\n10.0.0.0/8 1.2.3.4')
        from .security import conf
        self.assertEqual(conf('BLOCKED_IPS'), '1.2.3.4, 10.0.0.0/8')

    @override_settings(CROWDSEC_LAPI_URL='http://crowdsec:8080', CROWDSEC_BOUNCER_KEY='k')
    def test_crowdsec_blocking_switch(self):
        banned = mock.Mock(status_code=200, json=lambda: [{'type': 'ban', 'value': '45.33.10.66'}])
        with mock.patch('requests.get', return_value=banned) as get:
            # Switched off (default): CrowdSec isn't even asked.
            self.assertEqual(self.client.get('/api/app-config/', REMOTE_ADDR='45.33.10.66').status_code, 200)
            get.assert_not_called()
            self.save(CROWDSEC_BLOCKING=True)
            self.assertEqual(self.client.get('/api/app-config/', REMOTE_ADDR='45.33.10.66').status_code, 403)
        # CrowdSec down -> fail open (nobody blocked).
        cache.clear()
        with mock.patch('requests.get', side_effect=ConnectionError('down')):
            self.assertEqual(self.client.get('/api/app-config/', REMOTE_ADDR='45.33.10.67').status_code, 200)

    def test_settings_changes_are_audited(self):
        from .models import AdminAuditLog
        self.save(FLOOD_API_PER_MINUTE=900)
        self.assertTrue(AdminAuditLog.objects.filter(action='settings.update', summary__contains='FLOOD_API_PER_MINUTE').exists())

    def test_flood_limit_ignores_internal_addresses(self):
        # e.g. NUM_PROXIES missing: everyone appears as the nginx container's private IP.
        self.save(FLOOD_SIGNIN_PER_MINUTE=5)
        codes = {self.client.post('/api/auth/forgot-password/', {'email': 'x@example.com'}, format='json', REMOTE_ADDR='172.18.0.5').status_code for _ in range(8)}
        self.assertNotIn(429, codes)


@override_settings(ADMOB_SSV_AD_UNITS=['1234567890'])
class AdMobServerSideVerificationTests(BaseTestCase):
    """Rewards need Google's signed confirmation (AdMob SSV) when ADS_REQUIRE_SERVER_CHECK is on."""

    def setUp(self):
        super().setUp()
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        self.key = ec.generate_private_key(ec.SECP256R1())
        pem = self.key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
        patcher = mock.patch('app.ad_ssv.get_keys', return_value={'3335741209': pem})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.user = make_user('watcher')
        self.api = self.as_user(self.user)
        self.boss = CustomUser.objects.create_superuser(username='ssvboss', email='ssv@example.com', password=STRONG_PASSWORD)

    def require(self, on=True):
        res = self.as_user(self.boss).put('/api/admin/settings/', {'changes': {'ADS_REQUIRE_SERVER_CHECK': on}}, format='json')
        self.assertEqual(res.status_code, 200, res.data)

    def callback_query(self, tx='tx1', user_id=None, key_id='3335741209', tamper=False):
        import base64
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
        uid = self.user.pk if user_id is None else user_id
        message = (f'ad_network=5450213213286189855&ad_unit=1234567890&reward_amount=1&reward_item=Reward'
                   f'&timestamp=1700000000000&transaction_id={tx}&user_id={uid}')
        sig = base64.urlsafe_b64encode(self.key.sign(message.encode(), ec.ECDSA(hashes.SHA256()))).decode().rstrip('=')
        if tamper:
            message = message.replace('reward_amount=1', 'reward_amount=100')
        return f'{message}&signature={sig}&key_id={key_id}'

    def google_calls(self, **kw):
        return self.client.get('/api/ads/ssv/?' + self.callback_query(**kw))

    def watch(self, retry=False):
        return self.api.post('/api/ads/record-watch/', {'ad_duration': 60, 'is_completed': True, 'retry': retry}, format='json')

    # ── the callback ──
    def test_valid_callback_is_stored_once(self):
        from .models import AdRewardVerification
        self.assertEqual(self.google_calls().status_code, 200)
        again = self.google_calls()
        self.assertEqual(again.status_code, 200)
        self.assertTrue(again.data.get('duplicate'))
        self.assertEqual(AdRewardVerification.objects.filter(user=self.user).count(), 1)

    def test_forged_or_tampered_callbacks_are_rejected(self):
        from .models import AdRewardVerification
        self.assertEqual(self.google_calls(tamper=True).status_code, 403)
        self.assertEqual(self.google_calls(tx='tx9', key_id='999').status_code, 403)  # unknown key
        self.assertEqual(self.client.get('/api/ads/ssv/?transaction_id=x&user_id=1').status_code, 403)  # unsigned
        self.assertFalse(AdRewardVerification.objects.exists())

    def test_parameters_after_the_signature_are_rejected(self):
        from .models import AdRewardVerification
        signed = self.callback_query(tx='t1', user_id=999999)
        for extra in (f'&user_id={self.user.pk}', '&transaction_id=other', '&signature=x', '&ad_unit=1'):
            self.assertEqual(self.client.get(f'/api/ads/ssv/?{signed}{extra}').status_code, 403, extra)
        self.assertFalse(AdRewardVerification.objects.exists())

    @override_settings(ADMOB_SSV_AD_UNITS=['777'])
    def test_other_publishers_ad_units_never_count(self):
        from .models import AdRewardVerification
        res = self.google_calls()
        self.assertEqual(res.status_code, 200)  # the AdMob console's "Verify URL" needs a 200
        self.assertTrue(res.data['ignored'])
        self.assertFalse(AdRewardVerification.objects.exists())

    # ── rewards ──
    def test_without_confirmation_no_reward(self):
        self.require()
        res = self.watch()
        self.assertEqual(res.status_code, 202)
        self.assertTrue(res.data['pending_verification'])
        self.assertFalse(AdWatch.objects.filter(user=self.user).exists())

    def test_confirmed_ad_is_rewarded_once(self):
        self.require()
        self.google_calls(tx='a1')
        res = self.watch()
        self.assertEqual(res.status_code, 201, res.data)
        self.assertTrue(res.data['verified'])
        watch = AdWatch.objects.get(user=self.user)
        self.assertTrue(watch.ssv_verified)
        # The same confirmation can't pay twice.
        self.assertEqual(self.watch().status_code, 202)
        self.assertEqual(AdWatch.objects.filter(user=self.user).count(), 1)

    def test_late_confirmation_gives_the_reward_and_app_retry_sees_it(self):
        self.require()
        self.assertEqual(self.watch().status_code, 202)          # app asks first
        self.assertEqual(self.watch(retry=True).status_code, 202)  # still waiting
        self.google_calls(tx='late1')                            # Google's call arrives
        self.assertTrue(AdWatch.objects.filter(user=self.user, ssv_verified=True).exists())
        res = self.watch(retry=True)                             # app's next retry learns it worked
        self.assertEqual(res.status_code, 201, res.data)
        self.assertEqual(AdWatch.objects.filter(user=self.user).count(), 1)

    def test_confirmation_for_someone_else_does_not_count(self):
        other = make_user('other_watcher')
        self.require()
        self.google_calls(tx='o1', user_id=other.pk)
        self.assertEqual(self.watch().status_code, 202)

    def test_old_confirmations_expire(self):
        from .models import AdRewardVerification
        self.require()
        self.google_calls(tx='old1')
        AdRewardVerification.objects.update(received_at=timezone.now() - timedelta(hours=3))
        self.assertEqual(self.watch().status_code, 202)

    def test_switch_off_keeps_the_old_behaviour(self):
        res = self.watch()
        self.assertEqual(res.status_code, 201)
        self.assertFalse(res.data['verified'])

    def test_admin_sees_confirmation_status(self):
        self.google_calls(tx='s1')
        data = self.as_user(self.boss).get('/api/admin/settings/').data
        self.assertEqual(data['ad_ssv']['last_24h'], 1)
        self.assertIsNotNone(data['ad_ssv']['last_received'])


@override_settings(MEDIA_ROOT=__import__('tempfile').mkdtemp())
class PaymentProofNamingTests(BaseTestCase):
    def test_uploaded_proof_gets_a_random_name(self):
        import re
        from django.core.files.uploadedfile import SimpleUploadedFile
        from .models import PaymentProof
        user = make_user('payee')
        w = WithdrawalRequest.objects.create(user=user, amount=Decimal('300.00'), status='approved')
        proof = PaymentProof.objects.create(withdrawal=w, proof_file=SimpleUploadedFile('Screenshot_20260617_222631.jpg', b'x'))
        self.assertRegex(proof.proof_file.name, r'^payment_proofs/[0-9a-f]{32}\.jpg$')
        self.assertNotIn('Screenshot', proof.proof_file.name)


class NoPersonalDataLeakTests(BaseTestCase):
    def test_referral_list_does_not_reveal_friends_emails(self):
        referrer = make_user('inviter', email='inviter@example.com')
        friend = make_user('friend', email='private.friend@example.com', phone_number='9999999999')
        Referral.objects.create(referrer=referrer, referred_user=friend)
        res = self.as_user(referrer).get('/api/referral/referred-users/')
        self.assertEqual(res.status_code, 200)
        body = json.dumps(res.data, default=str)
        self.assertIn('friend', body)
        self.assertNotIn('private.friend@example.com', body)
        self.assertNotIn('9999999999', body)

    def test_profile_never_returns_password_hash(self):
        user = make_user('hashcheck', email='h@example.com')
        body = json.dumps(self.as_user(user).get('/api/auth/profile/').data, default=str)
        self.assertNotIn(user.password, body)
        self.assertNotIn('pbkdf2', body)
        self.assertNotIn('md5$', body)


class ProfessionalErrorMessageTests(BaseTestCase):
    """Users never see database / queue / Python error text - only a professional message."""

    LEAKY = ('OperationalError', 'connection refused', 'Traceback', 'psycopg', 'redis', 'NoneType',
             'Given token', 'credentials were not provided', 'line ', '.py')

    def assertClean(self, res, status_code, wanted):
        self.assertEqual(res.status_code, status_code)
        self.assertEqual(res['Content-Type'].split(';')[0], 'application/json')
        body = res.content.decode()
        for bad in self.LEAKY:
            self.assertNotIn(bad.lower(), body.lower(), f'leaked "{bad}"')
        data = json.loads(body)
        self.assertEqual(data['error'], wanted)
        self.assertEqual(data['message'], wanted)

    def test_database_outage_shows_busy_message(self):
        from django.db import OperationalError
        boom = OperationalError('could not connect to server: Connection refused. Is the server running on host "db" (172.18.0.3)?')
        with mock.patch('app.account_api.settings_payload', side_effect=boom), self.assertLogs('app.errors', 'ERROR'):
            res = self.client.get('/api/app-config/')
        self.assertClean(res, 503, 'Our service is busy right now. Please try again in a moment.')

    def test_code_crash_shows_generic_message(self):
        with mock.patch('app.account_api.settings_payload', side_effect=AttributeError("'NoneType' object has no attribute 'redis'")), \
                self.assertLogs('app.errors', 'ERROR'):
            res = self.client.get('/api/app-config/')
        self.assertClean(res, 500, 'Something went wrong on our side. Please try again in a moment.')

    def test_expired_or_missing_login(self):
        self.assertClean(self.client.get('/api/wallet/'), 401, 'Your session has expired. Please log in again.')
        res = self.client.get('/api/wallet/', HTTP_AUTHORIZATION='Bearer not.a.real.token')
        self.assertClean(res, 401, 'Your session has expired. Please log in again.')

    def test_no_access_and_not_found(self):
        user = make_user('plainjoe')
        self.assertClean(self.as_user(user).get('/api/admin/users/'), 403, 'You don’t have access to this.')
        self.assertClean(self.client.get('/api/does-not-exist/'), 404, 'We couldn’t find what you were looking for.')

    @override_settings(DEBUG=True)
    def test_crash_outside_drf_is_clean_even_with_debug_on(self):
        from django.test import Client
        with mock.patch('app.security.conf', side_effect=RuntimeError('redis.exceptions.ConnectionError: Error 111')), \
                self.assertLogs('app.errors', 'ERROR'):
            res = Client(raise_request_exception=False).get('/api/app-config/')
        self.assertClean(res, 500, 'Something went wrong on our side. Please try again in a moment.')


@mock.patch('app.views.is_picking_time_open', return_value=True)
class ExtraPicksAndPrizeTests(BaseTestCase):
    """Spin-wheel extra picks -> several numbers -> who wins and how much."""

    def setUp(self):
        super().setUp()
        self.today = timezone.localdate()
        self.admin_api = self.as_user(make_user('drawadmin', is_superuser=True, is_staff=True))

    def player_with_extra(self, name, chances):
        user = make_user(name)
        ExtraPickChance.objects.create(user=user, earned_date=self.today, total_chances=chances,
                                       ads_required=chances * 2, ads_watched=chances * 2)
        self.watch_ads(user, 2 + chances * 2)
        return user, self.as_user(user)

    def announce(self, number, pool='300.00'):
        Result.objects.update_or_create(date=self.today, defaults={'prize_pool': Decimal(pool)})
        self.admin_api.post('/api/admin/set-winning-number/', {'winning_number': number}, format='json')
        with mock.patch('app.draw_service.picking_open', return_value=False):
            res = self.admin_api.post('/api/admin/announce-winners/', format='json')
        self.assertEqual(res.status_code, 200, res.data)

    def test_lucky_number_among_three_picks_wins(self, _):
        x, api = self.player_with_extra('x_player', 2)
        for n in (10, 44, 77):
            self.assertEqual(api.post('/api/pick-number/', {'picked_number': n}, format='json').status_code, 200)
        self.announce(44)
        self.assertEqual(Winner.objects.filter(user=x).count(), 1)
        self.assertEqual(Wallet.objects.get(user=x).available_balance, Decimal('300.00'))

    def test_same_number_cannot_be_picked_twice(self, _):
        x, api = self.player_with_extra('dup_player', 2)
        self.assertEqual(api.post('/api/pick-number/', {'picked_number': 44}, format='json').status_code, 200)
        res = api.post('/api/pick-number/', {'picked_number': 44}, format='json')
        self.assertEqual(res.status_code, 400)
        self.assertIn('already picked #44', res.json()['error'])
        # the refused attempt did not use up an extra pick
        self.assertEqual(ExtraPickChance.objects.get(user=x).used_chances, 0)
        self.assertEqual(api.post('/api/pick-number/', {'picked_number': 45}, format='json').status_code, 200)

    def test_prize_is_shared_per_person_not_per_pick(self, _):
        # Old data / any path that left duplicate picks must still pay one share per person.
        cheat = make_user('cheater')
        honest = make_user('honest')
        for _i in range(3):
            PickedNumber.objects.create(user=cheat, picked_number=44, watch_date=self.today)
        PickedNumber.objects.create(user=honest, picked_number=44, watch_date=self.today)
        self.announce(44, pool='300.00')
        self.assertEqual(Winner.objects.filter(user=cheat).count(), 1)
        # one share per person, ranked by first pick: 2 winners -> 25:20 of 300
        self.assertEqual(Wallet.objects.get(user=cheat).available_balance, Decimal('166.67'))
        self.assertEqual(Wallet.objects.get(user=honest).available_balance, Decimal('133.33'))
        result = Result.objects.get(date=self.today)
        self.assertEqual(result.total_winners, 2)
        self.assertEqual(result.total_distributed, Decimal('300.00'))

    def test_no_matching_pick_no_reward(self, _):
        x, api = self.player_with_extra('loser', 1)
        for n in (5, 6):
            api.post('/api/pick-number/', {'picked_number': n}, format='json')
        self.announce(44)
        self.assertFalse(Winner.objects.filter(user=x).exists())
        self.assertEqual(Wallet.objects.get(user=x).available_balance, Decimal('0'))


@mock.patch('app.views.is_picking_time_open', return_value=True)
class PickStatusTests(BaseTestCase):
    def test_status_reports_extra_picks_and_numbers(self, _):
        user = make_user('status_user')
        today = timezone.localdate()
        ExtraPickChance.objects.create(user=user, earned_date=today, total_chances=2, ads_required=4, ads_watched=4)
        self.watch_ads(user, 6)
        api = self.as_user(user)
        s = api.get('/api/pick-number/status/').json()
        self.assertEqual((s['allowed_picks'], s['picks_used'], s['submitted_numbers']), (3, 0, []))
        for n in (3, 44):
            api.post('/api/pick-number/', {'picked_number': n}, format='json')
        s = api.get('/api/pick-number/status/').json()
        self.assertEqual((s['allowed_picks'], s['picks_used'], s['submitted_numbers']), (3, 2, [3, 44]))

    def test_locked_extra_picks_not_counted(self, _):
        user = make_user('locked_user')
        ExtraPickChance.objects.create(user=user, earned_date=timezone.localdate(), total_chances=1, ads_required=2, ads_watched=0)
        self.assertEqual(self.as_user(user).get('/api/pick-number/status/').json()['allowed_picks'], 1)


@mock.patch('app.views.is_picking_time_open', return_value=True)
class PerPickUnlockTests(BaseTestCase):
    """Each spin-wheel extra pick unlocks after its own ads, not all at once."""

    def setUp(self):
        super().setUp()
        self.today = timezone.localdate()
        self.user = make_user('unlocker')
        self.api = self.as_user(self.user)

    def pick(self, n):
        return self.api.post('/api/pick-number/', {'picked_number': n}, format='json')

    def watch(self, count):
        for _i in range(count):
            res = self.api.post('/api/ads/record-watch/', {'ad_duration': 60, 'is_completed': True}, format='json')
            self.assertEqual(res.status_code, 201, res.data)
        return res

    def test_model_math(self, _):
        e = ExtraPickChance(user=self.user, earned_date=self.today, total_chances=2, ads_required=4)
        for watched, unlocked, to_next in ((0, 0, 2), (1, 0, 1), (2, 1, 2), (3, 1, 1), (4, 2, 0), (9, 2, 0)):
            e.ads_watched = watched
            self.assertEqual((e.unlocked_chances, e.ads_to_next_unlock), (unlocked, to_next), watched)
        e.used_chances = 1
        e.ads_watched = 4
        self.assertEqual(e.ready_chances, 1)
        self.assertEqual(ExtraPickChance(total_chances=1, ads_required=0).unlocked_chances, 1)  # no ads needed

    def test_first_extra_pick_unlocks_before_the_second(self, _):
        ExtraPickChance.objects.create(user=self.user, earned_date=self.today, total_chances=2, ads_required=4)
        self.watch(2)                                   # the 2 normal daily ads
        self.assertEqual(self.pick(10).status_code, 200)
        res = self.pick(20)
        self.assertEqual(res.status_code, 400)
        self.assertIn('Watch 2 more ad(s) to unlock your next extra pick', res.json()['error'])

        res = self.watch(2)                             # 2 extra ads -> extra pick #1 unlocked
        self.assertEqual((res.data['extra_ready_picks'], res.data['extra_ads_to_next']), (1, 2))
        status = self.api.get('/api/pick-number/status/').json()
        self.assertEqual((status['allowed_picks'], status['extra_unlocked'], status['extra_ads_to_next']), (2, 1, 2))
        self.assertEqual(self.pick(20).status_code, 200)
        self.assertIn('Watch 2 more ad(s)', self.pick(30).json()['error'])

        self.watch(1)
        self.assertIn('Watch 1 more ad(s)', self.pick(30).json()['error'])
        res = self.watch(1)                             # 4 extra ads -> extra pick #2 unlocked
        self.assertEqual((res.data['extra_ready_picks'], res.data['extra_ads_to_next']), (1, 0))
        self.assertEqual(self.pick(30).status_code, 200)
        self.assertEqual(self.pick(40).json()['error'], 'No pick chances remaining today.')

    def test_spin_message_says_each_unlocks(self, _):
        with mock.patch('app.views.random.random', return_value=0.99):  # 2 extra picks
            res = self.api.post('/api/spin/', format='json')
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.data['message'], 'You won 2 extra picks! Each one unlocks after 2 ads.')


class AdminWalletsTests(BaseTestCase):
    """Admin › Wallets: sort, quick filters, balance range, summary."""

    def setUp(self):
        super().setUp()
        self.api = self.as_user(make_user('walletadmin', is_superuser=True, is_staff=True))
        self.rich = self.player('rich', '450.00', earned='900.00', withdrawn='450.00')
        self.mid = self.player('mid', '120.00', earned='120.00')
        self.broke = self.player('broke', '0.00')
        self.blocked = self.player('gone', '30.00', is_active=False)

    def player(self, name, balance, earned='0', withdrawn='0', **extra):
        user = make_user(name, **extra)
        Wallet.objects.filter(user=user).update(available_balance=Decimal(balance),
                                                total_earned=Decimal(earned), total_withdrawn=Decimal(withdrawn))
        return user

    def get(self, **params):
        res = self.api.get('/api/admin/users-wallets/', params)
        self.assertEqual(res.status_code, 200, res.data)
        return res.data

    def names(self, data):
        return [u['username'] for u in data['users']]

    def test_default_sort_is_highest_balance_and_admins_are_left_out(self):
        data = self.get()
        self.assertEqual(self.names(data), ['rich', 'mid', 'gone', 'broke'])
        self.assertEqual(self.names(self.get(sort='balance_low'))[0], 'broke')
        self.assertEqual(self.names(self.get(sort='withdrawn_high'))[0], 'rich')

    def test_quick_filters(self):
        self.assertEqual(self.names(self.get(status='eligible')), ['rich'])  # min withdrawal 300
        self.assertEqual(self.names(self.get(status='zero')), ['broke'])
        self.assertEqual(self.names(self.get(status='blocked')), ['gone'])
        self.assertEqual(set(self.names(self.get(status='has_balance'))), {'rich', 'mid', 'gone'})
        WithdrawalRequest.objects.create(user=self.mid, amount=Decimal('100.00'))
        self.assertEqual(self.names(self.get(status='pending')), ['mid'])

    def test_balance_range_and_search(self):
        self.assertEqual(self.names(self.get(min='100', max='200')), ['mid'])
        self.assertEqual(self.names(self.get(search='ric')), ['rich'])
        self.assertEqual(self.names(self.get(min='abc')), ['rich', 'mid', 'gone', 'broke'])  # bad input ignored

    def test_summary(self):
        WithdrawalRequest.objects.create(user=self.mid, amount=Decimal('100.00'))
        s = self.get(status='has_balance')['summary']
        self.assertEqual(s['users'], 4)
        self.assertEqual(s['total_balance'], 600.0)
        self.assertEqual(s['with_balance'], 3)
        self.assertEqual(s['eligible'], 1)
        self.assertEqual(s['eligible_amount'], 450.0)
        self.assertEqual(s['pending_withdrawals'], 1)
        self.assertEqual(s['top'], {'username': 'rich', 'balance': 450.0})
        self.assertEqual(s['matched_users'], 3)

    def test_paging(self):
        for i in range(25):
            self.player(f'p{i:02d}', '1.00')
        first = self.get()
        self.assertEqual(len(first['users']), 20)
        self.assertTrue(first['has_more'])
        second = self.get(page=2)
        self.assertEqual(len(second['users']), 9)
        self.assertFalse(second['has_more'])

    def test_players_cannot_see_wallets(self):
        res = self.as_user(self.mid).get('/api/admin/users-wallets/')
        self.assertEqual(res.status_code, 403)

    # ── Excel export ──
    def download(self, **filters):
        link = self.api.post('/api/admin/users-wallets/export-link/', filters, format='json')
        self.assertEqual(link.status_code, 200, link.data)
        resp = APIClient().get(link.data['url'])  # browser download: no JWT
        self.assertEqual(resp.status_code, 200)
        self.assertIn('spreadsheetml', resp['Content-Type'])
        from io import BytesIO
        from openpyxl import load_workbook
        return link.data, load_workbook(BytesIO(resp.content))

    def test_export_all_wallets(self):
        WithdrawalRequest.objects.create(user=self.mid, amount=Decimal('100.00'))
        info, wb = self.download()
        self.assertEqual(info['rows'], 4)
        self.assertEqual(wb.sheetnames, ['Wallets', 'Summary'])
        rows = list(wb['Wallets'].iter_rows(min_row=2, values_only=True))
        body, total = rows[:-1], rows[-1]
        self.assertEqual([r[2] for r in body], ['rich', 'mid', 'gone', 'broke'])  # highest balance first
        rich = body[0]
        self.assertEqual(rich[7:12], ('Active', 450.0, 900.0, 450.0, 'Yes'))
        self.assertEqual(body[1][12], 100.0)          # payout waiting
        self.assertEqual(body[2][7], 'Blocked')
        self.assertEqual(total[2], 'TOTAL')
        self.assertEqual(total[8], 600.0)
        from .models import AdminAuditLog
        self.assertTrue(AdminAuditLog.objects.filter(action='payout.wallets_export').exists())

    def test_export_follows_filters(self):
        info, wb = self.download(status='has_balance', sort='balance_low', max='200')
        self.assertEqual(info['rows'], 2)
        names = [r[2] for r in wb['Wallets'].iter_rows(min_row=2, values_only=True)][:-1]
        self.assertEqual(names, ['gone', 'mid'])

    def test_export_link_is_admin_only_and_signed(self):
        self.assertEqual(self.as_user(self.mid).post('/api/admin/users-wallets/export-link/', {}, format='json').status_code, 403)
        self.assertEqual(APIClient().get('/api/admin/users-wallets/export/?token=forged').status_code, 403)
        link = self.api.post('/api/admin/users-wallets/export-link/', {}, format='json').data['url']
        with mock.patch('app.admin_wallets.LINK_MAX_AGE', -1):
            self.assertEqual(APIClient().get(link).status_code, 410)


class AppEmailTests(BaseTestCase):
    """Roz Pick emails: security, money, good news, admin alerts, opt-out, brand."""

    def setUp(self):
        super().setUp()
        mail.outbox.clear()
        self.user = make_user('mailer_user', email='player@example.com', first_name='Asha')

    def subjects(self, to=None):
        return [m.subject for m in mail.outbox if to is None or to in m.to]

    def test_codes_are_branded_roz_pick_with_html(self):
        self.client.post('/api/auth/forgot-password/', {'email': 'player@example.com'}, format='json')
        m = mail.outbox[-1]
        self.assertIn('Roz Pick', m.subject)
        self.assertIn(OTP.objects.get().code, m.body)
        self.assertNotIn('AdDraw', m.subject + m.body + m.alternatives[0][0])
        self.assertIn('Roz Pick', m.from_email)

    def test_password_reset_and_change_send_security_alert(self):
        self.client.post('/api/auth/forgot-password/', {'email': 'player@example.com'}, format='json')
        self.client.post('/api/auth/reset-password/', {'email': 'player@example.com', 'code': OTP.objects.get().code,
                                                       'new_password': 'An0ther!Strong'}, format='json')
        self.assertTrue(any('password was changed' in s for s in self.subjects()))
        mail.outbox.clear()
        self.user.refresh_from_db()
        api = self.as_user(self.user)
        res = api.post('/api/auth/change-password/', {'current_password': 'An0ther!Strong', 'new_password': 'Thi3d!Strong'}, format='json')
        self.assertEqual(res.status_code, 200)
        self.assertEqual(len(mail.outbox), 1)
        self.assertIn('other devices were signed out', mail.outbox[0].body)

    def test_sign_out_everywhere_mail(self):
        self.as_user(self.user).post('/api/auth/logout-all/', {}, format='json')
        self.assertTrue(any('signed out of all other devices' in s for s in self.subjects('player@example.com')))

    def test_new_device_login_alert_only_for_unknown_device(self):
        def login(device):
            return self.client.post('/api/auth/login/', {'login_input': 'mailer_user', 'password': STRONG_PASSWORD},
                                    format='json', HTTP_X_DEVICE_NAME=device)
        self.assertEqual(login('Pixel 7').status_code, 200)     # first ever sign-in: no alert
        self.assertEqual(login('Pixel 7').status_code, 200)     # same phone: no alert
        self.assertEqual(self.subjects(), [])
        login('Redmi Note 12')
        self.assertEqual(len(mail.outbox), 1)
        self.assertIn('New sign-in', mail.outbox[0].subject)
        self.assertIn('Redmi Note 12', mail.outbox[0].body)

    def test_welcome_on_new_account(self):
        from .serializers import create_user_account
        create_user_account({'username': 'newbie', 'email': 'newbie@example.com'}, raw_password=STRONG_PASSWORD)
        self.assertTrue(any('Welcome' in s for s in self.subjects('newbie@example.com')))

    @override_settings(SUPPORT_EMAILS=['ops@example.com'])
    def test_withdrawal_requested_and_approved(self):
        from .services import approve_withdrawal, create_withdrawal_request
        Wallet.objects.filter(user=self.user).update(available_balance=Decimal('500.00'), upi_id='asha@upi')
        w = create_withdrawal_request(self.user, Decimal('300.00'))
        self.assertTrue(any('Withdrawal request received' in s for s in self.subjects('player@example.com')))
        admin_mail = [m for m in mail.outbox if 'ops@example.com' in m.to]
        self.assertEqual(len(admin_mail), 1)
        self.assertIn('asha@upi', admin_mail[0].body)
        approve_withdrawal(w.pk, make_user('payadmin', is_superuser=True))
        self.assertTrue(any('Withdrawal approved' in s for s in self.subjects('player@example.com')))

    def _payout(self):
        from .services import create_withdrawal_request
        Wallet.objects.filter(user=self.user).update(available_balance=Decimal('500.00'), upi_id='asha@upi')
        w = create_withdrawal_request(self.user, Decimal('300.00'))
        mail.outbox.clear()
        return w, self.as_user(make_user('payboss', is_superuser=True, is_staff=True))

    def _upload_proof(self, w, api):
        from django.core.files.uploadedfile import SimpleUploadedFile
        with tempfile.TemporaryDirectory() as root, override_settings(MEDIA_ROOT=root):
            return api.post(f'/api/admin/withdrawal/{w.pk}/upload-proof/',
                            {'proof_file': SimpleUploadedFile('proof.pdf', b'%PDF-1.4 test')}, format='multipart')

    def test_withdrawal_paid_mail_has_text_html_and_proof(self):
        w, api = self._payout()
        res = self._upload_proof(w, api)
        self.assertEqual(res.status_code, 201, res.content)
        self.assertTrue(res.data['email_sent'])
        self.assertEqual(len(mail.outbox), 1)
        m = mail.outbox[0]
        self.assertEqual(m.to, ['player@example.com'])
        self.assertIn('Withdrawal paid – ₹300', m.subject)
        self.assertIn('asha@upi', m.body)
        self.assertNotIn('<', m.body)  # real plain text
        self.assertEqual(m.alternatives[0][1], 'text/html')
        self.assertIn('proof is attached', m.body)
        self.assertEqual([tuple(a) for a in m.attachments],
                         [(f'payment-proof-{w.pk}.pdf', b'%PDF-1.4 test', 'application/pdf')])
        # replacing the proof later does not email again
        res = self._upload_proof(w, api)
        self.assertEqual(res.status_code, 201, res.content)
        self.assertFalse(res.data['email_sent'])
        self.assertEqual(len(mail.outbox), 1)

    def test_withdrawal_paid_mail_without_readable_proof_still_goes_out(self):
        from . import mailer
        from .models import PaymentProof
        w, _ = self._payout()
        with self.assertLogs('app.mailer', 'ERROR'):
            self.assertTrue(mailer.withdrawal_paid(w, PaymentProof(withdrawal=w, proof_file='payment_proofs/gone.png')))
        self.assertEqual(mail.outbox[0].attachments, [])
        self.assertNotIn('attached', mail.outbox[0].body)

    def test_withdrawal_rejected_mail(self):
        w, api = self._payout()
        res = api.post(f'/api/admin/withdrawal/{w.pk}/reject/', {'reason': 'UPI <b>name</b> mismatch'}, format='json')
        self.assertEqual(res.status_code, 200, res.content)
        self.assertTrue(res.data['email_sent'])
        m = mail.outbox[0]
        self.assertIn('Withdrawal not approved – ₹300', m.subject)
        self.assertIn('Reason: UPI <b>name</b> mismatch', m.body)
        self.assertIn('UPI &lt;b&gt;name&lt;/b&gt; mismatch', m.alternatives[0][0])

    def test_withdrawal_rejected_mail_without_reason_or_address(self):
        w, api = self._payout()
        self.assertEqual(api.post(f'/api/admin/withdrawal/{w.pk}/reject/', {}, format='json').status_code, 200)
        self.assertNotIn('Reason:', mail.outbox[0].body)
        mail.outbox.clear()
        CustomUser.objects.filter(pk=self.user.pk).update(email='')
        WithdrawalRequest.objects.filter(pk=w.pk).update(status='pending')
        res = api.post(f'/api/admin/withdrawal/{w.pk}/reject/', {}, format='json')
        self.assertFalse(res.data['email_sent'])
        self.assertEqual(mail.outbox, [])

    def test_payout_mail_failure_is_logged_and_does_not_break_the_payout(self):
        w, api = self._payout()
        with mock.patch('app.mail_outbox.EmailMultiAlternatives.send', side_effect=OSError('smtp down')), \
                self.assertLogs('app.mail_outbox', 'WARNING'):
            self.assertEqual(self._upload_proof(w, api).status_code, 201)
        self.assertEqual(WithdrawalRequest.objects.get(pk=w.pk).status, 'paid')

    @override_settings(EMAIL_ASYNC=True)
    def test_payout_mails_do_not_wait_for_the_mail_server(self):
        w, api = self._payout()
        with mock.patch('app.mail_outbox.threading.Thread') as thread, \
                mock.patch('app.mail_outbox.connection'), mock.patch('app.mail_outbox.transmit') as transmit:
            with self.captureOnCommitCallbacks(execute=True):
                api.post(f'/api/admin/withdrawal/{w.pk}/reject/', {'reason': 'x'}, format='json')
            transmit.assert_not_called()
            thread.assert_called_once()
            thread.call_args.kwargs['target'](*thread.call_args.kwargs['args'])
            transmit.assert_called_once()

    @override_settings(SUPPORT_EMAILS=['ops@example.com'])
    def test_support_message_mail(self):
        res = self.as_user(self.user).post('/api/support/', {
            'email': 'me@example.com', 'message': 'Line one\n<script>x</script>'}, format='json')
        self.assertEqual(res.status_code, 200, res.content)
        m = mail.outbox[0]
        self.assertEqual(m.to, ['ops@example.com'])
        self.assertIn('@mailer_user', m.subject)
        self.assertIn('Line one\n<script>x</script>', m.body)
        self.assertIn('me@example.com', m.body)
        self.assertNotIn('<script>', m.alternatives[0][0])

    @override_settings(SUPPORT_EMAILS=['ops@example.com'], EMAIL_ASYNC=True)
    def test_support_and_reset_link_report_real_failures(self):
        admin = self.as_user(make_user('linkboss', is_superuser=True, is_staff=True))
        with mock.patch('app.mail_outbox.EmailMultiAlternatives.send', side_effect=OSError('smtp down')):
            res = self.as_user(self.user).post('/api/support/', {'message': 'hello'}, format='json')
            self.assertEqual(res.status_code, 500)
            res = admin.post(f'/api/admin/users/{self.user.pk}/reset-link/', {'send_email': True}, format='json')
            self.assertEqual(res.status_code, 502)

    def test_reset_link_mail_is_branded_and_clickable(self):
        admin = self.as_user(make_user('linkboss', is_superuser=True, is_staff=True))
        link = admin.post(f'/api/admin/users/{self.user.pk}/reset-link/', {'send_email': True}, format='json').data['link']
        self.assertIn(link, mail.outbox[0].body)
        self.assertIn(f'href="{link}"', mail.outbox[0].alternatives[0][0])

    def test_referral_bonus_and_withdrawal_ready(self):
        from .services import credit_wallet, process_referral_bonus
        self.user.referral_id = 'ASHA1'
        self.user.save()
        friend = make_user('friend', email='friend@example.com')
        process_referral_bonus(friend, 'ASHA1')
        self.assertTrue(any('Referral bonus' in s for s in self.subjects('player@example.com')))
        mail.outbox.clear()
        credit_wallet(self.user, Decimal('250.00'))   # 10 + 250 = 260 < 300
        self.assertEqual(self.subjects('player@example.com'), [])
        credit_wallet(self.user, Decimal('50.00'))    # 310: crosses the minimum
        self.assertEqual(len([s for s in self.subjects() if 'withdraw now' in s]), 1)
        credit_wallet(self.user, Decimal('50.00'))    # already above: no repeat
        self.assertEqual(len([s for s in self.subjects() if 'withdraw now' in s]), 1)

    @override_settings(SUPPORT_EMAILS=[])  # no support inbox: admin alerts go to admin accounts
    def test_prize_email_and_admin_draw_summary(self):
        from .draw_service import _notify_result
        make_user('drawboss', email='boss@example.com', is_superuser=True)
        day = timezone.localdate()
        result = Result.objects.create(date=day, winning_number=44, prize_pool=Decimal('300.00'), total_winners=1,
                                       total_distributed=Decimal('300.00'))
        Winner.objects.create(user=self.user, result=result, winning_number=44, prize_amount=Decimal('300.00'))
        Wallet.objects.filter(user=self.user).update(available_balance=Decimal('300.00'))
        _notify_result(result, day)
        mine = self.subjects('player@example.com')
        self.assertTrue(any('You won' in s for s in mine))
        self.assertTrue(any('withdraw now' in s for s in mine))
        self.assertTrue(any('#44' in s for s in self.subjects('boss@example.com')))

    def test_optional_mails_respect_opt_out_but_security_does_not(self):
        from .services import credit_wallet
        res = self.as_user(self.user).put('/api/auth/profile/', {'email_updates': False}, format='json')
        self.assertEqual(res.status_code, 200)
        self.user.refresh_from_db()
        self.assertFalse(self.user.email_updates)
        credit_wallet(self.user, Decimal('400.00'))
        self.as_user(self.user).post('/api/auth/logout-all/', {}, format='json')
        self.assertEqual(len(mail.outbox), 1)
        self.assertIn('signed out', mail.outbox[0].subject)

    def test_block_unblock_and_delete_account_mails(self):
        admin = self.as_user(make_user('blocker', is_superuser=True, is_staff=True))
        admin.patch(f'/api/admin/users/{self.user.pk}/', {'is_active': False}, format='json')
        self.assertTrue(any('blocked' in s for s in self.subjects('player@example.com')))
        admin.patch(f'/api/admin/users/{self.user.pk}/', {'is_active': True}, format='json')
        self.assertTrue(any('active again' in s for s in self.subjects('player@example.com')))
        mail.outbox.clear()
        Wallet.objects.filter(user=self.user).update(available_balance=Decimal('42.00'))
        self.user.refresh_from_db()
        res = self.as_user(self.user).post('/api/auth/delete-account/', {'confirm': 'DELETE', 'password': STRONG_PASSWORD}, format='json')
        self.assertEqual(res.status_code, 200)
        self.assertEqual(mail.outbox[-1].to, ['player@example.com'])
        self.assertIn('₹42', mail.outbox[-1].body)


class MailRetryTests(BaseTestCase):
    """Emails that could not be sent wait in EmailOutbox and are retried."""

    def setUp(self):
        super().setUp()
        mail.outbox.clear()
        self.user = make_user('retry_user', email='player@example.com')

    def fail(self, exc):
        return mock.patch('app.mail_outbox.EmailMultiAlternatives.send', side_effect=exc)

    def queue(self, exc=OSError('smtp down'), **kw):
        from . import mailer
        with self.fail(exc):
            self.assertTrue(mailer.send('player@example.com', 'Hello', 'Hello', ['Line'], **kw))
        return EmailOutbox.objects.get()

    def make_due(self):
        EmailOutbox.objects.update(next_attempt_at=timezone.now())

    def test_sent_mail_leaves_nothing_behind(self):
        from . import mailer
        mailer.send('player@example.com', 'Hello', 'Hello', ['Line'])
        self.assertEqual(len(mail.outbox), 1)
        self.assertFalse(EmailOutbox.objects.exists())

    def test_failed_mail_is_kept_and_sent_once_the_server_is_back(self):
        from . import mail_outbox
        row = self.queue()
        self.assertEqual((row.status, row.attempts), ('pending', 1))
        self.assertIn('smtp down', row.last_error)
        self.assertEqual(mail_outbox.process_due(), 0)  # not due yet
        self.assertEqual(mail.outbox, [])
        self.make_due()
        self.assertEqual(mail_outbox.process_due(), 1)
        self.assertEqual(mail.outbox[0].to, ['player@example.com'])
        self.assertEqual(mail.outbox[0].alternatives[0][1], 'text/html')
        self.assertFalse(EmailOutbox.objects.exists())
        self.assertEqual(mail_outbox.process_due(), 0)  # only once

    def test_delays_grow_then_it_gives_up_and_the_admin_can_requeue(self):
        from django.contrib.admin.sites import site
        from . import mail_outbox
        row = self.queue()
        with self.fail(OSError('smtp down')):
            for n, delay in enumerate(mail_outbox.RETRY_DELAYS, start=1):
                row.refresh_from_db()
                self.assertEqual((row.status, row.attempts), ('pending', n))
                self.assertAlmostEqual((row.next_attempt_at - timezone.now()).total_seconds(), delay.total_seconds(), delta=20)
                self.make_due()
                mail_outbox.process_due()
            row.refresh_from_db()
            self.assertEqual((row.status, row.attempts), ('failed', mail_outbox.MAX_ATTEMPTS))
            self.make_due()
            self.assertEqual(mail_outbox.attempt(row.pk), 'skipped')
        self.assertGreater(sum(mail_outbox.RETRY_DELAYS, timedelta()), timedelta(hours=24))  # outlives Gmail's daily limit
        with mock.patch('django.contrib.admin.ModelAdmin.message_user'):
            site._registry[EmailOutbox].try_again(None, EmailOutbox.objects.all())
        self.assertEqual(mail_outbox.process_due(), 1)

    def test_unknown_address_is_not_retried_but_a_gmail_limit_is(self):
        import smtplib
        bad = smtplib.SMTPRecipientsRefused({'player@example.com': (550, b'5.1.1 The email account does not exist')})
        self.assertEqual(self.queue(bad).status, 'failed')
        EmailOutbox.objects.all().delete()
        limit = smtplib.SMTPDataError(550, b'5.4.5 Daily user sending limit exceeded')
        self.assertEqual(self.queue(limit).status, 'pending')
        EmailOutbox.objects.all().delete()
        limit = smtplib.SMTPRecipientsRefused({'player@example.com': (550, b'5.4.5 Daily user sending limit exceeded')})
        self.assertEqual(self.queue(limit).status, 'pending')
        EmailOutbox.objects.all().delete()
        import ssl
        self.assertEqual(self.queue(ssl.SSLCertVerificationError('bad cert')).status, 'pending')

    def test_one_mail_is_claimed_by_one_worker_and_freed_if_it_dies(self):
        from . import mail_outbox
        row = self.queue()
        self.make_due()
        with mock.patch('app.mail_outbox.transmit', side_effect=lambda *a: self.assertEqual(mail_outbox.attempt(row.pk), 'skipped')):
            self.assertEqual(mail_outbox.attempt(row.pk), 'sent')
        row = self.queue()
        self.make_due()
        with mock.patch('app.mail_outbox.transmit', side_effect=SystemExit):  # process killed mid-send
            with self.assertRaises(SystemExit):
                mail_outbox.attempt(row.pk)
        self.assertEqual(mail_outbox.attempt(row.pk), 'skipped')  # still leased
        with mock.patch('app.mail_outbox.timezone.now', return_value=timezone.now() + mail_outbox.LEASE + timedelta(seconds=5)):
            self.assertEqual(mail_outbox.attempt(row.pk), 'sent')

    def test_mail_stops_if_every_attempt_dies(self):
        from . import mail_outbox
        row = self.queue()
        EmailOutbox.objects.update(attempts=mail_outbox.MAX_ATTEMPTS, next_attempt_at=timezone.now())
        self.assertEqual(mail_outbox.attempt(row.pk), 'failed')
        self.assertEqual(mail.outbox, [])

    def test_run_stops_at_the_first_failure_while_the_server_is_down(self):
        from . import mail_outbox
        for i in range(3):
            EmailOutbox.objects.create(to=['player@example.com'], subject=str(i), text='t', html='h')
        with self.fail(OSError('smtp down')) as send:
            mail_outbox.process_due()
        self.assertEqual(send.call_count, 1)

    def test_rolled_back_action_sends_nothing(self):
        from django.db import transaction
        from . import mailer
        with override_settings(EMAIL_ASYNC=True), mock.patch('app.mail_outbox.threading.Thread') as thread:
            with self.captureOnCommitCallbacks(execute=True):
                try:
                    with transaction.atomic():
                        mailer.send('player@example.com', 'Hello', 'Hello', ['Line'])
                        self.assertEqual(EmailOutbox.objects.count(), 1)
                        raise RuntimeError
                except RuntimeError:
                    pass
        thread.assert_not_called()
        self.assertFalse(EmailOutbox.objects.exists())

    def test_mail_still_goes_out_if_it_cannot_be_saved(self):
        from django.db import DatabaseError
        from . import mailer
        with mock.patch.object(EmailOutbox.objects, 'create', side_effect=DatabaseError('no such table')):
            mailer.send('player@example.com', 'Hello', 'Hello', ['Line'])
        self.assertEqual(len(mail.outbox), 1)
        self.assertTrue(CustomUser.objects.filter(pk=self.user.pk).exists())  # transaction still usable

    def test_retried_mail_carries_its_attachment_or_goes_without(self):
        from django.core.files.base import ContentFile
        from django.core.files.storage import default_storage
        from . import mail_outbox
        with tempfile.TemporaryDirectory() as root, override_settings(MEDIA_ROOT=root):
            path = default_storage.save('payment_proofs/p.pdf', ContentFile(b'%PDF-1.4'))
            self.queue(attachments=[('payment-proof-1.pdf', path)])
            self.make_due()
            mail_outbox.process_due()
            self.assertEqual([tuple(a) for a in mail.outbox[0].attachments],
                             [('payment-proof-1.pdf', b'%PDF-1.4', 'application/pdf')])
            self.queue(attachments=[('payment-proof-1.pdf', path)])
            default_storage.delete(path)
            self.make_due()
            self.assertEqual(mail_outbox.process_due(), 1)
            self.assertEqual(mail.outbox[1].attachments, [])

    def test_scheduler_command_sends_waiting_mail(self):
        from io import StringIO
        from django.core.management import call_command
        self.queue()
        self.make_due()
        call_command('announce_results', stdout=StringIO())
        self.assertEqual(len(mail.outbox), 1)

    def test_heartbeat_starts_a_run_at_most_once_a_minute(self):
        from . import mail_outbox
        with override_settings(EMAIL_ASYNC=True), mock.patch('app.mail_outbox._last_check', None), \
                mock.patch('app.mail_outbox.threading.Thread') as thread:
            api = self.as_user(self.user)
            api.post('/api/presence/ping/', {'event': 'heartbeat'}, format='json')
            self.assertEqual(sum(c.kwargs.get('name') == 'mail-retry' for c in thread.call_args_list), 1)
            self.assertFalse(mail_outbox.maybe_retry())

    def test_old_failures_and_mail_of_deleted_accounts_are_removed(self):
        from . import mail_outbox
        from .account_api import anonymise_account
        row = self.queue()
        EmailOutbox.objects.update(status='failed', created_at=timezone.now() - timedelta(days=8))
        mail_outbox.process_due()
        self.assertFalse(EmailOutbox.objects.filter(pk=row.pk).exists())
        self.queue()
        EmailOutbox.objects.create(to=['someone@example.com'], subject='s', text='t', html='h')
        anonymise_account(self.user)
        self.assertEqual([r.to for r in EmailOutbox.objects.all()], [['someone@example.com']])


class AuditLogClearTests(BaseTestCase):
    def setUp(self):
        super().setUp()
        from .models import AdminAuditLog
        self.Log = AdminAuditLog
        self.api = self.as_user(make_user('auditboss', is_superuser=True, is_staff=True))
        old = AdminAuditLog.objects.create(admin_username='a', action='user.update', summary='old')
        AdminAuditLog.objects.filter(pk=old.pk).update(created_at=timezone.now() - timedelta(days=40))
        AdminAuditLog.objects.create(admin_username='a', action='user.update', summary='new')

    def test_needs_confirmation_and_admin(self):
        self.assertEqual(self.api.post('/api/admin/audit-log/clear/', {}, format='json').status_code, 400)
        player = self.as_user(make_user('nosy'))
        self.assertEqual(player.post('/api/admin/audit-log/clear/', {'confirm': 'CLEAR'}, format='json').status_code, 403)
        self.assertEqual(self.Log.objects.count(), 2)

    def test_clear_older_than(self):
        res = self.api.post('/api/admin/audit-log/clear/', {'confirm': 'CLEAR', 'older_than_days': 30}, format='json')
        self.assertEqual(res.data['deleted'], 1)
        summaries = set(self.Log.objects.values_list('summary', flat=True))
        self.assertIn('new', summaries)
        self.assertNotIn('old', summaries)

    def test_clear_all_leaves_one_trace(self):
        res = self.api.post('/api/admin/audit-log/clear/', {'confirm': 'clear'}, format='json')
        self.assertEqual(res.data['deleted'], 2)
        left = list(self.Log.objects.all())
        self.assertEqual(len(left), 1)
        self.assertEqual((left[0].action, left[0].admin_username), ('audit.clear', 'auditboss'))


class UserLocationTests(BaseTestCase):
    """City / state / country for the admin profile: IP look-up + phone (GPS) place names."""

    HYD = {'city': 'Hyderabad', 'region': 'Telangana', 'country': 'India', 'country_code': 'IN'}

    def setUp(self):
        super().setUp()
        self.user = make_user('traveller', email='t@example.com')
        self.admin = self.as_user(make_user('geoadmin', is_superuser=True, is_staff=True))

    def login(self, ip):
        return self.client.post('/api/auth/login/', {'login_input': 'traveller', 'password': STRONG_PASSWORD},
                                format='json', REMOTE_ADDR=ip)

    def test_ip_location_saved_on_login_and_not_repeated(self):
        from .models import UserLocation
        with mock.patch('app.geo.lookup_ip', return_value=self.HYD) as look:
            self.assertEqual(self.login('49.37.10.10').status_code, 200)
            self.login('49.37.10.10')  # same IP within 12 h: no second look-up
        self.assertEqual(look.call_count, 1)
        loc = UserLocation.objects.get(user=self.user)
        self.assertEqual((loc.ip_city, loc.ip_region, loc.ip_country), ('Hyderabad', 'Telangana', 'India'))

    def test_private_ip_is_never_looked_up(self):
        from .models import UserLocation
        with mock.patch('app.geo.lookup_ip') as look:
            self.login('127.0.0.1')
        look.assert_not_called()
        self.assertFalse(UserLocation.objects.exists())

    def test_phone_location_endpoint(self):
        from .models import UserLocation
        api = self.as_user(self.user)
        self.assertEqual(api.post('/api/auth/location/', {}, format='json').status_code, 400)
        res = api.post('/api/auth/location/', {'city': ' Vijayawada ', 'region': 'Andhra Pradesh', 'country': 'India',
                                              'country_code': 'in', 'latitude': 16.5}, format='json')
        self.assertEqual(res.status_code, 200)
        loc = UserLocation.objects.get(user=self.user)
        self.assertEqual((loc.gps_city, loc.gps_country_code), ('Vijayawada', 'IN'))
        self.assertFalse(hasattr(loc, 'latitude'))  # coordinates are never stored

    def test_admin_sees_phone_location_first_and_vpn_hint(self):
        from .models import UserLocation
        UserLocation.objects.create(user=self.user, ip='1.2.3.4', ip_city='Frankfurt', ip_region='Hesse', ip_country='Germany',
                                    ip_country_code='DE', ip_updated_at=timezone.now())
        detail = self.admin.get(f'/api/admin/users/{self.user.pk}/').json()['user']
        self.assertEqual(detail['location']['source'], 'ip')
        self.assertEqual(detail['location']['label'], 'Frankfurt, Hesse, Germany')
        self.as_user(self.user).post('/api/auth/location/', self.HYD, format='json')
        loc = self.admin.get(f'/api/admin/users/{self.user.pk}/').json()['user']['location']
        self.assertEqual((loc['source'], loc['label']), ('gps', 'Hyderabad, Telangana, India'))
        self.assertTrue(loc['mismatch'])  # phone in IN, network in DE
        rows = self.admin.get('/api/admin/users/').json()
        if isinstance(rows, dict):
            rows = rows.get('users') or rows.get('items') or rows.get('results')
        row = next(r for r in rows if r['id'] == self.user.pk)
        self.assertEqual(row['location_short'], 'Hyderabad, Telangana')

    def test_unknown_location_is_empty_not_an_error(self):
        detail = self.admin.get(f'/api/admin/users/{self.user.pk}/').json()['user']
        self.assertEqual(detail['location']['label'], '')
        self.assertIsNone(detail['location']['source'])

    def test_deleting_account_removes_location(self):
        from .models import UserLocation
        self.as_user(self.user).post('/api/auth/location/', self.HYD, format='json')
        self.as_user(self.user).post('/api/auth/delete-account/', {'confirm': 'DELETE', 'password': STRONG_PASSWORD}, format='json')
        self.assertFalse(UserLocation.objects.filter(user=self.user).exists())

    def test_update_geoip_rejects_bad_file(self):
        import tempfile
        from django.core.management import call_command
        from django.core.management.base import CommandError
        with tempfile.NamedTemporaryFile(suffix='.mmdb', delete=False) as f:
            f.write(b'not a database')
        with tempfile.TemporaryDirectory() as d, override_settings(GEOIP_DB_PATH=f'{d}/GeoLite2-City.mmdb'):
            with self.assertRaises(CommandError):
                call_command('update_geoip', file=f.name)


class LegalPagesTests(TestCase):
    """The URLs entered in Google Play Console must stay public, render fully and match the app's copy."""

    def test_pages_are_public_and_complete(self):
        for url, needle in [('/privacy-policy/', 'Delete your account'), ('/terms/', 'Google is not a sponsor'),
                            ('/delete-account/', 'What is deleted')]:
            r = self.client.get(url)
            self.assertEqual(r.status_code, 200, url)
            body = r.content.decode()
            self.assertIn(needle, body, url)
            self.assertNotIn('{{', body, url)
            self.assertNotIn('**', body, url)

    def test_company_settings_fill_the_pages(self):
        from .models import AppSetting
        AppSetting.objects.update_or_create(key='COMPANY_NAME', defaults={'value': 'Acme Pvt Ltd'})
        AppSetting.objects.update_or_create(key='GRIEVANCE_OFFICER', defaults={'value': 'A. Officer'})
        cache.clear()
        body = self.client.get('/privacy-policy/').content.decode()
        self.assertIn('Acme Pvt Ltd', body)
        self.assertIn('A. Officer', body)

    def test_app_copy_matches_backend(self):
        from pathlib import Path
        from django.conf import settings
        app_dir = Path(settings.BASE_DIR).parent / 'AdsDraw_Frontend' / 'constants' / 'legal'
        if not app_dir.exists():
            self.skipTest('frontend not checked out next to the backend')
        src = Path(__file__).resolve().parent / 'legal_content'
        for name in ('privacy.json', 'terms.json'):
            self.assertEqual((src / name).read_text(encoding='utf-8'), (app_dir / name).read_text(encoding='utf-8'),
                             f'{name} is out of date in the app - run `npm run sync:legal`')


class CacheSyncTests(TestCase):
    """Writes anywhere (API, admin, Django admin, scripts) must drop the cached copy after COMMIT."""

    def setUp(self):
        cache.clear()
        self.user = CustomUser.objects.create_user(username='cachey', email='cachey@example.com', password='Pass1234!x')
        from .cache_keys import CacheKeys
        self.pk = CacheKeys.profile(self.user.pk)
        self.dk = CacheKeys.dashboard(self.user.pk)

    def _prime(self):
        cache.set(self.pk, {'first_name': 'old'}, 300)
        cache.set(self.dk, {'balance': '0'}, 300)

    def test_user_save_drops_profile_and_dashboard_after_commit(self):
        self._prime()
        with self.captureOnCommitCallbacks(execute=True) as callbacks:
            self.user.first_name = 'New'
            self.user.save()
            self.assertIsNotNone(cache.get(self.pk), 'must not drop before COMMIT (stale re-fill race)')
        self.assertTrue(callbacks)
        self.assertIsNone(cache.get(self.pk))
        self.assertIsNone(cache.get(self.dk))

    def test_last_login_only_save_keeps_cache(self):
        self._prime()
        with self.captureOnCommitCallbacks(execute=True):
            self.user.last_login = timezone.now()
            self.user.save(update_fields=['last_login'])
        self.assertIsNotNone(cache.get(self.pk))

    def test_wallet_change_drops_user_cache(self):
        from .models import Wallet
        wallet, _ = Wallet.objects.get_or_create(user=self.user)
        self._prime()
        with self.captureOnCommitCallbacks(execute=True):
            wallet.upi_id = 'new@upi'
            wallet.save()
        self.assertIsNone(cache.get(self.pk))
        self.assertIsNone(cache.get(self.dk))

    def test_account_deletion_drops_cached_upi(self):
        from .account_api import anonymise_account
        self._prime()
        with self.captureOnCommitCallbacks(execute=True):
            anonymise_account(self.user)
        self.assertIsNone(cache.get(self.pk))

    def test_cache_outage_never_breaks_a_write(self):
        self._prime()
        with mock.patch('app.cache_sync.cache.delete_many', side_effect=ConnectionError('redis down')):
            with self.captureOnCommitCallbacks(execute=True):
                self.user.first_name = 'Still saved'
                self.user.save()
        self.user.refresh_from_db()
        self.assertEqual(self.user.first_name, 'Still saved')


class IpLocationTests(TestCase):
    """IP -> city: real client IPs are located; in development a private IP maps to this machine's IP."""

    def test_public_ip_is_used_as_is(self):
        from .geo import locatable_ip
        self.assertEqual(locatable_ip('49.36.0.1'), '49.36.0.1')

    @override_settings(DEBUG=False)
    def test_production_never_guesses_for_private_ips(self):
        from .geo import locatable_ip
        for ip in ('127.0.0.1', '10.0.0.5', '192.168.1.9', None):
            self.assertIsNone(locatable_ip(ip))

    @override_settings(DEBUG=True)
    def test_development_maps_localhost_to_this_machine(self):
        from . import geo
        with mock.patch.object(geo, '_dev_ip', None), mock.patch.dict('os.environ', {'GEOIP_DEV_PUBLIC_IP': '49.36.0.1'}):
            self.assertEqual(geo.locatable_ip('127.0.0.1'), '49.36.0.1')

    @override_settings(DEBUG=True)
    def test_sign_in_from_localhost_saves_a_city_in_development(self):
        from . import geo
        from .models import UserLocation
        user = CustomUser.objects.create_user(username='geo_u', email='geo@example.com', password='Pass1234!x')
        found = {'city': 'Mangaluru', 'region': 'Karnataka', 'country': 'India', 'country_code': 'IN'}
        with mock.patch.object(geo, '_dev_ip', '49.36.0.1'), mock.patch.object(geo, 'lookup_ip', return_value=found):
            geo.update_ip_location(user, '127.0.0.1')
        loc = UserLocation.objects.get(user=user)
        self.assertEqual((loc.ip, loc.ip_city, loc.ip_region), ('49.36.0.1', 'Mangaluru', 'Karnataka'))


class PlayerFacingResultPrivacyTests(TestCase):
    """No endpoint a player can call says how a winning number was chosen."""

    def test_winner_endpoints_hide_the_draw_source(self):
        from .models import Result, Winner
        user = CustomUser.objects.create_user(username='src_u', email='src@example.com', password=STRONG_PASSWORD)
        r = Result.objects.create(date=timezone.localdate() - timedelta(days=1), winning_number=9, status='announced',
                                  source='auto_random', announced_by='auto', prize_pool=Decimal('1500'))
        w = Winner.objects.create(user=user, result=r, winning_number=9, prize_amount=Decimal('1500'), credited=True)
        api = APIClient()
        api.force_authenticate(user)
        bodies = [api.get('/api/winners/top/').content, api.get(f'/api/winners/{w.pk}/').content,
                  api.get('/api/results/history/').content, api.get('/api/app-config/').content]
        for body in bodies:
            text = body.decode()
            for leak in ('auto_random', '"source"', 'result_source', 'announced_by', 'auto_draw', 'Random draw', 'Set by admin'):
                self.assertNotIn(leak, text)


class PrizeSplitTests(TestCase):
    """Tiered split by who picked first (app/prize_split.py)."""

    def test_more_than_ten_winners_fixed_tiers_then_equal_rest(self):
        from .prize_split import split_prize
        a = split_prize(Decimal('1500'), 14)
        self.assertEqual(a[:10], [Decimal(x) for x in ('375.00', '300.00', '225.00', '150.00', '120.00', '105.00', '75.00', '30.00', '30.00', '30.00')])
        self.assertEqual(a[10:], [Decimal('15.00')] * 4)          # remaining 4% (60) shared by 4
        self.assertEqual(sum(a), Decimal('1500.00'))

    def test_ten_or_fewer_winners_share_whole_pool_in_same_ratio(self):
        from .prize_split import split_prize
        self.assertEqual(split_prize(Decimal('1500'), 1), [Decimal('1500.00')])
        two = split_prize(Decimal('1500'), 2)                      # 25:20
        self.assertEqual(two, [Decimal('833.34'), Decimal('666.66')])
        for n in range(1, 11):
            amounts = split_prize(Decimal('1500'), n)
            self.assertEqual(sum(amounts), Decimal('1500.00'), n)
            self.assertEqual(amounts, sorted(amounts, reverse=True), n)   # earlier rank never gets less

    def test_eleventh_winner_gets_the_same_as_ranks_eight_to_ten(self):
        from .prize_split import split_prize
        a = split_prize(Decimal('1500'), 11)                       # 25:20:...:2:2:2:2 (98 in total)
        self.assertEqual(a[7:], [Decimal('30.61')] * 4)
        self.assertEqual(sum(a), Decimal('1500.00'))
        self.assertEqual(split_prize(Decimal('1500'), 12)[7:], [Decimal('30.00')] * 5)

    def test_later_rank_never_gets_more(self):
        from .prize_split import split_prize
        for pool in ('0.01', '0.07', '1', '7', '100.37', '999.99', '1500', '1234567.89'):
            for n in range(1, 130):
                amounts = split_prize(Decimal(pool), n)
                self.assertEqual(amounts, sorted(amounts, reverse=True), (pool, n))
                self.assertEqual(sum(amounts), Decimal(pool), (pool, n))
                self.assertEqual(len(amounts), n)
                if Decimal(pool) * 100 >= n:
                    self.assertGreater(amounts[-1], 0, (pool, n))  # nobody wins 0

    def test_more_than_fifty_winners_share_equally(self):
        from .prize_split import split_prize
        for n, rest in ((20, '6.00'), (21, '5.45'), (50, '1.50')):  # still tiered
            a = split_prize(Decimal('1500'), n)
            self.assertEqual((a[1], a[9], a[-1]), (Decimal('300.00'), Decimal('30.00'), Decimal(rest)), n)
        self.assertEqual(split_prize(Decimal('1500'), 60), [Decimal('25.00')] * 60)
        a = split_prize(Decimal('1500'), 51)                       # 29.411...: 9 paise left over
        self.assertEqual(a, [Decimal('29.42')] * 9 + [Decimal('29.41')] * 42)
        for pool in ('1500', '999.99', '7'):
            for n in (51, 52, 100, 333, 700):
                amounts = split_prize(Decimal(pool), n)
                self.assertEqual(sum(amounts), Decimal(pool), (pool, n))
                self.assertLessEqual(amounts[0] - amounts[-1], Decimal('0.01'), (pool, n))

    def test_tiny_pools_pay_everyone_at_least_one_paisa(self):
        from .prize_split import split_prize
        a = split_prize(Decimal('0.60'), 20)                       # 4% would be 0.0024 each
        self.assertEqual(set(a[10:]), {Decimal('0.01')})
        self.assertEqual(sum(a), Decimal('0.60'))
        # more winners than paise: the earliest picks get 1 paisa each
        self.assertEqual(split_prize(Decimal('0.02'), 3), [Decimal('0.01'), Decimal('0.01'), Decimal('0.00')])

    def test_a_share_of_zero_is_not_a_win(self):
        from .draw_service import _notify_result
        from .models import Notification, PickedNumber, Result, Wallet, Winner
        day = timezone.localdate()
        users = [CustomUser.objects.create_user(username=f'zero{i}', email=f'zero{i}@example.com', password=STRONG_PASSWORD) for i in range(3)]
        for i, u in enumerate(users):
            p = PickedNumber.objects.create(user=u, picked_number=42, watch_date=day)
            PickedNumber.objects.filter(pk=p.pk).update(submitted_at=timezone.now() + timedelta(minutes=i))
        for pool, paid in (('0.02', 2), ('0.00', 0)):
            PickedNumber.objects.update(is_winner=False)
            Notification.objects.all().delete()
            mail.outbox.clear()
            result, _ = Result.objects.update_or_create(date=day, defaults={'winning_number': 42, 'prize_pool': Decimal(pool)})
            with override_settings(**TEST_SETTINGS), self.captureOnCommitCallbacks(execute=True):  # notices go out on commit
                result.calculate_winners()
                _notify_result(result, day)
            self.assertEqual(result.total_winners, paid)
            self.assertEqual(list(Winner.objects.filter(result=result).order_by('rank').values_list('user__username', flat=True)),
                             ['zero0', 'zero1'][:paid])
            self.assertEqual(PickedNumber.objects.filter(is_winner=True).count(), paid)
            self.assertEqual(Notification.objects.filter(kind='win').count(), paid)
            self.assertEqual(len([m for m in mail.outbox if 'You won' in m.subject]), paid)
            self.assertFalse(Wallet.objects.filter(user=users[2], total_earned__gt=0).exists())

    def test_rounding_never_loses_or_creates_money(self):
        from .prize_split import split_prize
        for pool in ('1000.01', '999.99', '7', '1500'):
            for n in (1, 3, 7, 10, 11, 23, 101):
                self.assertEqual(sum(split_prize(Decimal(pool), n)), Decimal(pool).quantize(Decimal('0.01')), (pool, n))

    @override_settings(WINNER_SHARE_PERCENT=100)
    def test_publish_ranks_by_earliest_pick_and_credits_wallets(self):
        from .models import PickedNumber, Result, Wallet, Winner
        day = timezone.localdate()
        users = [CustomUser.objects.create_user(username=f'tier{i}', email=f'tier{i}@example.com', password=STRONG_PASSWORD) for i in range(3)]
        base = timezone.now()
        # picked in the order: user 2 first, then user 0, then user 1
        for u, mins in ((users[2], 0), (users[0], 5), (users[1], 9)):
            p = PickedNumber.objects.create(user=u, picked_number=42, watch_date=day)
            PickedNumber.objects.filter(pk=p.pk).update(submitted_at=base + timedelta(minutes=mins))
        result = Result.objects.create(date=day, winning_number=42, prize_pool=Decimal('1500'))
        result.calculate_winners()
        rows = list(Winner.objects.filter(result=result).order_by('rank').values_list('user__username', 'rank', 'prize_amount'))
        # 3 winners -> 25:20:15 of 1500 = 625 / 500 / 375
        self.assertEqual(rows, [('tier2', 1, Decimal('625.00')), ('tier0', 2, Decimal('500.00')), ('tier1', 3, Decimal('375.00'))])
        self.assertEqual(Wallet.objects.get(user=users[2]).available_balance, Decimal('625.00'))
        result.refresh_from_db()
        self.assertEqual(result.total_distributed, Decimal('1500.00'))
        self.assertEqual(self.client.get('/api/app-config/').json()['rules']['prize_tiers'], {'top': [25, 20, 15, 10, 8, 7, 5, 2, 2, 2], 'rest_percent': 4, 'equal_above': 50})


def _png(width=4, height=4, name='q.png', mode='RGB'):
    import io
    from PIL import Image
    from django.core.files.uploadedfile import SimpleUploadedFile
    buf = io.BytesIO()
    Image.new(mode, (width, height)).save(buf, 'PNG')
    return SimpleUploadedFile(name, buf.getvalue(), content_type='image/png')


@override_settings(MEDIA_ROOT=__import__('tempfile').mkdtemp())
class SecurityAuditRegressionTests(BaseTestCase):
    """Fixes from the November 2026 security audit."""

    def setUp(self):
        super().setUp()
        self.user = make_user('audituser', email='audit@example.com')
        self.admin = make_user('auditadmin', email='admin@example.com', is_superuser=True, is_staff=True)

    def login(self, username='audituser'):
        return self.client.post('/api/auth/login/', {'login_input': username, 'password': STRONG_PASSWORD}, format='json').data

    def bearer(self, token):
        api = APIClient()
        api.credentials(HTTP_AUTHORIZATION=f'Bearer {token}')
        return api

    def register(self, username, password, email='vic@example.com'):
        return self.client.post('/api/auth/register/initiate/', {
            'username': username, 'email': email, 'password': password, 'password_confirm': password}, format='json')

    def fund(self, amount='1000'):
        Wallet.objects.filter(user=self.user).update(available_balance=Decimal(amount), total_earned=Decimal(amount), upi_id='audit@upi')

    # ── draw ──
    def test_winning_number_is_hidden_until_announced(self):
        result = Result.objects.create(date=timezone.localdate(), winning_number=42, status='pending')
        api = self.as_user(self.user)
        res = api.get(f'/api/daily-winners/{result.pk}/')
        self.assertEqual(res.status_code, 404)
        self.assertNotIn('42', str(res.content))
        self.assertEqual(api.get('/api/daily-winners/999999/').status_code, 404)
        Result.objects.filter(pk=result.pk).update(status='announced')
        self.assertEqual(api.get(f'/api/daily-winners/{result.pk}/').data['winning_number'], 42)

    # ── rate limits ──
    def test_sign_in_rate_limits_really_apply(self):
        from django.conf import settings
        rates = settings.REST_FRAMEWORK['DEFAULT_THROTTLE_RATES']
        for scope, path, body in (
            ('login', '/api/auth/login/', {'login_input': 'nobody', 'password': 'x'}),
            ('register', '/api/auth/register/initiate/', {'username': 'x'}),
            ('otp', '/api/auth/verify-otp/', {'email': 'x@example.com', 'code': '1'}),
            ('password_reset', '/api/auth/forgot-password/', {'email': 'x@example.com'}),
        ):
            cache.clear()
            limit = int(rates[scope].split('/')[0])
            codes = []
            for i in range(limit + 1):
                data = {**body, **({'login_input': f'nobody{i}'} if scope == 'login' else {})}
                # a made-up X-Forwarded-For must not give a fresh allowance
                codes.append(self.client.post(path, data, format='json', HTTP_X_FORWARDED_FOR=f'203.0.113.{i}').status_code)
            self.assertNotIn(429, codes[:limit], scope)
            self.assertEqual(codes[-1], 429, scope)

    def test_reset_codes_are_capped_per_account(self):
        from .views import OTP_SENDS_PER_HOUR
        for _ in range(OTP_SENDS_PER_HOUR + 3):
            self.assertEqual(self.client.post('/api/auth/forgot-password/', {'email': 'audit@example.com'}, format='json').status_code, 200)
        self.assertEqual(len(mail.outbox), OTP_SENDS_PER_HOUR)
        self.assertEqual(OTP.objects.filter(is_used=False).count(), 1)  # only the newest code works

    def test_wrong_reset_codes_are_capped_per_day(self):
        from .views import OTP_WRONG_PER_DAY, otp_limit_reached
        OTP.objects.create(email='audit@example.com', code='123456', is_used=True, attempts=OTP_WRONG_PER_DAY)
        OTP.objects.update(created_at=timezone.now() - timedelta(hours=5))
        self.assertTrue(otp_limit_reached(OTP, 'Audit@example.com'))
        OTP.objects.update(created_at=timezone.now() - timedelta(hours=25))
        self.assertFalse(otp_limit_reached(OTP, 'audit@example.com'))

    def test_code_that_could_not_be_sent_is_dead_and_not_revealed(self):
        with mock.patch('app.views.mailer.send_code', side_effect=OSError('smtp down')):
            res = self.client.post('/api/auth/forgot-password/', {'email': 'audit@example.com'}, format='json')
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.data, self.client.post('/api/auth/forgot-password/', {'email': 'nobody@example.com'}, format='json').data)
        self.assertFalse(OTP.objects.filter(is_used=False).exists())

    # ── admin accounts ──
    def test_admins_cannot_reset_by_email_code(self):
        self.client.post('/api/auth/forgot-password/', {'email': 'admin@example.com'}, format='json')
        self.assertFalse(OTP.objects.exists())
        OTP.objects.create(email='admin@example.com', code='123456')
        res = self.client.post('/api/auth/reset-password/', {
            'email': 'admin@example.com', 'code': '123456', 'new_password': 'An0ther!Strong'}, format='json')
        self.assertEqual(res.status_code, 400)
        self.admin.refresh_from_db()
        self.assertTrue(self.admin.check_password(STRONG_PASSWORD))

    @override_settings(GOOGLE_CLIENT_IDS=['cid'])
    def test_admins_cannot_sign_in_with_google(self):
        info = {'aud': 'cid', 'email': 'admin@example.com', 'email_verified': True}
        with mock.patch('app.views.google_id_token.verify_oauth2_token', return_value=info):
            res = self.client.post('/api/auth/google/', {'id_token': 'x'}, format='json')
        self.assertEqual(res.status_code, 403)
        self.assertNotIn('access', res.data)

    def test_money_is_read_only_in_django_admin(self):
        from django.contrib.admin.sites import site
        request = mock.Mock(user=self.admin)
        for model in (Wallet, Result, Winner, Referral, ReferralReward):
            ma = site._registry[model]
            self.assertFalse(ma.has_change_permission(request) or ma.has_add_permission(request) or ma.has_delete_permission(request), model)

    # ── registration ──
    def test_someone_else_cannot_replace_a_pending_sign_up(self):
        mine = self.register('victim1', 'Victim-Pass-77!').data['registration_id']
        RegistrationOTP.objects.update(code='111111')
        self.assertEqual(self.register('evil1', 'Attacker-Pass-77!').status_code, 200)
        RegistrationOTP.objects.filter(user_data__contains='evil1').update(code='222222')

        def verify(code, rid):
            return self.client.post('/api/auth/register/verify-otp/', {
                'email': 'vic@example.com', 'code': code, 'registration_id': rid}, format='json')
        self.assertEqual(verify('222222', mine).status_code, 400)  # the code from the other person's email
        self.assertEqual(verify('111111', '').status_code, 400)
        self.assertEqual(verify('111111', 'guess').status_code, 400)
        self.assertEqual(verify('111111', mine).status_code, 201)
        user = CustomUser.objects.get(email='vic@example.com')
        self.assertEqual(user.username, 'victim1')
        self.assertTrue(user.check_password('Victim-Pass-77!'))

    def test_sign_up_codes_are_capped_per_email(self):
        from .views import OTP_SENDS_PER_HOUR
        codes = [self.register(f'person{i}', STRONG_PASSWORD).status_code for i in range(OTP_SENDS_PER_HOUR + 1)]
        self.assertEqual(codes, [200] * OTP_SENDS_PER_HOUR + [429])

    def test_username_rules_at_sign_up(self):
        for bad in ('=HYPERLINK("//x","y")', 'a b c', 'line\nbreak', 'ab'):
            self.assertEqual(self.register(bad, STRONG_PASSWORD).status_code, 400, bad)

    def test_device_limit_is_checked_again_when_the_account_is_created(self):
        rid = self.register('dev1', STRONG_PASSWORD).data['registration_id']
        code = RegistrationOTP.objects.get().code
        with mock.patch('app.views.device_registration_error', side_effect=[None, 'Too many accounts from this device.']):
            res = self.client.post('/api/auth/register/verify-otp/', {
                'email': 'vic@example.com', 'code': code, 'registration_id': rid, 'device_fingerprint': 'fp'}, format='json')
        self.assertEqual(res.status_code, 403)
        self.assertFalse(CustomUser.objects.filter(username='dev1').exists())

    # ── sessions ──
    def test_old_access_token_stops_when_the_password_changes(self):
        old = self.login()
        res = self.bearer(old['access']).post('/api/auth/change-password/', {
            'current_password': STRONG_PASSWORD, 'new_password': 'An0ther!Strong'}, format='json')
        self.assertEqual(res.status_code, 200)
        self.assertEqual(self.bearer(old['access']).get('/api/wallet/').status_code, 401)
        self.assertEqual(self.bearer(res.data['access']).get('/api/wallet/').status_code, 200)

    def test_keeping_other_devices_signed_in_still_works(self):
        phone, tablet = self.login(), self.login()
        res = self.bearer(phone['access']).post('/api/auth/change-password/', {
            'current_password': STRONG_PASSWORD, 'new_password': 'An0ther!Strong', 'logout_others': False}, format='json')
        self.assertEqual(res.status_code, 200)
        self.assertEqual(self.bearer(tablet['access']).get('/api/wallet/').status_code, 200)

    def test_logout_ends_the_access_token_and_refreshed_ones(self):
        s = self.login()
        fresh = self.client.post('/api/auth/refresh/', {'refresh': s['refresh']}, format='json').data['access']
        self.assertEqual(self.bearer(fresh).get('/api/wallet/').status_code, 200)
        self.bearer(s['access']).post('/api/auth/logout/', {'refresh': s['refresh']}, format='json')
        self.assertEqual(self.bearer(s['access']).get('/api/wallet/').status_code, 401)
        self.assertEqual(self.bearer(fresh).get('/api/wallet/').status_code, 401)

    # ── wallet & UPI ──
    def test_upi_update_never_overwrites_a_payout(self):
        import PIL.Image
        from .services import create_withdrawal_request, mark_withdrawal_paid
        self.fund()
        w = create_withdrawal_request(self.user, Decimal('1000'))
        real_open, paid = PIL.Image.open, []

        def open_while_paying(*a, **k):
            if not paid:
                paid.append(mark_withdrawal_paid(w.pk, self.admin))
            return real_open(*a, **k)
        with mock.patch.object(PIL.Image, 'open', side_effect=open_while_paying):
            res = self.as_user(self.user).put('/api/profile/upi/', {'upi_id': 'audit@upi', 'upi_scanner': _png()}, format='multipart')
        self.assertTrue(paid)
        self.assertEqual(res.status_code, 200, res.data)
        wallet = Wallet.objects.get(user=self.user)
        self.assertEqual((wallet.available_balance, wallet.total_withdrawn), (Decimal('0.00'), Decimal('1000.00')))

    def test_profile_update_does_not_undo_a_block(self):
        stale = CustomUser.objects.get(pk=self.user.pk)  # what the request read before the block
        CustomUser.objects.filter(pk=self.user.pk).update(is_active=False)
        self.assertEqual(self.as_user(stale).put('/api/auth/profile/', {'first_name': 'Pat'}, format='json').status_code, 200)
        self.user.refresh_from_db()
        self.assertEqual((self.user.first_name, self.user.is_active), ('Pat', False))

    def test_upi_is_locked_while_a_withdrawal_is_open(self):
        from .services import create_withdrawal_request, reject_withdrawal_request
        self.fund()
        w = create_withdrawal_request(self.user, Decimal('500'))
        api = self.as_user(self.user)
        self.assertEqual(api.put('/api/profile/upi/', {'upi_id': 'other@upi'}, format='json').status_code, 409)
        self.assertEqual(api.put('/api/profile/upi/', {'upi_id': 'audit@upi'}, format='json').status_code, 200)  # nothing changes
        # Admins always see the UPI ID of the request, even if the wallet differs.
        Wallet.objects.filter(user=self.user).update(upi_id='sneaky@upi')
        admin = self.as_user(self.admin)
        self.assertEqual(admin.get(f'/api/admin/withdrawal/{w.pk}/').data['upi_id'], 'audit@upi')
        listing = str(admin.get('/api/admin/payment-requests/').data)
        self.assertIn('audit@upi', listing)
        self.assertNotIn('sneaky@upi', listing)
        reject_withdrawal_request(w.pk)
        mail.outbox.clear()
        self.assertEqual(api.put('/api/profile/upi/', {'upi_id': 'other@upi'}, format='json').status_code, 200)
        self.assertTrue(any('UPI details' in m.subject for m in mail.outbox))

    def test_upi_qr_name_is_random_old_ones_are_removed_and_deletion_erases_it(self):
        import os
        from .account_api import anonymise_account
        api = self.as_user(self.user)
        paths = []
        for _ in range(2):
            res = api.put('/api/profile/upi/', {'upi_id': 'audit@upi', 'upi_scanner': _png(name='my-qr.png')}, format='multipart')
            self.assertEqual(res.status_code, 200)
            scanner = Wallet.objects.get(user=self.user).upi_scanner
            self.assertRegex(scanner.name, r'^upi_scanners/[0-9a-f]{32}\.png$')
            paths.append(scanner.path)
        self.assertEqual([os.path.exists(x) for x in paths], [False, True])
        anonymise_account(self.user)
        self.assertFalse(os.path.exists(paths[1]))

    # ── uploads, exports, input ──
    def test_huge_images_are_refused(self):
        api = self.as_user(self.user)
        bomb = _png(8000, 8000, mode='1')
        self.assertLess(bomb.size, 100_000)
        self.assertEqual(api.put('/api/auth/profile/', {'profile_pic': bomb}, format='multipart').status_code, 400)
        self.assertEqual(api.put('/api/profile/upi/', {'upi_id': 'audit@upi', 'upi_scanner': _png(8000, 8000, mode='1')},
                                 format='multipart').status_code, 400)

    def test_payment_proof_content_is_checked(self):
        from django.core.files.uploadedfile import SimpleUploadedFile
        self.fund()
        w = WithdrawalRequest.objects.create(user=self.user, amount=Decimal('300'))
        admin, url = self.as_user(self.admin), f'/api/admin/withdrawal/{w.pk}/upload-proof/'
        for name, body in (('p.pdf', b'<html>'), ('p.png', b'nope'), ('p.docx', b'PK')):
            self.assertEqual(admin.post(url, {'proof_file': SimpleUploadedFile(name, body)}, format='multipart').status_code, 400, name)
        w.refresh_from_db()
        self.assertEqual(w.status, 'pending')
        res = admin.post(url, {'proof_file': _png(name='ok.png')}, format='multipart')
        self.assertEqual(res.status_code, 201, res.data)

    def test_exports_never_contain_formulas(self):
        import io
        import openpyxl
        from . import admin_wallets, picks_export
        CustomUser.objects.filter(pk=self.user.pk).update(first_name='=1+1', username='@cmd', phone_number='+919876543210')
        PickedNumber.objects.create(user=self.user, picked_number=5)
        today = timezone.localdate()
        for body in (admin_wallets.build_workbook({})[0], picks_export.build_workbook(today, today)[0]):
            cells = [c for ws in openpyxl.load_workbook(io.BytesIO(body)) for row in ws.iter_rows() for c in row]
            self.assertFalse([c.value for c in cells if c.data_type == 'f'])
            self.assertIn('+919876543210', [c.value for c in cells])  # phone numbers stay readable

    def test_absurd_amount_is_a_normal_error(self):
        self.assertEqual(self.as_user(self.user).post('/api/withdrawal/', {'amount': '1e40'}, format='json').status_code, 400)


class CronTickTests(TestCase):
    """POST /api/cron/tick/: the scheduler over HTTP for hosts without a scheduler container (Render)."""
    URL = '/api/cron/tick/'

    def setUp(self):
        cache.clear()

    def post(self, secret=None):
        headers = {'HTTP_X_CRON_SECRET': secret} if secret is not None else {}
        return self.client.post(self.URL, **headers)

    def test_disabled_without_cron_secret(self):
        with mock.patch.dict('os.environ', {'CRON_SECRET': ''}), mock.patch('app.cron.run_auto_announce') as run:
            self.assertEqual(self.post('anything').status_code, 404)
        run.assert_not_called()

    def test_wrong_or_missing_secret_is_404(self):
        with mock.patch.dict('os.environ', {'CRON_SECRET': 's3cret'}), mock.patch('app.cron.run_auto_announce') as run:
            self.assertEqual(self.post('wrong').status_code, 404)
            self.assertEqual(self.post().status_code, 404)
        run.assert_not_called()

    def test_get_is_not_allowed(self):
        with mock.patch.dict('os.environ', {'CRON_SECRET': 's3cret'}):
            self.assertEqual(self.client.get(self.URL, HTTP_X_CRON_SECRET='s3cret').status_code, 405)

    def test_right_secret_runs_one_scheduler_round(self):
        with mock.patch.dict('os.environ', {'CRON_SECRET': 's3cret'}), \
                mock.patch('app.cron.run_auto_announce', return_value=None) as run, \
                mock.patch('app.cron.maybe_run_retention', return_value=False) as retention, \
                mock.patch('app.cron.mail_outbox.process_due', return_value=2) as mails:
            res = self.post('s3cret')
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json(), {'announced': None, 'retention_started': False, 'emails_sent': 2})
        run.assert_called_once_with()
        retention.assert_called_once_with(background=True)
        mails.assert_called_once_with()

    def test_failed_announce_still_sends_mail_and_answers_500(self):
        with mock.patch.dict('os.environ', {'CRON_SECRET': 's3cret'}), \
                mock.patch('app.cron.run_auto_announce', side_effect=RuntimeError('db down')), \
                mock.patch('app.cron.maybe_run_retention', return_value=False), \
                mock.patch('app.cron.mail_outbox.process_due', return_value=0) as mails:
            res = self.post('s3cret')
        self.assertEqual(res.status_code, 500)
        self.assertEqual(res.json()['announced'], 'error')
        mails.assert_called_once_with()

    def test_runs_during_maintenance(self):
        from app.security import MAINTENANCE_ALLOWED
        self.assertTrue(self.URL.startswith(MAINTENANCE_ALLOWED))


class EnsureAdminCommandTests(TestCase):
    """manage.py ensure_admin: creates the first admin on a new database, never touches existing ones."""

    def run_cmd(self, **env):
        from io import StringIO
        from django.core.management import call_command
        out = StringIO()
        with mock.patch.dict('os.environ', env):
            call_command('ensure_admin', stdout=out)
        return out.getvalue()

    def test_creates_first_admin_that_can_log_in(self):
        from app.models import CustomUser
        self.run_cmd(ADMIN_USERNAME='Admin', ADMIN_PASSWORD='Admin@123')
        admin = CustomUser.objects.get(username='Admin')
        self.assertTrue(admin.is_superuser and admin.is_staff and admin.check_password('Admin@123'))
        res = APIClient().post('/api/auth/login/', {'login_input': 'Admin', 'password': 'Admin@123'}, format='json')
        self.assertEqual(res.status_code, 200, res.data)
        self.assertTrue(res.data['user']['is_admin'])

    def test_skips_without_password(self):
        from app.models import CustomUser
        self.assertIn('skipped', self.run_cmd(ADMIN_USERNAME='Admin', ADMIN_PASSWORD=''))
        self.assertFalse(CustomUser.objects.filter(is_superuser=True).exists())

    def test_never_changes_a_changed_password_and_never_recreates(self):
        from app.models import CustomUser
        self.run_cmd(ADMIN_USERNAME='Admin', ADMIN_PASSWORD='Admin@123')
        admin = CustomUser.objects.get(username='Admin')
        admin.set_password('My-New-Strong-Pass-9')
        admin.save()
        self.run_cmd(ADMIN_USERNAME='Admin', ADMIN_PASSWORD='Admin@123')  # next deploy
        admin.refresh_from_db()
        self.assertTrue(admin.check_password('My-New-Strong-Pass-9'))
        # Owner made their own admin and deleted "Admin": the next deploy must not bring it back
        CustomUser.objects.create_superuser(username='owner', email='owner@example.com', password='x-Strong-Pass-1')
        admin.delete()
        self.run_cmd(ADMIN_USERNAME='Admin', ADMIN_PASSWORD='Admin@123')
        self.assertFalse(CustomUser.objects.filter(username='Admin').exists())

    def test_does_not_promote_an_existing_normal_user(self):
        from app.models import CustomUser
        CustomUser.objects.create_user(username='admin', email='player@example.com', password='player-pass-1')
        self.run_cmd(ADMIN_USERNAME='Admin', ADMIN_PASSWORD='Admin@123')
        player = CustomUser.objects.get(username='admin')
        self.assertFalse(player.is_superuser)
        self.assertTrue(player.check_password('player-pass-1'))
