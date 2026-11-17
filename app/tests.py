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
    RESULT_AUTO_ANNOUNCE=False,  # draw automation is tested explicitly with fixed times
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
        self.assertEqual(Winner.objects.get(user=a).prize_amount, Decimal('500.00'))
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


@override_settings(**TEST_SETTINGS, GAME_DAILY_COIN_CAP=60, GAME_GOAL_REWARDS_PER_DAY=1)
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

    def test_goal_reward_big_once_a_day_then_small(self):
        r1 = self.play(goal_met=True)
        self.assertTrue(30 <= r1.data['coins']['goal'] <= 50)
        r2 = self.play(goal_met=True)
        self.assertTrue(1 <= r2.data['coins']['goal'] <= 3)

    def test_replaying_an_easier_stage_gives_only_the_small_reward(self):
        with override_settings(GAME_GOAL_REWARDS_PER_DAY=5):
            self.assertGreaterEqual(self.play(goal_met=True).data['coins']['goal'], 30)   # stage 1 -> 2
            start = self.start(mode='new').data                                          # back to stage 1
            self.assertEqual((start['stage'], start['goal_coins']), (1, [1, 3]))
            r = self.play(goal_met=True, mode='new')
            self.assertLessEqual(r.data['coins']['goal'], 3)

    def test_goal_too_fast_is_rejected(self):
        r = self.play(seconds=8, goal_met=True)
        self.assertEqual(r.data['coins']['goal'], 0)
        self.assertFalse(r.data['goal_met'])

    def test_daily_cap(self):
        for slug in ('sixer-storm', 'dune-drift-derby', 'throttle-trail', 'feather-glide', 'hoop-blitz'):
            r = self.play(slug=slug, goal_met=True)
        data = self.c.get('/api/games/').data
        self.assertEqual(data['today']['earned'], 60)
        self.assertEqual(data['wallet']['coins'], 60)
        self.assertTrue(r.data['daily_cap_reached'])
        self.assertEqual(self.start().data['plan'], [])  # no tokens once capped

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
        self.assertEqual(coins, 50)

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


@override_settings(**TEST_SETTINGS, GAME_DAILY_COIN_CAP=60, GAME_GOAL_REWARDS_PER_DAY=1)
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
