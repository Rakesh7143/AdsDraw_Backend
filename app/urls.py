from django.urls import path
from django.views.generic import TemplateView
from .views import *
from .account_api import (
    app_config, change_password, delete_account, export_my_data, login_activity, logout_all, my_location, result_history,
    winners_day,
)
from .admin_activity import (
    admin_activity, admin_activity_users, admin_audit_log, admin_audit_log_clear, admin_retention, admin_settings_reset, admin_cleanup, admin_clear_user_data, admin_daily_results, admin_draw_status,
    admin_settings,
)
from .admin_users import (
    admin_admins, admin_change_own_password, admin_create_user, admin_delete_own_account, admin_referrals_overview, admin_reset_link, admin_set_password,
    admin_user_detail, manage_users_api, password_reset_page,
)
from .presence import admin_live_users, presence_ping
from . import legal as legal_pages
from .ad_ssv import admob_ssv_callback
from .cron import cron_tick
from .notifications import admin_notifications, mark_read, my_notifications, my_unread_count
from .analytics import admin_analytics
from .admin_winners import admin_winners
from .admin_wallets import admin_users_wallets, admin_wallets_export, admin_wallets_export_link
from .events import admin_event_detail, admin_events, user_events
from .picks_export import admin_picks_export, admin_picks_export_link
from .games import game_convert, game_finish, game_start, games_history, games_history_clear, games_home
from .games_admin import (
    admin_games_conversions, admin_games_day, admin_games_overview, admin_games_player, admin_games_player_plays,
    admin_games_players, admin_games_plays,
)

urlpatterns  = [
    path('', TemplateView.as_view(template_name='home.html'), name='home'),

    # Pages
    # Public legal pages - these exact URLs go into Google Play Console. Keep them public.
    path('privacy-policy/', legal_pages.privacy_policy, name='privacy_policy'),
    path('terms/', legal_pages.terms, name='terms'),
    path('delete-account/', legal_pages.delete_account_info, name='delete_account_info'),

    # API Endpoints
    path('api/auth/register/', register_view, name='register_api'),
    path('api/auth/login/', login_view, name='login_api'),
    path('api/auth/logout/', logout_view, name='logout_api'),
    path('api/auth/profile/', user_profile_view, name='profile_api'),
    path('api/auth/refresh/', refresh_token_view, name='refresh_api'),
    path('api/auth/google/', google_auth_view, name='google_auth_api'),
    path('api/pick-number/status/', pick_number_status_api, name='pick_number_status_api'),
    path('api/pick-number/', pick_number_api, name='pick_number_api'),
    path('api/wallet/', wallet_data_api, name='wallet_api'),
    path('api/withdrawal/', request_withdrawal, name='request_withdrawal'),
    path('api/referral-stats/', referral_stats, name='referral_stats'),
    path('api/referral-stats-v2/', referral_stats_api, name='referral_stats_api'),
    path('api/referral-register/', process_referral_registration, name='referral_register'),
    path('api/referral-activity/', update_referral_activity, name='referral_activity'),
    path('api/leaderboard/', leaderboard_api, name='leaderboard_api'),
    path('api/winners/search/', search_winners_api, name='search_winners'),
    path('api/winners/<int:winner_id>/', winner_details_api, name='winner_details'),
    path('api/winners/top/', top_winners_api, name='top_winners'),
    path('api/number-history/', number_history_api, name='number_history'),
    path('api/pick-history/', pick_history_api, name='pick_history_api'),
    path('api/withdrawal-history/', withdrawal_history_api, name='withdrawal_history_api'),
    path('api/referral/referred-users/', referred_users_list, name='referred_users_list'),
    path('api/winners/by-date/', daily_winners_by_date_api, name='daily_winners_by_date'),
    path('api/profile/upi/', upi_profile_api, name='upi_profile_api'),
    path('api/admin/withdrawal/<int:withdrawal_id>/', get_withdrawal_detail, name='withdrawal_detail'),
    path('api/admin/withdrawal/<int:withdrawal_id>/risk/', withdrawal_risk, name='withdrawal_risk'),
    path('api/admin/withdrawal/<int:withdrawal_id>/upload-proof/', upload_payment_proof, name='upload_payment_proof'),
    path('api/admin/withdrawal/<int:withdrawal_id>/reject/', reject_withdrawal, name='reject_withdrawal'),
    path('api/spin/', spin_wheel, name='spin_wheel'),
    path('api/spin/chances/', extra_chances_status, name='extra_chances_status'),

     # Ad endpoints
    path('api/ads/check-limit/', check_ad_limit, name='check_ad_limit'),
    path('api/ads/record-watch/', record_ad_watch, name='record_ad_watch'),
    # Google calls this after a rewarded ad (AdMob server-side verification). Set it in the AdMob console.
    path('api/ads/ssv/', admob_ssv_callback, name='admob_ssv_callback'),
    
    # Dashboard & Stats
    path('api/dashboard/stats/', get_dashboard_stats, name='dashboard_stats'),
    path('api/user/stats/', get_user_stats, name='user_stats'),
    path('api/winners/recent/', get_recent_winners, name='recent_winners'),

    #admin urls
    path('api/admin/dashboard/', admin_dashboard_api, name='admin_dashboard_api'),
    path('api/admin/users/', manage_users_api, name='manage_users_api'),
    path('api/admin/admins/', admin_admins, name='admin_admins'),
    path('api/admin/admins/me/password/', admin_change_own_password, name='admin_change_own_password'),
    path('api/admin/admins/me/delete/', admin_delete_own_account, name='admin_delete_own_account'),
    path('api/admin/users/create/', admin_create_user, name='admin_create_user'),
    path('api/admin/users/<int:user_id>/', admin_user_detail, name='admin_user_detail'),
    path('api/admin/users/<int:user_id>/set-password/', admin_set_password, name='admin_set_password'),
    path('api/admin/users/<int:user_id>/reset-link/', admin_reset_link, name='admin_reset_link'),
    path('api/admin/referrals/', admin_referrals_overview, name='admin_referrals_overview'),
    path('api/admin/activity/', admin_activity, name='admin_activity'),
    path('api/admin/activity/users/', admin_activity_users, name='admin_activity_users'),
    path('api/admin/users/<int:user_id>/clear-data/', admin_clear_user_data, name='admin_clear_user_data'),
    path('api/admin/cleanup/', admin_cleanup, name='admin_cleanup'),
    path('api/admin/draw-status/', admin_draw_status, name='admin_draw_status'),
    path('api/admin/results/', admin_daily_results, name='admin_daily_results'),
    path('api/admin/settings/', admin_settings, name='admin_settings'),
    path('api/admin/settings/reset/', admin_settings_reset, name='admin_settings_reset'),
    path('api/admin/retention/', admin_retention, name='admin_retention'),
    path('api/admin/audit-log/', admin_audit_log, name='admin_audit_log'),
    path('api/admin/audit-log/clear/', admin_audit_log_clear, name='admin_audit_log_clear'),
    path('api/admin/live-users/', admin_live_users, name='admin_live_users'),
    path('api/admin/events/', admin_events, name='admin_events'),
    path('api/admin/events/<int:event_id>/', admin_event_detail, name='admin_event_detail'),
    path('api/events/', user_events, name='user_events'),
    path('api/notifications/', my_notifications, name='my_notifications'),
    path('api/notifications/unread-count/', my_unread_count, name='my_unread_count'),
    path('api/notifications/read/', mark_read, name='notifications_mark_read'),
    path('api/admin/notifications/', admin_notifications, name='admin_notifications'),
    path('api/admin/analytics/', admin_analytics, name='admin_analytics'),
    path('api/admin/winners/', admin_winners, name='admin_winners'),
    path('api/presence/ping/', presence_ping, name='presence_ping'),
    # mini games & coins
    path('api/games/', games_home, name='games_home'),
    path('api/games/history/', games_history, name='games_history'),
    path('api/games/history/clear/', games_history_clear, name='games_history_clear'),
    path('api/games/convert/', game_convert, name='game_convert'),
    path('api/games/session/<uuid:session_id>/finish/', game_finish, name='game_finish'),
    path('api/games/<slug:slug>/start/', game_start, name='game_start'),
    # admin: mini games (read-only)
    path('api/admin/games/', admin_games_overview, name='admin_games_overview'),
    path('api/admin/games/players/', admin_games_players, name='admin_games_players'),
    path('api/admin/games/day/', admin_games_day, name='admin_games_day'),
    path('api/admin/games/players/<int:user_id>/', admin_games_player, name='admin_games_player'),
    path('api/admin/games/players/<int:user_id>/plays/', admin_games_player_plays, name='admin_games_player_plays'),
    path('api/admin/games/plays/', admin_games_plays, name='admin_games_plays'),
    path('api/admin/games/conversions/', admin_games_conversions, name='admin_games_conversions'),
    # scheduler for hosts without a scheduler container (cron-job.org -> Render); needs CRON_SECRET
    path('api/cron/tick/', cron_tick, name='cron_tick'),
    # account & trust
    path('api/app-config/', app_config, name='app_config'),
    path('api/results/history/', result_history, name='result_history'),
    path('api/winners/day/', winners_day, name='winners_day'),
    path('api/auth/change-password/', change_password, name='change_password_api'),
    path('api/auth/login-activity/', login_activity, name='login_activity_api'),
    path('api/auth/logout-all/', logout_all, name='logout_all_api'),
    path('api/auth/location/', my_location, name='my_location_api'),
    path('api/auth/export/', export_my_data, name='export_data_api'),
    path('api/auth/delete-account/', delete_account, name='delete_account_api'),
    path('reset-password/<str:uidb64>/<str:token>/', password_reset_page, name='password_reset_page'),
    path('api/admin/all-picks/', admin_all_picks_api, name='admin_all_picks_api'),
    path('api/admin/picks/export-link/', admin_picks_export_link, name='admin_picks_export_link'),
    path('api/admin/picks/export/', admin_picks_export, name='admin_picks_export'),
    path('api/admin/least-picked/', least_picked_number_api, name='least_picked_number_api'),
    path('api/admin/set-winning-number/', set_winning_number_api, name='set_winning_number_api'),

    path('api/admin/daily-winners/', admin_daily_winners, name='admin_daily_winners'),
    path('api/admin/users-wallets/', admin_users_wallets, name='admin_users_wallets'),
    path('api/admin/users-wallets/export-link/', admin_wallets_export_link, name='admin_wallets_export_link'),
    path('api/admin/users-wallets/export/', admin_wallets_export, name='admin_wallets_export'),
    path('api/admin/prize-config/', admin_prize_config, name='admin_prize_config'),
    path('api/admin/lucky-number-history/', admin_lucky_number_history, name='lucky_number_history'),
    path('api/admin/announce-winners/', admin_announce_winners, name='announce_winners'),
    path('api/admin/payment-requests/', admin_payment_requests, name='payment_requests'),
    path(
        'api/prize-pool/',
        today_prize_pool_api,
        name='today_prize_pool_api'
    ),

    # Forgot Password
    path('api/auth/forgot-password/', forgot_password, name='forgot_password'),
    path('api/auth/verify-otp/', verify_otp, name='verify_otp'),
    path('api/auth/reset-password/', reset_password, name='reset_password'),

    # Register otp login
    path('api/auth/register/initiate/', initiate_registration, name='initiate_registration'),
    path('api/auth/register/verify-otp/', verify_registration_otp, name='verify_registration_otp'),
    path('api/auth/check-device/', check_device_fingerprint, name='check_device_fingerprint'),
    path('api/support/', support_request, name='support_request'),

    # Winner announcement popup
    path('api/winner-popup/', winner_popup, name='winner_popup'),
    path('api/winner-popup/seen/',mark_popup_seen, name='mark_popup_seen'),
    path('api/leaderboard-status/', leaderboard_status, name='leaderboard_status'),
    
    path('api/today-winners/', today_winners_api, name='today_winners_api'),

    path('api/winners-history/',winners_history_api, name='winners_history_api'),

    path('api/daily-winners/<int:result_id>/',daily_winners_details, name='daily_winners_details'),
]