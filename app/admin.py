from django.contrib import admin
from django.contrib.auth.admin import UserAdmin
from .models import *


from django.contrib import admin
from django.contrib.auth.admin import UserAdmin
from django.utils import timezone
from .models import CustomUser, EmailOutbox


@admin.register(CustomUser)
class CustomUserAdmin(UserAdmin):

    list_display = (
        'username',
        'email',
        'is_staff',
        'is_superuser',
        'is_active',
    )

    fieldsets = (
        (None, {'fields': ('username', 'password')}),
        ('Personal Info', {
            'fields': (
                'first_name',
                'last_name',
                'email',
                'phone_number',
                'profile_pic',
            )
        }),
        ('Permissions', {
            'fields': (
                'is_active',
                'is_staff',
                'is_superuser',
                'groups',
                'user_permissions',
            )
        }),
        ('Referral Info', {
            'fields': (
                'referral_id',
                'varified',
                'referral_count',
                'referral_bonus',
                'refferred_by',
            )
        }),
        ('Important Dates', {
            'fields': ('last_login', 'date_joined')
        }),
    )



class ReadOnlyAdmin(admin.ModelAdmin):
    """
    Balances, prizes, results and referral money can be looked at here but not edited: changes go through
    the app's admin console, which locks the rows, checks the rules and writes the audit log.
    """

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False


admin.site.register(UserStats)
for money_model in (Wallet, AdWatch, PickedNumber, Result, Referral, ReferralReward, Winner):
    admin.site.register(money_model, ReadOnlyAdmin)


@admin.register(EmailOutbox)
class EmailOutboxAdmin(admin.ModelAdmin):
    """Emails still waiting to be sent, and those given up on."""
    list_display = ('subject', 'to', 'status', 'attempts', 'next_attempt_at', 'last_error', 'created_at')
    list_filter = ('status',)
    search_fields = ('subject', 'last_error')
    readonly_fields = ('to', 'subject', 'text', 'attachments', 'status', 'attempts', 'next_attempt_at', 'last_error',
                       'created_at')
    exclude = ('html',)
    actions = ['try_again']

    def has_add_permission(self, request):
        return False

    @admin.action(description='Try sending again')
    def try_again(self, request, queryset):
        n = queryset.filter(status='failed').update(status='pending', attempts=0, next_attempt_at=timezone.now())
        self.message_user(request, f'{n} email(s) will be sent again within a minute or two.')
