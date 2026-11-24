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



admin.site.register(Wallet)
admin.site.register(UserStats)
admin.site.register(AdWatch)
admin.site.register(PickedNumber)
admin.site.register(Result)
admin.site.register(Referral)
admin.site.register(ReferralReward)
admin.site.register(Winner)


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
