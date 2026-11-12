from django.contrib import admin
from django.contrib.auth.admin import UserAdmin
from .models import *


from django.contrib import admin
from django.contrib.auth.admin import UserAdmin
from .models import CustomUser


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
