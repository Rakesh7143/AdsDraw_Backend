from decimal import Decimal

from django.db import migrations


def forwards(apps, schema_editor):
    CustomUser = apps.get_model('app', 'CustomUser')
    ReferralReward = apps.get_model('app', 'ReferralReward')

    # email is unique: blank values must be NULL, otherwise only one user can have no email
    CustomUser.objects.filter(email='').update(email=None)
    CustomUser.objects.filter(phone_number='').update(phone_number=None)

    # The old code recorded the ₹500 first-withdrawal bonus as an 'activity' reward.
    # Relabel it so the new code recognises it as already paid and never pays it twice.
    ReferralReward.objects.filter(
        reward_type='activity', amount=Decimal('500.00')
    ).update(reward_type='first_withdrawal')


def backwards(apps, schema_editor):
    ReferralReward = apps.get_model('app', 'ReferralReward')
    ReferralReward.objects.filter(reward_type='first_withdrawal').update(reward_type='activity')


class Migration(migrations.Migration):

    dependencies = [
        ('app', '0027_integrity_fixes'),
    ]

    operations = [
        migrations.RunPython(forwards, backwards),
    ]
