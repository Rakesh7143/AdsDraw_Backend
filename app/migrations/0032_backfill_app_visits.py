"""
Seed AppVisit history for the last 90 days from activity we already store
(sign-ins, ad watches, number picks), so the admin "Daily visitors" chart isn't empty
on day one. It's a lower bound: users who opened the app but did none of those
aren't counted. From this release on, the app's presence pings record every visit.
"""
from datetime import timedelta

from django.db import migrations
from django.utils import timezone

DAYS = 90


def backfill(apps, schema_editor):
    AppVisit = apps.get_model('app', 'AppVisit')
    LoginEvent = apps.get_model('app', 'LoginEvent')
    AdWatch = apps.get_model('app', 'AdWatch')
    PickedNumber = apps.get_model('app', 'PickedNumber')

    since = timezone.now() - timedelta(days=DAYS)
    seen = {}  # (user_id, local date) -> [first, last, events]

    def add(user_id, at):
        if not user_id or not at:
            return
        key = (user_id, timezone.localtime(at).date())
        row = seen.get(key)
        if row is None:
            seen[key] = [at, at, 1]
        else:
            row[0] = min(row[0], at)
            row[1] = max(row[1], at)
            row[2] += 1

    for uid, at in LoginEvent.objects.filter(created_at__gte=since).values_list('user_id', 'created_at').iterator():
        add(uid, at)
    for uid, at in AdWatch.objects.filter(watched_at__gte=since).values_list('user_id', 'watched_at').iterator():
        add(uid, at)
    for uid, at in PickedNumber.objects.filter(submitted_at__gte=since).values_list('user_id', 'submitted_at').iterator():
        add(uid, at)

    rows = [
        # opens is unknown for the past; 1 means "visited at least once"
        AppVisit(user_id=uid, date=d, first_seen=first, last_seen=last, left_at=last, opens=1, device='')
        for (uid, d), (first, last, _n) in seen.items()
    ]
    AppVisit.objects.bulk_create(rows, batch_size=500, ignore_conflicts=True)


class Migration(migrations.Migration):

    dependencies = [
        ('app', '0031_app_visit'),
    ]

    operations = [
        migrations.RunPython(backfill, migrations.RunPython.noop),
    ]
