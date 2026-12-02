"""
Install or refresh the IP -> city/state/country database used for user locations.

  python manage.py update_geoip                 # MaxMind GeoLite2 if MAXMIND_* keys are set,
                                                #   otherwise DB-IP "IP to City Lite" (free, no account)
  python manage.py update_geoip --file X.tar.gz # or install a file you downloaded yourself (.tar.gz, .gz or .mmdb)

Both are lookups on OUR server: no user IP is ever sent anywhere.
* MaxMind: free key at https://www.maxmind.com/en/geolite2/signup. Updated twice a week.
* DB-IP Lite: https://db-ip.com/db/download/ip-to-city-lite, CC BY 4.0 (credit "IP Geolocation by DB-IP"
  is shown in the admin console). Updated monthly.
Running this weekly (cron / Task Scheduler) is plenty.
"""
import datetime
import gzip
import io
import os
import shutil
import tarfile
import tempfile

import requests
from django.conf import settings
from django.core.management.base import BaseCommand, CommandError

URL = 'https://download.maxmind.com/geoip/databases/GeoLite2-City/download?suffix=tar.gz'
DBIP_URL = 'https://download.db-ip.com/free/dbip-city-lite-{month}.mmdb.gz'


class Command(BaseCommand):
    help = 'Download / install the GeoLite2-City database used for user locations.'

    def add_arguments(self, parser):
        parser.add_argument('--file', help='Install this .tar.gz or .mmdb instead of downloading.')

    def handle(self, *args, **opts):
        target = settings.GEOIP_DB_PATH
        os.makedirs(os.path.dirname(target), exist_ok=True)

        if opts.get('file'):
            src = opts['file']
            if not os.path.exists(src):
                raise CommandError(f'File not found: {src}')
            with open(src, 'rb') as f:
                data = f.read()
        else:
            acc, key = settings.MAXMIND_ACCOUNT_ID, settings.MAXMIND_LICENSE_KEY
            if acc and key:
                self.stdout.write('Downloading MaxMind GeoLite2-City…')
                r = requests.get(URL, auth=(acc, key), timeout=120)
                if r.status_code != 200:
                    raise CommandError(f'Download failed: HTTP {r.status_code} {r.text[:200]}')
                data = r.content
            else:
                data = self._download_dbip()

        mmdb = data if not data[:2] == b'\x1f\x8b' else self._extract(data)
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(target), suffix='.mmdb')
        with os.fdopen(fd, 'wb') as out:
            out.write(mmdb)
        self._check(tmp)
        shutil.move(tmp, target)  # atomic replace; the app reopens it automatically
        self.stdout.write(self.style.SUCCESS(f'GeoLite2-City installed at {target} ({len(mmdb) // 1024 // 1024} MB)'))

    def _download_dbip(self):
        """DB-IP City Lite: this month's file, or last month's early in the month."""
        today = datetime.date.today()
        last_month = today.replace(day=1) - datetime.timedelta(days=1)
        for month in (today.strftime('%Y-%m'), last_month.strftime('%Y-%m')):
            url = DBIP_URL.format(month=month)
            self.stdout.write(f'Downloading DB-IP City Lite {month}…')
            r = requests.get(url, timeout=300)
            if r.status_code == 200:
                return r.content
        raise CommandError('DB-IP download failed. Set MAXMIND_ACCOUNT_ID / MAXMIND_LICENSE_KEY, or pass --file.')

    @staticmethod
    def _extract(data):
        """Unpack a MaxMind .tar.gz, or a plain .mmdb.gz (DB-IP)."""
        if not tarfile.is_tarfile(io.BytesIO(data)) and not data[257:262] == b'ustar':
            try:
                return gzip.decompress(data)
            except OSError:
                pass
        with tarfile.open(fileobj=io.BytesIO(data), mode='r:gz') as tar:
            for member in tar.getmembers():
                if member.name.endswith('GeoLite2-City.mmdb') and member.isfile():
                    return tar.extractfile(member).read()
        raise CommandError('GeoLite2-City.mmdb was not found inside the archive.')

    @staticmethod
    def _check(path):
        try:
            import geoip2.database
            with geoip2.database.Reader(path) as reader:
                if 'City' not in reader.metadata().database_type:
                    raise CommandError(f'Not a City database: {reader.metadata().database_type}')
        except CommandError:
            os.remove(path)
            raise
        except Exception as e:
            os.remove(path)
            raise CommandError(f'The file is not a valid GeoLite2 database: {e}')
