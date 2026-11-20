"""
Install or refresh MaxMind's free GeoLite2-City database (IP -> city/state/country).

  python manage.py update_geoip                 # download with MAXMIND_ACCOUNT_ID + MAXMIND_LICENSE_KEY
  python manage.py update_geoip --file X.tar.gz # or install a file you downloaded yourself (.tar.gz or .mmdb)

Get a free key at https://www.maxmind.com/en/geolite2/signup (Account › Manage license keys).
MaxMind updates GeoLite2 twice a week; running this weekly (cron / Task Scheduler) is plenty.
"""
import io
import os
import shutil
import tarfile
import tempfile

import requests
from django.conf import settings
from django.core.management.base import BaseCommand, CommandError

URL = 'https://download.maxmind.com/geoip/databases/GeoLite2-City/download?suffix=tar.gz'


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
            if not (acc and key):
                raise CommandError('Set MAXMIND_ACCOUNT_ID and MAXMIND_LICENSE_KEY in .env (free at maxmind.com), '
                                   'or pass --file with a downloaded GeoLite2-City file.')
            self.stdout.write('Downloading GeoLite2-City…')
            r = requests.get(URL, auth=(acc, key), timeout=120)
            if r.status_code != 200:
                raise CommandError(f'Download failed: HTTP {r.status_code} {r.text[:200]}')
            data = r.content

        mmdb = data if not data[:2] == b'\x1f\x8b' else self._extract(data)
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(target), suffix='.mmdb')
        with os.fdopen(fd, 'wb') as out:
            out.write(mmdb)
        self._check(tmp)
        shutil.move(tmp, target)  # atomic replace; the app reopens it automatically
        self.stdout.write(self.style.SUCCESS(f'GeoLite2-City installed at {target} ({len(mmdb) // 1024 // 1024} MB)'))

    @staticmethod
    def _extract(data):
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
