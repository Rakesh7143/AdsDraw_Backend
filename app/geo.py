"""
User location for the admin profile view: city, state and country.

* IP location: looked up on our own server from a free city database (MaxMind GeoLite2 or
  DB-IP Lite, settings.GEOIP_DB_PATH, installed with `python manage.py update_geoip`). No user IP
  address is sent to anyone. Without the database file, IP location is simply left empty.
* Development: the phone reaches runserver through `adb reverse`, so every request comes from
  127.0.0.1. With DEBUG on, a private IP is replaced by this computer's public IP (the phone is
  next to it), from GEOIP_DEV_PUBLIC_IP or looked up once. Never happens in production.
* Phone location: the app sends only the place names from the phone's reverse geocoder
  (never coordinates), and only if the user allowed location access.

Nothing here ever raises: location is a nice-to-have and must not break sign-in.
"""
import ipaddress
import logging
import os
import threading
from datetime import timedelta

from django.conf import settings
from django.utils import timezone

logger = logging.getLogger(__name__)

IP_REFRESH = timedelta(hours=12)   # re-check the same IP at most twice a day
_dev_ip = None                     # cached public IP of this dev machine
_reader = None
_reader_mtime = None
_lock = threading.Lock()


def _get_reader():
    """GeoLite2 reader, reopened automatically when the database file is replaced."""
    global _reader, _reader_mtime
    path = getattr(settings, 'GEOIP_DB_PATH', '')
    try:
        mtime = os.path.getmtime(path)
    except (OSError, TypeError):
        return None
    with _lock:
        if _reader is None or mtime != _reader_mtime:
            try:
                import geoip2.database
                if _reader is not None:
                    _reader.close()
                _reader = geoip2.database.Reader(path)
                _reader_mtime = mtime
            except Exception:
                logger.exception('Could not open GeoIP database %s', path)
                _reader = None
        return _reader


def is_public_ip(ip):
    try:
        addr = ipaddress.ip_address(str(ip))
    except ValueError:
        return False
    return addr.is_global


def _dev_public_ip():
    """DEBUG only: this computer's public IP (env GEOIP_DEV_PUBLIC_IP, else asked once from ipify)."""
    global _dev_ip
    if _dev_ip is None:
        _dev_ip = os.getenv('GEOIP_DEV_PUBLIC_IP', '').strip()
        if not _dev_ip:
            try:
                import requests
                _dev_ip = requests.get('https://api.ipify.org', timeout=3).text.strip()
            except Exception:
                _dev_ip = ''
        if not is_public_ip(_dev_ip):
            _dev_ip = ''
    return _dev_ip or None


def locatable_ip(ip):
    """The IP to look up: the client's if public; in DEBUG, a private one maps to this machine's."""
    if ip and is_public_ip(ip):
        return ip
    if settings.DEBUG:
        return _dev_public_ip()
    return None


def lookup_ip(ip):
    """{city, region, country, country_code} for a public IP, or None."""
    if not ip or not is_public_ip(ip):
        return None
    reader = _get_reader()
    if reader is None:
        return None
    try:
        r = reader.city(str(ip))
    except Exception:  # AddressNotFoundError and friends
        return None
    region = r.subdivisions.most_specific.name if r.subdivisions else ''
    out = {
        'city': (r.city.name or '')[:100],
        'region': (region or '')[:100],
        'country': (r.country.name or '')[:100],
        'country_code': (r.country.iso_code or '')[:2],
    }
    return out if any(out.values()) else None


def update_ip_location(user, ip):
    """Refresh the user's IP location if the IP changed or the last look-up is old."""
    try:
        from .models import UserLocation
        ip = locatable_ip(ip)
        if not ip:
            return
        loc = UserLocation.objects.filter(user=user).first()
        now = timezone.now()
        if loc and loc.ip == ip and loc.ip_updated_at and now - loc.ip_updated_at < IP_REFRESH:
            return
        found = lookup_ip(ip)
        if not found:
            return
        UserLocation.objects.update_or_create(user=user, defaults={
            'ip': ip, 'ip_city': found['city'], 'ip_region': found['region'],
            'ip_country': found['country'], 'ip_country_code': found['country_code'], 'ip_updated_at': now,
        })
    except Exception:
        logger.exception('IP location update failed for user %s', getattr(user, 'pk', None))


def _clean(value, n=100):
    return str(value or '').strip()[:n]


def save_gps_location(user, data):
    """Store the phone's place names. Returns the cleaned dict, or None if nothing usable came in."""
    from .models import UserLocation
    city, region, country = _clean(data.get('city')), _clean(data.get('region')), _clean(data.get('country'))
    code = _clean(data.get('country_code'), 2).upper()
    if code and not code.isalpha():
        code = ''
    if not (city or region or country):
        return None
    UserLocation.objects.update_or_create(user=user, defaults={
        'gps_city': city, 'gps_region': region, 'gps_country': country,
        'gps_country_code': code, 'gps_updated_at': timezone.now(),
    })
    return {'city': city, 'region': region, 'country': country, 'country_code': code}


def _label(*parts):
    return ', '.join(p for p in parts if p)


def location_payload(loc):
    """What the admin console shows. Phone location wins when there is one."""
    if loc is None:
        return {'label': '', 'source': None, 'gps': None, 'ip': None, 'mismatch': False}
    gps = None
    if loc.gps_updated_at and (loc.gps_city or loc.gps_region or loc.gps_country):
        gps = {'city': loc.gps_city, 'region': loc.gps_region, 'country': loc.gps_country,
               'country_code': loc.gps_country_code, 'updated_at': loc.gps_updated_at.isoformat(),
               'label': _label(loc.gps_city, loc.gps_region, loc.gps_country)}
    ip = None
    if loc.ip_updated_at and (loc.ip_city or loc.ip_region or loc.ip_country):
        ip = {'city': loc.ip_city, 'region': loc.ip_region, 'country': loc.ip_country,
              'country_code': loc.ip_country_code, 'updated_at': loc.ip_updated_at.isoformat(),
              'label': _label(loc.ip_city, loc.ip_region, loc.ip_country), 'ip': loc.ip}
    best = gps or ip
    # different countries from phone and network often means a VPN or proxy
    mismatch = bool(gps and ip and gps['country_code'] and ip['country_code'] and gps['country_code'] != ip['country_code'])
    return {
        'label': best['label'] if best else '',
        'source': 'gps' if gps else 'ip' if ip else None,
        'city': best['city'] if best else '', 'region': best['region'] if best else '',
        'country': best['country'] if best else '', 'country_code': best['country_code'] if best else '',
        'gps': gps, 'ip': ip, 'mismatch': mismatch,
    }


def short_label(loc):
    """'City, State' for list rows ('' if unknown)."""
    if loc is None:
        return ''
    if loc.gps_updated_at and (loc.gps_city or loc.gps_region):
        return _label(loc.gps_city, loc.gps_region)
    return _label(loc.ip_city, loc.ip_region) or loc.ip_country or loc.gps_country
