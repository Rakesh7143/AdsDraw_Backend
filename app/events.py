"""
Dashboard events: admin-made banners (image/logo, title, theme, animation, call-to-action)
shown on every user's dashboard between start_at and end_at.

Admin:  GET/POST   /api/admin/events/            (multipart for the image)
        GET/PATCH/DELETE /api/admin/events/<id>/  (PATCH multipart; remove_image=true clears it)
Users:  GET        /api/events/                   events that are live right now
"""
import io
import logging
import os
import uuid
from datetime import datetime

from django.core.files.base import ContentFile
from django.utils import timezone
from PIL import Image, ImageOps
from rest_framework.decorators import api_view, parser_classes, permission_classes
from rest_framework.parsers import FormParser, JSONParser, MultiPartParser
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from .admin_users import ADMIN
from .models import DashboardEvent
from .security import audit
from .serializers import IMAGE_MAX_PIXELS

logger = logging.getLogger(__name__)

THEMES = ('aurora', 'sunset', 'ocean', 'emerald', 'royal', 'midnight', 'gold', 'candy')
EFFECTS = ('sparkles', 'bubbles', 'confetti', 'glow', 'none')
TARGETS = ('', 'draw', 'games', 'wallet', 'referral', 'winners', 'spin')
IMAGE_EXT = ('.jpg', '.jpeg', '.png', '.webp')
IMAGE_MAX_BYTES = 8 * 1024 * 1024
IMAGE_MAX_SIDE = 1200


def _clean_image(f):
    """Validate, fix rotation, shrink to IMAGE_MAX_SIDE. Keeps transparency (PNG) so logos look right."""
    ext = os.path.splitext(f.name or '')[1].lower()
    if ext and ext not in IMAGE_EXT:
        raise ValueError('Image must be JPG, PNG or WEBP.')
    if f.size > IMAGE_MAX_BYTES:
        raise ValueError('Image must be 8 MB or smaller.')
    try:
        img = Image.open(f)
        too_large = img.width * img.height > IMAGE_MAX_PIXELS
        if not too_large:
            img = ImageOps.exif_transpose(img)
    except Exception:
        raise ValueError('That file is not a valid image.')
    if too_large:
        raise ValueError('That image is too large. Choose a smaller one.')
    img.thumbnail((IMAGE_MAX_SIDE, IMAGE_MAX_SIDE), Image.LANCZOS)
    buf = io.BytesIO()
    if img.mode in ('RGBA', 'LA', 'P') and ('transparency' in img.info or img.mode != 'P'):
        img.convert('RGBA').save(buf, format='PNG', optimize=True)
        name = f'{uuid.uuid4().hex}.png'
    else:
        img.convert('RGB').save(buf, format='JPEG', quality=88, optimize=True)
        name = f'{uuid.uuid4().hex}.jpg'
    return ContentFile(buf.getvalue(), name=name)


def _parse_dt(raw, label):
    if not raw:
        raise ValueError(f'{label} is required.')
    try:
        dt = datetime.fromisoformat(str(raw).replace('Z', '+00:00'))
    except ValueError:
        raise ValueError(f'{label} is not a valid date/time.')
    return timezone.make_aware(dt, timezone.get_current_timezone()) if timezone.is_naive(dt) else dt


def _status(e, now=None):
    now = now or timezone.now()
    if now >= e.end_at:
        return 'ended'
    if not e.is_active:
        return 'paused'
    return 'scheduled' if now < e.start_at else 'live'


def _row(e, request, admin=False):
    row = {
        'id': e.id,
        'title': e.title,
        'subtitle': e.subtitle,
        'image': request.build_absolute_uri(e.image.url) if e.image else None,
        'theme': e.theme,
        'effect': e.effect,
        'cta_label': e.cta_label,
        'cta_target': e.cta_target,
        'start_at': e.start_at.isoformat(),
        'end_at': e.end_at.isoformat(),
    }
    if admin:
        row.update({
            'is_active': e.is_active,
            'priority': e.priority,
            'status': _status(e),
            'created_by': e.created_by.username if e.created_by_id and e.created_by else None,
            'updated_at': e.updated_at.isoformat(),
        })
    return row


def _apply(e, data, files, creating):
    """Validate the payload into `e`. Returns {field: message} errors."""
    errors = {}
    if creating or 'title' in data:
        title = (data.get('title') or '').strip()
        if not title:
            errors['title'] = 'Give the event a title.'
        elif len(title) > 80:
            errors['title'] = 'Max 80 characters.'
        e.title = title[:80]
    if 'subtitle' in data:
        sub = (data.get('subtitle') or '').strip()
        if len(sub) > 160:
            errors['subtitle'] = 'Max 160 characters.'
        e.subtitle = sub[:160]
    if 'theme' in data:
        if data['theme'] not in THEMES:
            errors['theme'] = 'Unknown theme.'
        e.theme = data['theme']
    if 'effect' in data:
        if data['effect'] not in EFFECTS:
            errors['effect'] = 'Unknown effect.'
        e.effect = data['effect']
    if 'cta_target' in data:
        if (data.get('cta_target') or '') not in TARGETS:
            errors['cta_target'] = 'Unknown screen.'
        e.cta_target = data.get('cta_target') or ''
    if 'cta_label' in data:
        e.cta_label = (data.get('cta_label') or '').strip()[:30]
    if e.cta_target and not e.cta_label:
        e.cta_label = 'Open'
    if 'is_active' in data:
        e.is_active = str(data['is_active']).lower() in ('1', 'true', 'yes', 'on')
    if 'priority' in data:
        try:
            e.priority = max(-100, min(100, int(data['priority'])))
        except (TypeError, ValueError):
            errors['priority'] = 'Enter a whole number.'
    for field, label in (('start_at', 'Start time'), ('end_at', 'End time')):
        if creating or field in data:
            try:
                setattr(e, field, _parse_dt(data.get(field), label))
            except ValueError as ex:
                errors[field] = str(ex)
    if 'start_at' not in errors and 'end_at' not in errors and e.start_at and e.end_at and e.end_at <= e.start_at:
        errors['end_at'] = 'End time must be after the start time.'
    if files.get('image'):
        try:
            e._new_image = _clean_image(files['image'])
        except ValueError as ex:
            errors['image'] = str(ex)
    return errors


def _save_image(e, data):
    old = e.image.name if e.image else None
    new = getattr(e, '_new_image', None)
    if new is not None:
        e.image.save(new.name, new, save=False)
    elif str(data.get('remove_image', '')).lower() in ('1', 'true', 'yes'):
        e.image = None
    e.save()
    if old and old != (e.image.name if e.image else None):
        try:
            e.image.storage.delete(old)
        except Exception:
            logger.warning('Could not delete old event image %s', old)


@api_view(['GET', 'POST'])
@permission_classes(ADMIN)
@parser_classes([MultiPartParser, FormParser, JSONParser])
def admin_events(request):
    """GET ?status=all|live|scheduled|ended|paused · POST multipart {title, subtitle, image, theme, effect, cta_*, start_at, end_at, ...}"""
    if request.method == 'POST':
        e = DashboardEvent(created_by=request.user)
        errors = _apply(e, request.data, request.FILES, creating=True)
        if errors:
            return Response({'success': False, 'error': 'Please fix the highlighted fields.', 'errors': errors}, status=400)
        _save_image(e, request.data)
        audit(request, 'event.create', summary=f'Created event “{e.title}”', event_id=e.id,
              start=e.start_at.isoformat(), end=e.end_at.isoformat())
        return Response({'success': True, 'event': _row(e, request, admin=True)}, status=201)

    now = timezone.now()
    events = list(DashboardEvent.objects.select_related('created_by'))
    rows = [_row(e, request, admin=True) for e in events]
    counts = {s: 0 for s in ('live', 'scheduled', 'paused', 'ended')}
    for r in rows:
        counts[r['status']] += 1
    wanted = request.GET.get('status') or 'all'
    if wanted != 'all':
        rows = [r for r in rows if r['status'] == wanted]
    order = {'live': 0, 'scheduled': 1, 'paused': 2, 'ended': 3}
    rows.sort(key=lambda r: (order[r['status']], -r['priority'], r['start_at'] if r['status'] != 'ended' else ''))
    if wanted == 'ended':
        rows.sort(key=lambda r: r['end_at'], reverse=True)
    return Response({'success': True, 'events': rows, 'counts': counts, 'server_time': now.isoformat(),
                     'themes': THEMES, 'effects': EFFECTS, 'targets': [t for t in TARGETS if t]})


@api_view(['GET', 'PATCH', 'DELETE'])
@permission_classes(ADMIN)
@parser_classes([MultiPartParser, FormParser, JSONParser])
def admin_event_detail(request, event_id):
    e = DashboardEvent.objects.filter(pk=event_id).first()
    if not e:
        return Response({'success': False, 'error': 'Event not found'}, status=404)
    if request.method == 'DELETE':
        title = e.title
        if e.image:
            e.image.delete(save=False)
        e.delete()
        audit(request, 'event.delete', summary=f'Deleted event “{title}”', event_id=event_id)
        return Response({'success': True})
    if request.method == 'PATCH':
        errors = _apply(e, request.data, request.FILES, creating=False)
        if errors:
            return Response({'success': False, 'error': 'Please fix the highlighted fields.', 'errors': errors}, status=400)
        _save_image(e, request.data)
        audit(request, 'event.update', summary=f'Updated event “{e.title}”', event_id=e.id,
              fields=sorted(set(request.data.keys()) | set(request.FILES.keys())))
    return Response({'success': True, 'event': _row(e, request, admin=True)})


@api_view(['GET'])
@permission_classes([IsAuthenticated])
def user_events(request):
    """Events live right now, highest priority first (max 8)."""
    now = timezone.now()
    qs = DashboardEvent.objects.filter(is_active=True, start_at__lte=now, end_at__gt=now)[:8]
    return Response({'success': True, 'server_time': now.isoformat(), 'events': [_row(e, request) for e in qs]})
