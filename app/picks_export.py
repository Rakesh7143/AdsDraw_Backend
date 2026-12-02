"""
Admin: download picked numbers as an Excel workbook (.xlsx) for a date range.

The app cannot attach a JWT to a browser download, so it is two steps:
1. POST /api/admin/picks/export-link/   {"from": "YYYY-MM-DD", "to": "YYYY-MM-DD"}   (admin, JWT)
   -> {"url": ".../api/admin/picks/export/?token=...", "expires_in": 120}
2. GET  /api/admin/picks/export/?token=...   (no JWT; the signed token is the permission)
   -> picks_<from>_to_<to>.xlsx

The token is signed with SECRET_KEY, names the admin and the dates, expires after
LINK_MAX_AGE seconds, and is checked again against the admin's current role.

Workbook sheets:
  Picks        one row per pick: date, time, user, picked number, winning number, Won/Lost/Pending, prize
  Users        one row per user in the range: picks, wins, losses, pending, prize total, win rate
  By number    one row per picked number per day: how many users, their usernames and names, result
  Daily results one row per day: winning number, status, picks, players, winners, prize pool, paid out
"""
import logging
from datetime import date, datetime, timedelta
from decimal import Decimal
from io import BytesIO

from django.contrib.auth import get_user_model
from django.core import signing
from django.db.models import Count
from django.http import HttpResponse
from django.urls import reverse
from django.utils import timezone
from rest_framework import status
from rest_framework.decorators import api_view, permission_classes, throttle_classes
from rest_framework.permissions import AllowAny
from rest_framework.response import Response

from .admin_users import ADMIN
from .models import PickedNumber, Result
from .security import audit
from .xlsx_safe import xl_row

logger = logging.getLogger(__name__)
User = get_user_model()

SALT = 'admin-picks-export'
LINK_MAX_AGE = 120           # seconds the download link stays valid
MAX_RANGE_DAYS = 366


def _parse_range(data):
    """Return (start, end) dates or raise ValueError with a readable message."""
    try:
        start = date.fromisoformat(str(data.get('from') or ''))
        end = date.fromisoformat(str(data.get('to') or ''))
    except ValueError:
        raise ValueError('Dates must be YYYY-MM-DD.')
    if start > end:
        raise ValueError('The start date is after the end date.')
    if (end - start).days + 1 > MAX_RANGE_DAYS:
        raise ValueError(f'Choose at most {MAX_RANGE_DAYS} days.')
    if start > timezone.localdate():
        raise ValueError('The start date is in the future.')
    return start, end


@api_view(['POST'])
@permission_classes(ADMIN)
def admin_picks_export_link(request):
    try:
        start, end = _parse_range(request.data if isinstance(request.data, dict) else {})
    except ValueError as e:
        return Response({'error': str(e)}, status=status.HTTP_400_BAD_REQUEST)
    count = PickedNumber.objects.filter(watch_date__range=(start, end)).count()
    token = signing.dumps({'u': request.user.pk, 'f': start.isoformat(), 't': end.isoformat()}, salt=SALT)
    url = request.build_absolute_uri(reverse('admin_picks_export')) + '?token=' + token
    return Response({'url': url, 'expires_in': LINK_MAX_AGE, 'rows': count, 'from': start.isoformat(), 'to': end.isoformat()})


# ── workbook ─────────────────────────────────────────────
def _name(u):
    full = u.get_full_name() if hasattr(u, 'get_full_name') else ''
    return full or u.username or u.email or f'User {u.pk}'


def build_workbook(start, end):
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Font, PatternFill
    from openpyxl.utils import get_column_letter

    results = {r.date: r for r in Result.objects.filter(date__range=(start, end))}
    picks = (PickedNumber.objects.filter(watch_date__range=(start, end))
             .select_related('user').order_by('watch_date', 'submitted_at'))

    HEAD_FILL = PatternFill('solid', fgColor='172B4D')
    HEAD_FONT = Font(bold=True, color='FFFFFF')
    WON_FILL = PatternFill('solid', fgColor='D4F5E5')
    LOST_FILL = PatternFill('solid', fgColor='FDE2E7')
    PEND_FILL = PatternFill('solid', fgColor='FFF4D6')
    RUPEE = '"₹"#,##0.00'

    def sheet(ws, headers, widths):
        ws.append(headers)
        for i, w in enumerate(widths, start=1):
            c = ws.cell(row=1, column=i)
            c.fill, c.font = HEAD_FILL, HEAD_FONT
            c.alignment = Alignment(vertical='center', horizontal='center', wrap_text=True)
            ws.column_dimensions[get_column_letter(i)].width = w
        ws.row_dimensions[1].height = 30
        ws.freeze_panes = 'A2'

    def finish(ws, ncols):
        if ws.max_row > 1:
            ws.auto_filter.ref = f'A1:{get_column_letter(ncols)}{ws.max_row}'

    wb = Workbook()

    # 1) every pick
    ws = wb.active
    ws.title = 'Picks'
    sheet(ws, ['Date', 'Time', 'User ID', 'Username', 'Name', 'Email', 'Phone', 'Picked number', 'Winning number', 'Result', 'Prize won'],
          [12, 10, 9, 18, 22, 28, 15, 10, 10, 11, 12])
    per_user, per_day, per_number = {}, {}, {}
    tz = timezone.get_current_timezone()
    for p in picks.iterator():
        u, r = p.user, results.get(p.watch_date)
        announced = bool(r and r.status == 'announced' and r.winning_number is not None)
        if p.is_winner:
            outcome = 'Won'
        elif announced:
            outcome = 'Lost'
        else:
            outcome = 'Pending'
        local = timezone.localtime(p.submitted_at, tz) if p.submitted_at else None
        ws.append(xl_row([
            p.watch_date, local.strftime('%H:%M:%S') if local else '', u.pk, u.username or '', _name(u), u.email or '',
            getattr(u, 'phone_number', '') or '', p.picked_number, r.winning_number if announced else None, outcome,
            float(p.prize_amount or 0),
        ]))
        row = ws.max_row
        ws.cell(row=row, column=1).number_format = 'DD-MMM-YYYY'
        ws.cell(row=row, column=11).number_format = RUPEE
        ws.cell(row=row, column=10).fill = WON_FILL if outcome == 'Won' else LOST_FILL if outcome == 'Lost' else PEND_FILL

        s = per_user.setdefault(u.pk, {'u': u, 'picks': 0, 'won': 0, 'lost': 0, 'pending': 0, 'prize': Decimal('0'), 'days': set()})
        s['picks'] += 1
        s['won' if outcome == 'Won' else 'lost' if outcome == 'Lost' else 'pending'] += 1
        s['prize'] += p.prize_amount or 0
        s['days'].add(p.watch_date)
        n = per_number.setdefault((p.watch_date, p.picked_number), {'users': [], 'outcome': outcome, 'prize': Decimal('0')})
        n['users'].append(u)
        n['prize'] += p.prize_amount or 0
        d = per_day.setdefault(p.watch_date, {'picks': 0, 'users': set()})
        d['picks'] += 1
        d['users'].add(u.pk)
    if ws.max_row == 1:
        ws.append(['No picks in this date range'])
    finish(ws, 11)

    # 2) per-user summary
    ws = wb.create_sheet('Users')
    sheet(ws, ['User ID', 'Username', 'Name', 'Email', 'Phone', 'Days played', 'Total picks', 'Wins', 'Losses', 'Pending', 'Win rate', 'Total prize won'],
          [9, 18, 22, 28, 15, 10, 10, 8, 8, 9, 9, 14])
    for s in sorted(per_user.values(), key=lambda x: (-x['won'], -x['prize'], -x['picks'])):
        u = s['u']
        decided = s['won'] + s['lost']
        ws.append(xl_row([u.pk, u.username or '', _name(u), u.email or '', getattr(u, 'phone_number', '') or '', len(s['days']),
                          s['picks'], s['won'], s['lost'], s['pending'], (s['won'] / decided) if decided else None, float(s['prize'])]))
        ws.cell(row=ws.max_row, column=11).number_format = '0.0%'
        ws.cell(row=ws.max_row, column=12).number_format = RUPEE
    finish(ws, 12)

    # 3) per picked number (per day): who picked it
    ws = wb.create_sheet('By number')
    sheet(ws, ['Date', 'Picked number', 'Users', 'Usernames', 'Names', 'Winning number', 'Result', 'Prize per user'],
          [12, 10, 8, 34, 40, 10, 10, 13])
    for (d, num), n in sorted(per_number.items(), key=lambda kv: (kv[0][0], -len(kv[1]['users']), kv[0][1])):
        r = results.get(d)
        announced = bool(r and r.status == 'announced' and r.winning_number is not None)
        users = n['users']
        ws.append(xl_row([d, num, len(users), ', '.join(x.username or f'#{x.pk}' for x in users), ', '.join(_name(x) for x in users),
                          r.winning_number if announced else None, n['outcome'], float(n['prize'] / len(users)) if users else 0]))
        row = ws.max_row
        ws.cell(row=row, column=1).number_format = 'DD-MMM-YYYY'
        ws.cell(row=row, column=8).number_format = RUPEE
        for col in (4, 5):
            ws.cell(row=row, column=col).alignment = Alignment(wrap_text=True, vertical='top')
        ws.cell(row=row, column=7).fill = WON_FILL if n['outcome'] == 'Won' else LOST_FILL if n['outcome'] == 'Lost' else PEND_FILL
    finish(ws, 8)

    # 4) per-day results
    ws = wb.create_sheet('Daily results')
    sheet(ws, ['Date', 'Winning number', 'Status', 'Announced by', 'Total picks', 'Players', 'Winners', 'Prize pool', 'Paid to winners'],
          [12, 10, 11, 11, 10, 9, 9, 12, 14])
    d = start
    while d <= end:
        r, x = results.get(d), per_day.get(d, {'picks': 0, 'users': set()})
        if r or x['picks']:
            ws.append([d, r.winning_number if r else None, (r.get_status_display() if r else 'No result'), (r.announced_by or '') if r else '',
                       x['picks'], len(x['users']), r.total_winners if r else 0, float(r.prize_pool) if r else None, float(r.total_distributed) if r else 0])
            ws.cell(row=ws.max_row, column=1).number_format = 'DD-MMM-YYYY'
            ws.cell(row=ws.max_row, column=8).number_format = RUPEE
            ws.cell(row=ws.max_row, column=9).number_format = RUPEE
        d += timedelta(days=1)
    finish(ws, 9)

    # info line at the bottom of the summary
    ws.append([])
    ws.append([f'Exported {timezone.localtime().strftime("%d %b %Y %H:%M")} · {start:%d %b %Y} to {end:%d %b %Y}'])

    out = BytesIO()
    wb.save(out)
    return out.getvalue(), len(per_user), sum(x['picks'] for x in per_day.values())


@api_view(['GET'])
@permission_classes([AllowAny])
@throttle_classes([])
def admin_picks_export(request):
    try:
        data = signing.loads(request.GET.get('token', ''), salt=SALT, max_age=LINK_MAX_AGE)
        admin = User.objects.get(pk=data['u'], is_superuser=True, is_active=True)
        start, end = date.fromisoformat(data['f']), date.fromisoformat(data['t'])
    except signing.SignatureExpired:
        return HttpResponse('This download link has expired. Go back to the admin console and tap Download again.', status=410, content_type='text/plain; charset=utf-8')
    except (signing.BadSignature, User.DoesNotExist, KeyError, ValueError, TypeError):
        return HttpResponse('Invalid download link.', status=403, content_type='text/plain; charset=utf-8')

    body, users, rows = build_workbook(start, end)
    request.user = admin  # for the audit entry
    audit(request, 'picks_export', summary=f'Exported {rows} picks ({users} users) {start} to {end}', start=str(start), end=str(end), rows=rows)
    resp = HttpResponse(body, content_type='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet')
    fname = f'picks_{start}.xlsx' if start == end else f'picks_{start}_to_{end}.xlsx'
    resp['Content-Disposition'] = f'attachment; filename="{fname}"'
    resp['Cache-Control'] = 'no-store'
    return resp
