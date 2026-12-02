"""
Admin › Wallets: every user's money wallet with sorting, quick filters, a summary and an Excel export.

GET /api/admin/users-wallets/?page=1
    search   name, username, email or phone
    sort     balance_high (default) | balance_low | earned_high | withdrawn_high | newest | oldest | name
    status   all | has_balance | eligible | zero | pending | blocked
             eligible = balance >= the "Minimum withdrawal" setting
             pending  = has a withdrawal request waiting (pending / approved)
    min, max balance range in rupees
  -> {users, has_more, total_users, total_wallet_amount, summary}
  `summary` covers all users (not just the filtered ones) except `matched_*`, which follow the filters.

Excel download (the app cannot attach a JWT to a browser download, so it is two steps, like picks):
1. POST /api/admin/users-wallets/export-link/  {search?, sort?, status?, min?, max?}  (admin, JWT)
   -> {url, expires_in, rows}
2. GET  /api/admin/users-wallets/export/?token=...  (no JWT; the signed token is the permission)
   -> wallets_<date>.xlsx with sheets "Wallets" (one row per user, same filters and order) and "Summary".

Admin accounts are left out: their wallets are not player money.
"""
from decimal import Decimal, InvalidOperation
from io import BytesIO

from django.contrib.auth import get_user_model
from django.core import signing
from django.db.models import Count, DecimalField, Exists, OuterRef, Q, Subquery, Sum, Value
from django.db.models.functions import Coalesce, Lower
from django.http import HttpResponse
from django.urls import reverse
from django.utils import timezone
from rest_framework.decorators import api_view, permission_classes, throttle_classes
from rest_framework.permissions import AllowAny
from rest_framework.response import Response

from .admin_users import ADMIN
from .models import WithdrawalRequest
from .security import audit, conf
from .xlsx_safe import xl_row

User = get_user_model()
PAGE = 20
MONEY = DecimalField(max_digits=12, decimal_places=2)
ZERO = Value(Decimal('0.00'), output_field=MONEY)
OPEN_WITHDRAWAL = ('pending', 'approved')
SALT = 'admin-wallets-export'
LINK_MAX_AGE = 120  # seconds the download link stays valid
FILTER_KEYS = ('search', 'sort', 'status', 'min', 'max')

SORTS = {
    'balance_high': ('-balance', '-earned', 'id'),
    'balance_low': ('balance', 'id'),
    'earned_high': ('-earned', '-balance', 'id'),
    'withdrawn_high': ('-withdrawn', '-balance', 'id'),
    'newest': ('-date_joined', '-id'),
    'oldest': ('date_joined', 'id'),
    'name': (Lower('first_name').asc(), Lower('username').asc(), 'id'),
}
STATUS_LABEL = {'all': 'All users', 'has_balance': 'Has balance', 'eligible': 'Can withdraw',
                'zero': 'Zero balance', 'pending': 'Payout pending', 'blocked': 'Blocked'}


def _money(raw):
    try:
        v = Decimal(str(raw).strip())
        return v if v >= 0 else None
    except (InvalidOperation, ValueError, TypeError):
        return None


def _f(v):
    return float(v or 0)


def _min_withdrawal():
    return Decimal(str(conf('MIN_WITHDRAWAL_AMOUNT')))


def _base():
    """Every player with wallet figures annotated (users without a wallet row count as ₹0)."""
    open_wd = WithdrawalRequest.objects.filter(user=OuterRef('pk'), status__in=OPEN_WITHDRAWAL)
    open_sum = (open_wd.order_by().values('user').annotate(s=Sum('amount')).values('s'))
    return (User.objects.filter(is_superuser=False)
            .annotate(balance=Coalesce('wallet__available_balance', ZERO),
                      earned=Coalesce('wallet__total_earned', ZERO),
                      withdrawn=Coalesce('wallet__total_withdrawn', ZERO),
                      has_open_withdrawal=Exists(open_wd),
                      open_withdrawal_amount=Coalesce(Subquery(open_sum, output_field=MONEY), ZERO)))


def _clean_filters(params):
    """Only the known filter keys, as plain strings (also what goes into an export token)."""
    return {k: str(params.get(k)).strip() for k in FILTER_KEYS if params.get(k) not in (None, '')}


def _filtered(base, f, min_withdrawal):
    qs = base
    search = f.get('search', '')
    if search:
        qs = qs.filter(Q(username__icontains=search) | Q(first_name__icontains=search) |
                       Q(last_name__icontains=search) | Q(email__icontains=search) |
                       Q(phone_number__icontains=search))
    status = f.get('status') or 'all'
    if status == 'has_balance':
        qs = qs.filter(balance__gt=0)
    elif status == 'eligible':
        qs = qs.filter(balance__gte=min_withdrawal)
    elif status == 'zero':
        qs = qs.filter(balance__lte=0)
    elif status == 'pending':
        qs = qs.filter(has_open_withdrawal=True)
    elif status == 'blocked':
        qs = qs.filter(is_active=False)
    lo, hi = _money(f.get('min')), _money(f.get('max'))
    if lo is not None:
        qs = qs.filter(balance__gte=lo)
    if hi is not None:
        qs = qs.filter(balance__lte=hi)
    sort = f.get('sort') if f.get('sort') in SORTS else 'balance_high'
    return qs.order_by(*SORTS[sort])


def _summary(base, min_withdrawal):
    totals = base.aggregate(
        users=Count('id'),
        total_balance=Coalesce(Sum('balance'), ZERO),
        total_earned=Coalesce(Sum('earned'), ZERO),
        total_withdrawn=Coalesce(Sum('withdrawn'), ZERO),
        with_balance=Count('id', filter=Q(balance__gt=0)),
        eligible=Count('id', filter=Q(balance__gte=min_withdrawal)),
        eligible_amount=Coalesce(Sum('balance', filter=Q(balance__gte=min_withdrawal)), ZERO),
    )
    pending = WithdrawalRequest.objects.filter(status__in=OPEN_WITHDRAWAL, user__is_superuser=False).aggregate(
        n=Count('id'), amount=Coalesce(Sum('amount'), ZERO))
    top = base.filter(balance__gt=0).order_by('-balance', 'id').values('username', 'balance').first()
    return {
        'users': totals['users'],
        'total_balance': _f(totals['total_balance']),
        'total_earned': _f(totals['total_earned']),
        'total_withdrawn': _f(totals['total_withdrawn']),
        'with_balance': totals['with_balance'],
        'avg_balance': _f(totals['total_balance'] / totals['with_balance']) if totals['with_balance'] else 0.0,
        'eligible': totals['eligible'],
        'eligible_amount': _f(totals['eligible_amount']),
        'min_withdrawal': _f(min_withdrawal),
        'pending_withdrawals': pending['n'],
        'pending_amount': _f(pending['amount']),
        'top': {'username': top['username'], 'balance': _f(top['balance'])} if top else None,
    }


def _name(u):
    return f'{u.first_name} {u.last_name}'.strip() or u.username


@api_view(['GET'])
@permission_classes(ADMIN)
def admin_users_wallets(request):
    try:
        page = max(1, int(request.GET.get('page') or 1))
    except ValueError:
        page = 1
    min_withdrawal = _min_withdrawal()
    base = _base()
    qs = _filtered(base, _clean_filters(request.GET), min_withdrawal)

    matched = qs.aggregate(n=Count('id'), amount=Coalesce(Sum('balance'), ZERO))
    chunk = list(qs[(page - 1) * PAGE: page * PAGE + 1])

    users = []
    for u in chunk[:PAGE]:
        users.append({
            'id': u.id,
            'first_name': u.first_name,
            'name': _name(u),
            'username': u.username,
            'email': u.email,
            'phone': u.phone_number,
            'profile_pic': request.build_absolute_uri(u.profile_pic.url) if u.profile_pic else None,
            'wallet_balance': _f(u.balance),
            'total_earnings': _f(u.earned),
            'total_withdrawn': _f(u.withdrawn),
            'eligible': u.balance >= min_withdrawal,
            'pending_withdrawal': u.has_open_withdrawal,
            'blocked': not u.is_active,
            'date_joined': u.date_joined.strftime('%d %b %Y'),
            'referral_count': u.referral_count,
        })

    summary = _summary(base, min_withdrawal)
    summary.update(matched_users=matched['n'], matched_balance=_f(matched['amount']))
    return Response({
        'success': True,
        'users': users,
        'has_more': len(chunk) > PAGE,
        'total_users': matched['n'],
        'total_wallet_amount': summary['total_balance'],
        'summary': summary,
    })


# ── Excel export ─────────────────────────────────────────
@api_view(['POST'])
@permission_classes(ADMIN)
def admin_wallets_export_link(request):
    f = _clean_filters(request.data if isinstance(request.data, dict) else {})
    rows = _filtered(_base(), f, _min_withdrawal()).count()
    token = signing.dumps({'u': request.user.pk, 'f': f}, salt=SALT)
    url = request.build_absolute_uri(reverse('admin_wallets_export')) + '?token=' + token
    return Response({'url': url, 'expires_in': LINK_MAX_AGE, 'rows': rows})


def _describe(f):
    parts = [STATUS_LABEL.get(f.get('status') or 'all', 'All users')]
    if f.get('search'):
        parts.append(f'search "{f["search"]}"')
    lo, hi = _money(f.get('min')), _money(f.get('max'))
    if lo is not None or hi is not None:
        parts.append(f'balance ₹{lo or 0} to {"₹" + str(hi) if hi is not None else "any"}')
    return ', '.join(parts)


def build_workbook(f):
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Font, PatternFill
    from openpyxl.utils import get_column_letter

    min_withdrawal = _min_withdrawal()
    base = _base()
    qs = _filtered(base, f, min_withdrawal)

    HEAD_FILL = PatternFill('solid', fgColor='172B4D')
    HEAD_FONT = Font(bold=True, color='FFFFFF')
    YES_FILL = PatternFill('solid', fgColor='D4F5E5')
    WAIT_FILL = PatternFill('solid', fgColor='FFF4D6')
    BLOCK_FILL = PatternFill('solid', fgColor='FDE2E7')
    TOTAL_FILL = PatternFill('solid', fgColor='E9ECEF')
    RUPEE = '"₹"#,##0.00'

    wb = Workbook()
    ws = wb.active
    ws.title = 'Wallets'
    headers = ['#', 'User ID', 'Username', 'Name', 'Email', 'Phone', 'Joined', 'Account',
               'Balance', 'Total earned', 'Total withdrawn', 'Can withdraw', 'Payout waiting', 'Referrals']
    widths = [6, 9, 18, 22, 28, 15, 13, 10, 13, 14, 15, 13, 14, 10]
    ws.append(headers)
    for i, w in enumerate(widths, start=1):
        c = ws.cell(row=1, column=i)
        c.fill, c.font = HEAD_FILL, HEAD_FONT
        c.alignment = Alignment(vertical='center', horizontal='center', wrap_text=True)
        ws.column_dimensions[get_column_letter(i)].width = w
    ws.row_dimensions[1].height = 30
    ws.freeze_panes = 'C2'

    n = 0
    tot = {'bal': Decimal('0'), 'earned': Decimal('0'), 'out': Decimal('0'), 'wait': Decimal('0')}
    for u in qs.iterator():
        n += 1
        eligible = u.balance >= min_withdrawal
        ws.append(xl_row([n, u.id, u.username, _name(u), u.email or '', u.phone_number or '',
                          timezone.localtime(u.date_joined).date(), 'Active' if u.is_active else 'Blocked',
                          _f(u.balance), _f(u.earned), _f(u.withdrawn), 'Yes' if eligible else 'No',
                          _f(u.open_withdrawal_amount) or None, u.referral_count]))
        r = ws.max_row
        ws.cell(row=r, column=7).number_format = 'DD-MMM-YYYY'
        for col in (9, 10, 11, 13):
            ws.cell(row=r, column=col).number_format = RUPEE
        if eligible:
            ws.cell(row=r, column=12).fill = YES_FILL
        if u.has_open_withdrawal:
            ws.cell(row=r, column=13).fill = WAIT_FILL
        if not u.is_active:
            ws.cell(row=r, column=8).fill = BLOCK_FILL
        tot['bal'] += u.balance
        tot['earned'] += u.earned
        tot['out'] += u.withdrawn
        tot['wait'] += u.open_withdrawal_amount

    if n:
        ws.auto_filter.ref = f'A1:{get_column_letter(len(headers))}{ws.max_row}'
        ws.append(['', '', 'TOTAL', f'{n} users', '', '', '', '',
                   _f(tot['bal']), _f(tot['earned']), _f(tot['out']), '', _f(tot['wait']), ''])
        r = ws.max_row
        for col in range(1, len(headers) + 1):
            c = ws.cell(row=r, column=col)
            c.fill, c.font = TOTAL_FILL, Font(bold=True)
            if col in (9, 10, 11, 13):
                c.number_format = RUPEE
    else:
        ws.append(['No users match these filters'])

    # summary sheet
    s = _summary(base, min_withdrawal)
    sm = wb.create_sheet('Summary')
    sm.column_dimensions['A'].width = 34
    sm.column_dimensions['B'].width = 22
    title = sm.cell(row=1, column=1, value='Roz Pick · User wallets')
    title.font = Font(bold=True, size=14)
    sm.append([f'Exported {timezone.localtime().strftime("%d %b %Y %H:%M")}'])
    sm.append([f'Rows in "Wallets" sheet: {n} ({_describe(f)})'])
    sm.append([])
    lines = [
        ('All players', s['users'], None),
        ('Money in wallets', s['total_balance'], RUPEE),
        ('Players holding a balance', s['with_balance'], None),
        ('Average balance (of those)', s['avg_balance'], RUPEE),
        ('Minimum withdrawal', s['min_withdrawal'], RUPEE),
        ('Players who can withdraw', s['eligible'], None),
        ('Balance they can withdraw', s['eligible_amount'], RUPEE),
        ('Withdrawals waiting', s['pending_withdrawals'], None),
        ('Amount waiting', s['pending_amount'], RUPEE),
        ('Total earned (all time)', s['total_earned'], RUPEE),
        ('Total withdrawn (all time)', s['total_withdrawn'], RUPEE),
    ]
    for label, value, fmt in lines:
        sm.append([label, value])
        sm.cell(row=sm.max_row, column=1).font = Font(bold=True)
        if fmt:
            sm.cell(row=sm.max_row, column=2).number_format = fmt
    if s['top']:
        sm.append(['Biggest wallet', f"@{s['top']['username']} · ₹{s['top']['balance']:,.2f}"])
        sm.cell(row=sm.max_row, column=1).font = Font(bold=True)

    out = BytesIO()
    wb.save(out)
    return out.getvalue(), n


@api_view(['GET'])
@permission_classes([AllowAny])
@throttle_classes([])
def admin_wallets_export(request):
    try:
        data = signing.loads(request.GET.get('token', ''), salt=SALT, max_age=LINK_MAX_AGE)
        admin = User.objects.get(pk=data['u'], is_superuser=True, is_active=True)
        f = _clean_filters(data.get('f') or {})
    except signing.SignatureExpired:
        return HttpResponse('This download link has expired. Go back to the admin console and tap Download again.',
                            status=410, content_type='text/plain; charset=utf-8')
    except (signing.BadSignature, User.DoesNotExist, KeyError, ValueError, TypeError, AttributeError):
        return HttpResponse('Invalid download link.', status=403, content_type='text/plain; charset=utf-8')

    body, rows = build_workbook(f)
    request.user = admin  # for the audit entry
    audit(request, 'payout.wallets_export', summary=f'Exported {rows} user wallets ({_describe(f)})', rows=rows, filters=f)
    resp = HttpResponse(body, content_type='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet')
    resp['Content-Disposition'] = f'attachment; filename="wallets_{timezone.localdate()}.xlsx"'
    resp['Cache-Control'] = 'no-store'
    return resp
