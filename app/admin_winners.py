"""
Admin › Winners: real prize winners (Winner rows) with date range and filters.
Generated entries (FakeWinner) are not part of this view - see Daily results for those.

GET /api/admin/winners/?view=list|draws|top&page=1
    &from=YYYY-MM-DD&to=YYYY-MM-DD      (omit both = all time)
    &search=&status=all|credited|pending&number=7&min_prize=&max_prize=
    &repeat=1 (only users with 2+ wins ever)&sort=newest|oldest|prize_high|prize_low|name
Always returns `summary` for the filtered set; `items` depends on `view`.
"""
from datetime import datetime
from decimal import Decimal, InvalidOperation

from django.db.models import Avg, Count, Max, Min, Q, Sum
from rest_framework.decorators import api_view, permission_classes
from rest_framework.response import Response

from .admin_users import ADMIN
from .models import Result, Winner

PAGE = 25
SORTS = {
    'newest': ('-result__date', '-prize_amount', '-id'),
    'oldest': ('result__date', '-prize_amount', 'id'),
    'prize_high': ('-prize_amount', '-result__date', '-id'),
    'prize_low': ('prize_amount', '-result__date', '-id'),
    'name': ('user__first_name', 'user__username', '-result__date'),
}


def _date(raw, label):
    if not raw:
        return None
    try:
        return datetime.strptime(raw, '%Y-%m-%d').date()
    except ValueError:
        raise ValueError(f'Invalid {label} date. Use YYYY-MM-DD.')


def _money(raw, label):
    if raw in (None, ''):
        return None
    try:
        v = Decimal(str(raw))
    except InvalidOperation:
        raise ValueError(f'{label} must be an amount.')
    if v < 0:
        raise ValueError(f'{label} cannot be negative.')
    return v


def _name(u):
    return ' '.join(x for x in (u.first_name, u.last_name) if x) or u.username


def _filtered(request):
    g = request.GET
    d_from, d_to = _date(g.get('from'), 'from'), _date(g.get('to'), 'to')
    if d_from and d_to and d_from > d_to:
        raise ValueError('"From" date must be on or before the "To" date.')
    lo, hi = _money(g.get('min_prize'), 'Minimum prize'), _money(g.get('max_prize'), 'Maximum prize')
    if lo is not None and hi is not None and lo > hi:
        raise ValueError('Minimum prize is higher than the maximum.')

    qs = Winner.objects.select_related('user', 'result')
    if d_from:
        qs = qs.filter(result__date__gte=d_from)
    if d_to:
        qs = qs.filter(result__date__lte=d_to)
    q = (g.get('search') or '').strip().lstrip('@')
    if q:
        qs = qs.filter(Q(user__username__icontains=q) | Q(user__first_name__icontains=q) | Q(user__last_name__icontains=q)
                       | Q(user__email__icontains=q) | Q(user__phone_number__icontains=q))
    status = g.get('status') or 'all'
    if status in ('credited', 'paid'):
        qs = qs.filter(credited=True)
    elif status == 'pending':
        qs = qs.filter(credited=False)
    num = g.get('number')
    if num and str(num).isdigit():
        qs = qs.filter(winning_number=int(num))
    if lo is not None:
        qs = qs.filter(prize_amount__gte=lo)
    if hi is not None:
        qs = qs.filter(prize_amount__lte=hi)
    if g.get('repeat') in ('1', 'true'):
        repeaters = Winner.objects.values('user').annotate(n=Count('id')).filter(n__gte=2).values('user')
        qs = qs.filter(user__in=repeaters)
    return qs, d_from, d_to


@api_view(['GET'])
@permission_classes(ADMIN)
def admin_winners(request):
    try:
        qs, d_from, d_to = _filtered(request)
    except ValueError as e:
        return Response({'error': str(e)}, status=400)
    view = request.GET.get('view') or 'list'
    try:
        page = max(1, int(request.GET.get('page') or 1))
    except ValueError:
        page = 1

    agg = qs.aggregate(n=Count('id'), people=Count('user', distinct=True), total=Sum('prize_amount'), avg=Avg('prize_amount'),
                       biggest=Max('prize_amount'), draws=Count('result', distinct=True), first=Min('result__date'), last=Max('result__date'),
                       pending=Count('id', filter=Q(credited=False)), pending_amt=Sum('prize_amount', filter=Q(credited=False)))
    draws_in_range = Result.objects.filter(status='announced')
    if d_from:
        draws_in_range = draws_in_range.filter(date__gte=d_from)
    if d_to:
        draws_in_range = draws_in_range.filter(date__lte=d_to)
    total_draws = draws_in_range.count()
    top = qs.order_by('-prize_amount', '-result__date').first()
    summary = {
        'winners': agg['n'],
        'unique_winners': agg['people'],
        'total_prize': float(agg['total'] or 0),
        'avg_prize': round(float(agg['avg'] or 0), 2),
        'biggest': {'amount': float(top.prize_amount), 'user': top.user.username, 'date': top.result.date.isoformat()} if top else None,
        'draws_with_winners': agg['draws'],
        'draws_announced': total_draws,
        'draws_without_winners': max(0, total_draws - agg['draws']) if not _narrowed(request) else None,
        'pending': agg['pending'],
        'pending_amount': float(agg['pending_amt'] or 0),
        'first_date': agg['first'].isoformat() if agg['first'] else None,
        'last_date': agg['last'].isoformat() if agg['last'] else None,
    }

    if view == 'draws':
        rows = (qs.values('result__date', 'result__winning_number', 'result__prize_pool', 'result__announced_by')
                .annotate(winners=Count('id'), paid=Sum('prize_amount'), pending=Count('id', filter=Q(credited=False)))
                .order_by('-result__date'))
        chunk = list(rows[(page - 1) * PAGE: page * PAGE + 1])
        names = {}
        for w in qs.filter(result__date__in=[r['result__date'] for r in chunk[:PAGE]]).order_by('-prize_amount'):
            names.setdefault(w.result.date, []).append(w.user.username)
        items = [{
            'date': r['result__date'].isoformat(), 'winning_number': r['result__winning_number'],
            'prize_pool': float(r['result__prize_pool'] or 0), 'winners': r['winners'], 'paid': float(r['paid'] or 0),
            'pending': r['pending'], 'announced_by': r['result__announced_by'] or 'admin',
            'share_of_pool': round(float(r['paid'] or 0) / float(r['result__prize_pool']) * 100, 1) if r['result__prize_pool'] else None,
            'names': names.get(r['result__date'], [])[:6],
        } for r in chunk[:PAGE]]
        return Response({'success': True, 'view': view, 'summary': summary, 'items': items, 'has_more': len(chunk) > PAGE})

    if view == 'top':
        rows = (qs.values('user', 'user__username', 'user__first_name', 'user__last_name', 'user__is_active')
                .annotate(wins=Count('id'), total=Sum('prize_amount'), best=Max('prize_amount'), last=Max('result__date'))
                .order_by('-total', '-wins'))
        chunk = list(rows[(page - 1) * PAGE: page * PAGE + 1])
        offset = (page - 1) * PAGE
        items = [{
            'rank': offset + i + 1, 'user_id': r['user'], 'username': r['user__username'],
            'name': ' '.join(x for x in (r['user__first_name'], r['user__last_name']) if x) or r['user__username'],
            'blocked': not r['user__is_active'], 'wins': r['wins'], 'total': float(r['total'] or 0),
            'best': float(r['best'] or 0), 'last_win': r['last'].isoformat() if r['last'] else None,
        } for i, r in enumerate(chunk[:PAGE])]
        return Response({'success': True, 'view': view, 'summary': summary, 'items': items, 'has_more': len(chunk) > PAGE})

    order = SORTS.get(request.GET.get('sort'), SORTS['newest'])
    chunk = list(qs.order_by(*order)[(page - 1) * PAGE: page * PAGE + 1])
    win_counts = dict(Winner.objects.filter(user__in={w.user_id for w in chunk}).values('user').annotate(n=Count('id')).values_list('user', 'n'))
    items = [{
        'id': w.id, 'user_id': w.user_id, 'username': w.user.username, 'name': _name(w.user),
        'profile_pic': request.build_absolute_uri(w.user.profile_pic.url) if w.user.profile_pic else None,
        'blocked': not w.user.is_active,
        'winning_number': w.winning_number, 'prize_amount': float(w.prize_amount),
        'credited': w.credited, 'credited_at': w.credited_at.isoformat() if w.credited_at else None,
        'date': w.result.date.isoformat(), 'prize_pool': float(w.result.prize_pool or 0),
        'co_winners': max(0, (w.result.total_winners or 1) - 1),
        'share_of_pool': round(float(w.prize_amount) / float(w.result.prize_pool) * 100, 1) if w.result.prize_pool else None,
        'total_wins': win_counts.get(w.user_id, 1),
    } for w in chunk[:PAGE]]
    return Response({'success': True, 'view': 'list', 'summary': summary, 'items': items, 'has_more': len(chunk) > PAGE})


def _narrowed(request):
    """True when filters other than the date range are active (then 'draws without winners' isn't meaningful)."""
    g = request.GET
    return any(g.get(k) for k in ('search', 'number', 'min_prize', 'max_prize')) or g.get('repeat') in ('1', 'true') \
        or (g.get('status') or 'all') not in ('all', '')
