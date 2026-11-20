"""
Public legal pages: /privacy-policy/, /terms/ and /delete-account/.

These are the URLs entered in Google Play Console (Privacy policy URL, Data safety ›
"Delete account URL"). They must stay public (no login), load over HTTPS and never redirect
to a PDF or app store.

The text lives in app/legal_content/*.json - the same files the app bundles (copied to
AdsDraw_Frontend/constants/legal/ by `npm run sync:legal`), so the app and the website always
say the same thing. {{placeholders}} are filled from the admin Company settings.
"""
import functools
import html
import json
import re
from pathlib import Path

from django.http import Http404
from django.shortcuts import render
from django.utils.safestring import mark_safe
from django.views.decorators.cache import cache_control

from .security import conf

LEGAL_DIR = Path(__file__).resolve().parent / 'legal_content'
DOCS = ('privacy', 'terms')
DEFAULT_COMPANY = 'the Roz Pick team'
_BOLD = re.compile(r'\*\*(.+?)\*\*')


@functools.lru_cache(maxsize=None)
def load(name):
    if name not in DOCS:
        raise Http404
    return json.loads((LEGAL_DIR / f'{name}.json').read_text(encoding='utf-8'))


def contact_info(request):
    support = conf('SUPPORT_EMAIL_PUBLIC') or 'support@adsdraw.in'
    return {
        'company': conf('COMPANY_NAME') or DEFAULT_COMPANY,
        'address': conf('COMPANY_ADDRESS'),
        'support_email': support,
        'support_hours': conf('SUPPORT_HOURS'),
        'grievance_officer': conf('GRIEVANCE_OFFICER') or 'Grievance Officer, Roz Pick',
        'website': request.build_absolute_uri('/').rstrip('/'),
    }


def _fill(text, info):
    """Escape, apply {{placeholders}}, then **bold**. Returns safe HTML."""
    out = html.escape(text, quote=False)
    for key, value in info.items():
        out = out.replace('{{%s}}' % key, html.escape(str(value or '')))
    return mark_safe(_BOLD.sub(r'<strong>\1</strong>', out))


def _prepare(doc, info):
    sections = []
    for i, sec in enumerate(doc['sections'], 1):
        blocks = []
        for b in sec['blocks']:
            item = dict(b)
            if 'text' in b:
                item['html'] = _fill(b['text'], info)
            if 'items' in b:
                item['items_html'] = [_fill(t, info) for t in b['items']]
            if 'rows' in b:
                item['rows_html'] = [(_fill(a, info), _fill(c, info)) for a, c in b['rows']]
            blocks.append(item)
        sections.append({'n': i, 'id': sec['id'], 'title': sec['title'], 'blocks': blocks})
    return {**doc, 'intro_html': _fill(doc['intro'], info), 'sections': sections,
            'highlights': [{**h, 'html': _fill(h['text'], info)} for h in doc.get('highlights', [])]}


@cache_control(public=True, max_age=600)
def legal_page(request, name):
    info = contact_info(request)
    other = 'terms' if name == 'privacy' else 'privacy'
    return render(request, 'legal/document.html', {
        'doc': _prepare(load(name), info), 'info': info,
        'other': {'title': load(other)['title'], 'url': '/terms/' if other == 'terms' else '/privacy-policy/'},
    })


def privacy_policy(request):
    return legal_page(request, 'privacy')


def terms(request):
    return legal_page(request, 'terms')


@cache_control(public=True, max_age=600)
def delete_account_info(request):
    """Google Play 'Delete account URL': explains how to delete, what is removed and what is kept."""
    return render(request, 'legal/delete_account.html', {'info': contact_info(request)})
