"""
One place that decides what the app sees when something goes wrong.

Users get a short, professional message. The real error (database, queue, Python) is
written to the server log only - never sent to the phone, whatever DEBUG is set to.

* api_exception_handler  - DRF views (settings.REST_FRAMEWORK['EXCEPTION_HANDLER'])
* handler404 / handler500 - anything outside DRF (project/urls.py); JSON for /api/ paths
"""
import logging

from django.db import DatabaseError
from django.http import HttpResponse, JsonResponse
from rest_framework import exceptions, status
from rest_framework.response import Response
from rest_framework.views import exception_handler as drf_default_handler

logger = logging.getLogger('app.errors')

SERVER_ERROR = 'Something went wrong on our side. Please try again in a moment.'
BUSY_ERROR = 'Our service is busy right now. Please try again in a moment.'
NOT_FOUND = 'We couldn’t find what you were looking for.'
SESSION_EXPIRED = 'Your session has expired. Please log in again.'
NO_ACCESS = 'You don’t have access to this.'
TOO_MANY = 'Too many requests. Please wait a moment and try again.'
BAD_REQUEST = 'Please check the details and try again.'
METHOD = 'This action isn’t allowed.'


def _body(message, code):
    # 'error' and 'message' both set: different screens read different keys
    return {'success': False, 'status': 'error', 'error': message, 'message': message, 'code': code}


def api_exception_handler(exc, context):
    response = drf_default_handler(exc, context)
    view = context.get('view')
    where = f'{view.__class__.__name__}' if view else 'api'

    if response is None:
        # Not a DRF/HTTP error: a crash (database, cache/queue, bug). Log it, hide it.
        if isinstance(exc, DatabaseError):
            logger.exception('Database error in %s', where)
            return Response(_body(BUSY_ERROR, 'server_busy'), status=status.HTTP_503_SERVICE_UNAVAILABLE)
        logger.exception('Unhandled error in %s', where)
        return Response(_body(SERVER_ERROR, 'server_error'), status=status.HTTP_500_INTERNAL_SERVER_ERROR)

    # DRF's own wording ("Given token not valid for any token type", "Authentication
    # credentials were not provided.", ...) is technical - replace it.
    if isinstance(exc, (exceptions.NotAuthenticated, exceptions.AuthenticationFailed)):
        response.data = _body(SESSION_EXPIRED, 'not_authenticated')
    elif isinstance(exc, exceptions.PermissionDenied):
        response.data = _body(NO_ACCESS, 'no_access')
    elif isinstance(exc, exceptions.NotFound):
        response.data = _body(NOT_FOUND, 'not_found')
    elif isinstance(exc, exceptions.Throttled):
        wait = getattr(exc, 'wait', None)
        msg = f'Too many requests. Please wait {int(wait) + 1} seconds and try again.' if wait else TOO_MANY
        response.data = _body(msg, 'throttled')
    elif isinstance(exc, exceptions.MethodNotAllowed):
        response.data = _body(METHOD, 'method_not_allowed')
    elif isinstance(exc, (exceptions.ParseError, exceptions.UnsupportedMediaType)):
        response.data = _body(BAD_REQUEST, 'bad_request')
    # ValidationError keeps its field messages ("This field is required.") - those are for the user.
    return response


def _wants_json(request):
    return request.path.startswith('/api/')


def handler404(request, exception=None):
    if _wants_json(request):
        return JsonResponse(_body(NOT_FOUND, 'not_found'), status=404)
    return HttpResponse('Page not found.', status=404, content_type='text/plain; charset=utf-8')


def handler500(request):
    # Django has already logged the traceback (django.request logger).
    if _wants_json(request):
        return JsonResponse(_body(SERVER_ERROR, 'server_error'), status=500)
    return HttpResponse('Something went wrong on our side. Please try again in a moment.', status=500,
                        content_type='text/plain; charset=utf-8')


class ApiErrorMiddleware:
    """
    Catches crashes outside DRF's handler (other middleware, plain Django views) on /api/
    paths and answers with the professional message - even when DEBUG is on, where Django
    would otherwise show its technical error page.
    """

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        return self.get_response(request)

    def process_exception(self, request, exception):
        if not _wants_json(request):
            return None
        if isinstance(exception, DatabaseError):
            logger.exception('Database error at %s', request.path)
            return JsonResponse(_body(BUSY_ERROR, 'server_busy'), status=503)
        logger.exception('Unhandled error at %s', request.path)
        return JsonResponse(_body(SERVER_ERROR, 'server_error'), status=500)
