from django.apps import AppConfig


class AppConfig(AppConfig):
    default_auto_field = 'django.db.models.BigAutoField'
    name = 'app'

    def ready(self):
        # Keep Redis in step with the database: every save/delete drops the affected cache keys.
        from . import cache_sync
        cache_sync.connect()
