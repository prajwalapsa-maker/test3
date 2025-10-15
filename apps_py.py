# explorer/apps.py
from django.apps import AppConfig

class ExplorerConfig(AppConfig):
    default_auto_field = 'django.db.models.BigAutoField'
    name = 'explorer'
    verbose_name = 'File Explorer'
    
    def ready(self):
        """Initialize app settings"""
        # Import signal handlers or perform initialization
        pass
