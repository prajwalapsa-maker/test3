# file_explorer/wsgi.py
"""
WSGI config for file_explorer project.
"""

import os

from django.core.wsgi import get_wsgi_application

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'file_explorer.settings')

application = get_wsgi_application()
