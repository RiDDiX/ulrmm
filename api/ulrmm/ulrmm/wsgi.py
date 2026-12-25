# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

"""Module level ``application`` for uWSGI (see create_uwsgi_conf)."""

import os

from django.core.wsgi import get_wsgi_application
from django.urls import get_resolver

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "ulrmm.settings")
application = get_wsgi_application()

# before uWSGI forks: a worker recycled by max-requests has them already
get_resolver().url_patterns
