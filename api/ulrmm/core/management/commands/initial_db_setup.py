# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

from django.conf import settings
from django.core.cache import cache
from django.core.exceptions import ValidationError
from django.core.management.base import BaseCommand

from ulrmm.constants import CORESETTINGS_CACHE_KEY


class Command(BaseCommand):
    help = "Populate the initial CoreSettings singleton"

    def add_arguments(self, parser):
        parser.add_argument("--previous-mesh-sites", nargs="+", default=[])

    def handle(self, *args, **options):
        from core.models import CoreSettings

        try:
            CoreSettings().save()
        except ValidationError:
            previous = options["previous_mesh_sites"]
            if previous:
                # Only move the URL seeded by Compose. An operator can override it.
                CoreSettings.objects.filter(mesh_site__in=previous).update(
                    mesh_site=settings.MESH_SITE
                )
                cache.delete(CORESETTINGS_CACHE_KEY)
        self.stdout.write("Core db populated")
