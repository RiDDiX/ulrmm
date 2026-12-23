# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

from django.core.management.base import BaseCommand


class Command(BaseCommand):
    help = (
        "Ends every queued command and script as unknown. Run it after a "
        "database was restored and before the services start: what waited in "
        "the backup may have run since."
    )

    def handle(self, *args, **options):
        from agents.queued import hold_all

        self.stdout.write(f"{hold_all()} queued commands were set to unknown")
