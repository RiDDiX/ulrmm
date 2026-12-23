# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ("patches", "0003_freebsd_platform"),
    ]

    operations = [
        migrations.AddField(
            model_name="patchhoststate",
            name="scanned_at",
            field=models.DateTimeField(blank=True, null=True),
        ),
    ]
