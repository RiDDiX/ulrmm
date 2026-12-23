# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("deploy", "0017_backup_failed_event")]

    operations = [
        migrations.AddField(
            model_name="baseiso",
            name="provenance",
            field=models.JSONField(blank=True, default=dict),
        ),
        migrations.AlterField(
            model_name="baseiso",
            name="source_url",
            field=models.URLField(blank=True, max_length=2048),
        ),
    ]
