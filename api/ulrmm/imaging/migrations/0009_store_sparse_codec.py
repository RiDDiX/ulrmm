# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("imaging", "0008_backuprun_claimed_hooks"),
    ]

    operations = [
        migrations.AddField(
            model_name="imageblock",
            name="codec",
            field=models.CharField(blank=True, db_default="", default="", max_length=4),
        ),
        migrations.AddField(
            model_name="image",
            name="sealed_parts",
            field=models.PositiveIntegerField(null=True),
        ),
        migrations.AddField(
            model_name="transfer",
            name="volume",
            field=models.CharField(blank=True, db_default="", default="", max_length=2),
        ),
    ]
