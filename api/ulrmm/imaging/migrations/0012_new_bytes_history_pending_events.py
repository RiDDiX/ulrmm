# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("imaging", "0011_point_protection_scrub_events"),
    ]

    operations = [
        migrations.AddField(
            model_name="devicebackupstate",
            name="new_bytes_history",
            field=models.JSONField(db_default={}, default=dict),
        ),
        migrations.CreateModel(
            name="ImagingEventPending",
            fields=[
                ("id", models.BigAutoField(primary_key=True, serialize=False)),
                ("at", models.DateTimeField()),
                ("actor", models.CharField(max_length=255)),
                ("kind", models.CharField(max_length=32)),
                ("data", models.TextField()),
            ],
        ),
    ]
