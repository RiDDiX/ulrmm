# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ("core", "0008_coresettings_imaging_root"),
    ]

    operations = [
        migrations.AddField(
            model_name="coresettings",
            name="imaging_delete_delay_hours",
            field=models.PositiveSmallIntegerField(db_default=24, default=24),
        ),
    ]
