# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("imaging", "0013_storage_v2")]
    operations = [
        migrations.AddField(
            model_name="image", name="capture_manifest", field=models.JSONField(null=True)
        )
    ]
