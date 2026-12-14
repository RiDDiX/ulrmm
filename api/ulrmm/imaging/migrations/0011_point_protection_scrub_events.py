# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

from django.db import migrations, models


def forward(apps, schema_editor):
    """An existing installation keeps its retention: the global policy, which
    every device inherits, gets hold_days 0; a new one gets the default 7."""
    BackupPolicy = apps.get_model("imaging", "BackupPolicy")
    Profile = apps.get_model("imaging", "Profile")
    policy = BackupPolicy.objects.filter(scope="global").first()
    if policy is None:
        if not Profile.objects.exists():
            return
        policy = BackupPolicy.objects.create(
            scope="global", name="Global default", config={}
        )
    if "hold_days" not in policy.config:
        policy.config = {**policy.config, "hold_days": 0}
        policy.save(update_fields=["config"])


class Migration(migrations.Migration):
    dependencies = [
        ("imaging", "0010_block_namespace_without_codec"),
    ]

    operations = [
        migrations.AddField(
            model_name="image",
            name="locked_until",
            field=models.DateTimeField(null=True),
        ),
        migrations.AddField(
            model_name="image",
            name="delete_after",
            field=models.DateTimeField(null=True),
        ),
        migrations.AddField(
            model_name="image",
            name="delete_requested_by",
            field=models.CharField(
                blank=True, db_default="", default="", max_length=255
            ),
        ),
        migrations.AddField(
            model_name="image",
            name="delete_reason",
            field=models.CharField(
                blank=True, db_default="", default="", max_length=255
            ),
        ),
        migrations.AddField(
            model_name="image",
            name="suspicious_at",
            field=models.DateTimeField(null=True),
        ),
        migrations.AddField(
            model_name="image",
            name="acknowledged_at",
            field=models.DateTimeField(null=True),
        ),
        migrations.AddField(
            model_name="image",
            name="acknowledged_by",
            field=models.CharField(
                blank=True, db_default="", default="", max_length=255
            ),
        ),
        migrations.AddField(
            model_name="imageblock",
            name="checked_at",
            field=models.DateTimeField(db_index=True, null=True),
        ),
        migrations.CreateModel(
            name="ImagingEvent",
            fields=[
                (
                    "seq",
                    models.PositiveBigIntegerField(primary_key=True, serialize=False),
                ),
                ("at", models.DateTimeField()),
                ("actor", models.CharField(max_length=255)),
                ("kind", models.CharField(max_length=32)),
                ("data", models.TextField()),
                ("prev", models.CharField(max_length=64)),
                ("hash", models.CharField(max_length=64)),
            ],
        ),
        migrations.RunPython(forward, migrations.RunPython.noop),
    ]
