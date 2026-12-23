# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

import uuid

import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ("agents", "0006_keep_awake_ac"),
        ("clients", "0004_deployment_max_enrollments"),
        ("imaging", "0016_signing"),
    ]

    operations = [
        migrations.CreateModel(
            name="RestoreTest",
            fields=[
                (
                    "id",
                    models.UUIDField(
                        default=uuid.uuid4,
                        editable=False,
                        primary_key=True,
                        serialize=False,
                    ),
                ),
                ("point_at", models.DateTimeField()),
                ("method", models.CharField(blank=True, max_length=32)),
                (
                    "result",
                    models.CharField(
                        choices=[
                            ("passed", "Passed"),
                            ("failed", "Failed"),
                            ("inconclusive", "Inconclusive"),
                            ("not_possible", "Not Possible"),
                        ],
                        max_length=12,
                    ),
                ),
                ("reason", models.CharField(max_length=24)),
                ("detail", models.CharField(blank=True, max_length=255)),
                ("firmware", models.CharField(blank=True, max_length=4)),
                ("controller", models.CharField(blank=True, max_length=8)),
                ("accelerator", models.CharField(blank=True, max_length=4)),
                ("duration_seconds", models.PositiveIntegerField(default=0)),
                ("screenshot", models.BinaryField(null=True)),
                ("started_at", models.DateTimeField()),
                ("finished_at", models.DateTimeField(db_index=True)),
                (
                    "agent",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="restore_tests",
                        to="agents.agent",
                    ),
                ),
                (
                    "client",
                    models.ForeignKey(
                        null=True,
                        on_delete=django.db.models.deletion.SET_NULL,
                        related_name="+",
                        to="clients.client",
                    ),
                ),
                (
                    "image",
                    models.ForeignKey(
                        null=True,
                        on_delete=django.db.models.deletion.SET_NULL,
                        related_name="+",
                        to="imaging.image",
                    ),
                ),
            ],
            options={
                "indexes": [
                    models.Index(
                        fields=["agent", "-finished_at"], name="imaging_restore_test"
                    )
                ],
            },
        ),
    ]
