# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

import django.db.models.deletion
import uuid
from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ("agents", "0006_keep_awake_ac"),
        ("imaging", "0015_recovery"),
    ]

    operations = [
        migrations.CreateModel(
            name="SigningArtifact",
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
                ("name", models.CharField(max_length=128)),
                ("actor", models.CharField(max_length=256)),
                ("status", models.CharField(default="queued", max_length=32)),
                ("detail", models.CharField(blank=True, max_length=160)),
                ("test", models.BooleanField(default=False)),
                ("source_digest", models.CharField(max_length=64)),
                ("manifest", models.TextField(blank=True)),
                ("signature", models.TextField(blank=True)),
                ("submission", models.CharField(blank=True, max_length=128)),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                ("started_at", models.DateTimeField(null=True)),
            ],
        ),
        migrations.CreateModel(
            name="SigningProvider",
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
                ("kind", models.CharField(max_length=32)),
                ("name", models.CharField(max_length=96)),
                ("options", models.JSONField(default=dict)),
                ("encrypted", models.TextField()),
                ("chain", models.TextField(blank=True)),
                ("expires_at", models.DateTimeField(null=True)),
                ("revoked", models.BooleanField(default=False)),
                ("warning", models.IntegerField(default=-1)),
                ("last_test", models.CharField(blank=True, max_length=128)),
                ("created_at", models.DateTimeField(auto_now_add=True)),
            ],
        ),
        migrations.CreateModel(
            name="DriverHost",
            fields=[
                (
                    "id",
                    models.AutoField(
                        auto_created=True,
                        primary_key=True,
                        serialize=False,
                        verbose_name="ID",
                    ),
                ),
                ("telemetry", models.JSONField(default=dict)),
                ("seen", models.DateTimeField(null=True)),
                (
                    "agent",
                    models.OneToOneField(
                        on_delete=django.db.models.deletion.CASCADE, to="agents.agent"
                    ),
                ),
                (
                    "authority",
                    models.ForeignKey(
                        null=True,
                        on_delete=django.db.models.deletion.PROTECT,
                        to="imaging.signingprovider",
                    ),
                ),
            ],
        ),
        migrations.CreateModel(
            name="DriverRollout",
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
                ("wave", models.CharField(default="canary", max_length=16)),
                ("paused", models.BooleanField(default=False)),
                ("reason", models.CharField(blank=True, max_length=160)),
                ("soak_seconds", models.PositiveIntegerField()),
                ("error_percent", models.PositiveSmallIntegerField()),
                ("watchdog_seconds", models.PositiveIntegerField()),
                (
                    "allow_unsigned_or_test_signed_kernel_driver",
                    models.BooleanField(default=False),
                ),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                (
                    "artifact",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.PROTECT,
                        to="imaging.signingartifact",
                    ),
                ),
            ],
        ),
        migrations.AddField(
            model_name="signingartifact",
            name="authority",
            field=models.ForeignKey(
                on_delete=django.db.models.deletion.PROTECT,
                related_name="manifests",
                to="imaging.signingprovider",
            ),
        ),
        migrations.AddField(
            model_name="signingartifact",
            name="provider",
            field=models.ForeignKey(
                on_delete=django.db.models.deletion.PROTECT,
                to="imaging.signingprovider",
            ),
        ),
        migrations.CreateModel(
            name="DriverAssignment",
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
                ("wave", models.CharField(max_length=16)),
                ("status", models.CharField(default="waiting", max_length=24)),
                ("detail", models.CharField(blank=True, max_length=256)),
                ("updated_at", models.DateTimeField(auto_now=True)),
                (
                    "host",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        to="imaging.driverhost",
                    ),
                ),
                (
                    "rollout",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        to="imaging.driverrollout",
                    ),
                ),
            ],
            options={
                "constraints": [
                    models.UniqueConstraint(
                        fields=("rollout", "host"), name="driver_once"
                    ),
                    models.UniqueConstraint(
                        condition=models.Q(("status", "activating")),
                        fields=("host",),
                        name="driver_one_activation",
                    ),
                ],
            },
        ),
    ]
