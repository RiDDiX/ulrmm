# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

import django.db.models.deletion
import django.utils.timezone
import uuid
from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ("imaging", "0012_new_bytes_history_pending_events"),
    ]

    operations = [
        migrations.AlterField(
            model_name="backuprun",
            name="pause_reason",
            field=models.CharField(
                blank=True,
                choices=[
                    ("", "None"),
                    ("network", "Network"),
                    ("battery", "Battery"),
                    ("manual", "Manual"),
                ],
                default="",
                max_length=8,
            ),
        ),
        migrations.CreateModel(
            name="StorageKey",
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
                ("mode", models.CharField(max_length=8)),
                ("wrapped", models.TextField()),
                ("kdf", models.JSONField(default=dict)),
                ("verifier", models.CharField(max_length=64)),
                ("created_at", models.DateTimeField(default=django.utils.timezone.now)),
            ],
        ),
        migrations.AddField(
            model_name="backuppolicy",
            name="protection",
            field=models.JSONField(db_default={}, default=dict),
        ),
        migrations.AddField(
            model_name="backuprun",
            name="limits",
            field=models.JSONField(db_default={}, default=dict),
        ),
        migrations.AddField(
            model_name="backuprun",
            name="paused_by_user",
            field=models.BooleanField(db_default=False, default=False),
        ),
        migrations.AddField(
            model_name="image",
            name="domain_ref",
            field=models.UUIDField(db_index=True, null=True),
        ),
        migrations.AddField(
            model_name="image",
            name="protection",
            field=models.JSONField(db_default={}, default=dict),
        ),
        migrations.AddField(
            model_name="storagetarget",
            name="protection",
            field=models.JSONField(db_default={}, default=dict),
        ),
        migrations.AddField(
            model_name="backuppolicy",
            name="storage_key",
            field=models.ForeignKey(
                null=True,
                on_delete=django.db.models.deletion.PROTECT,
                to="imaging.storagekey",
            ),
        ),
        migrations.AddField(
            model_name="image",
            name="storage_key",
            field=models.ForeignKey(
                null=True,
                on_delete=django.db.models.deletion.PROTECT,
                to="imaging.storagekey",
            ),
        ),
        migrations.AddField(
            model_name="storagetarget",
            name="storage_key",
            field=models.ForeignKey(
                null=True,
                on_delete=django.db.models.deletion.PROTECT,
                to="imaging.storagekey",
            ),
        ),
        migrations.RunSQL(
            """
            CREATE FUNCTION imaging_guard_retention() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                IF TG_TABLE_NAME = 'imaging_imagepart' THEN
                    IF EXISTS (SELECT 1 FROM imaging_image WHERE id=OLD.image_id
                      AND locked_until > CURRENT_TIMESTAMP AND protection->>'lock_mode'='compliance')
                    THEN RAISE EXCEPTION 'immutable backup manifest'; END IF;
                ELSIF OLD.locked_until > CURRENT_TIMESTAMP AND OLD.protection->>'lock_mode'='compliance' THEN
                    IF TG_OP='DELETE' OR NEW.locked_until IS NULL OR NEW.locked_until < OLD.locked_until
                      OR NEW.protection IS DISTINCT FROM OLD.protection
                      OR NEW.domain_ref IS DISTINCT FROM OLD.domain_ref
                      OR NEW.storage_key_id IS DISTINCT FROM OLD.storage_key_id
                      OR NEW.raw_sha256 IS DISTINCT FROM OLD.raw_sha256
                    THEN RAISE EXCEPTION 'immutable backup point'; END IF;
                END IF;
                IF TG_OP='DELETE' THEN RETURN OLD; END IF;
                RETURN NEW;
            END $$;
            CREATE TRIGGER imaging_guard_point BEFORE UPDATE OR DELETE ON imaging_image
            FOR EACH ROW EXECUTE FUNCTION imaging_guard_retention();
            CREATE TRIGGER imaging_guard_part BEFORE UPDATE OR DELETE ON imaging_imagepart
            FOR EACH ROW EXECUTE FUNCTION imaging_guard_retention();
            """,
            """
            DROP TRIGGER imaging_guard_part ON imaging_imagepart;
            DROP TRIGGER imaging_guard_point ON imaging_image;
            DROP FUNCTION imaging_guard_retention();
            """,
        ),
    ]
