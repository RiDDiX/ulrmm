# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

from pathlib import Path

from django.db import migrations

SHIPPED = Path(__file__).resolve().parents[1] / "shipped"


# Runs once, so an edited template stays edited and a deleted one stays deleted.
# A later version ships its changes in a new migration, which may replace the row
# only when the sha256 of template_md, template_css and template_variables all
# equal the values shipped before.
def add_client_evidence(apps, schema_editor):
    apps.get_model("reporting", "ReportTemplate").objects.get_or_create(
        name="Client evidence report",
        defaults={
            "type": "html",
            "depends_on": ["client"],
            "template_md": (SHIPPED / "client_evidence.html").read_text("utf-8"),
            "template_css": (SHIPPED / "client_evidence.css").read_text("utf-8"),
            "template_variables": (SHIPPED / "client_evidence.yml").read_text("utf-8"),
        },
    )


class Migration(migrations.Migration):
    dependencies = [
        ("reporting", "0004_link_history_users"),
    ]

    operations = [
        migrations.RunPython(
            add_client_evidence, reverse_code=migrations.RunPython.noop
        ),
    ]
