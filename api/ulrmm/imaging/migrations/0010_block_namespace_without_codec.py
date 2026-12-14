# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

# One transaction holds the moved block rows until it commits. Nothing writes
# them meanwhile: update.sh stops celerybeat, celery, nginx, nats-api, nats, rmm
# and daphne before "manage migrate" and starts them after it; in Docker a new
# release recreates (stops) api, ws, celery, celerybeat and natsapi before the
# init container migrates, and they start only after init has finished.

import hashlib

from django.db import migrations

SCOPE = ("agent_id", "destination", "network_mode", "compression", "compression_level")


def _namespace(scope):
    return hashlib.sha256(repr(tuple(scope)).encode()).hexdigest()


def forward(apps, schema_editor):
    """Moves the blocks of every namespace that its points and profiles still
    name to the namespace without compression settings. A digest the new
    namespace already holds stays where it is, for the points that use it;
    corrupt/ rows and namespaces nothing names are not touched."""
    ImageBlock = apps.get_model("imaging", "ImageBlock")
    scopes = set()
    for name in ("Image", "Profile"):
        model = apps.get_model("imaging", name)
        scopes.update(
            model.objects.exclude(agent_id=None).values_list(*SCOPE).distinct()
        )
    for scope in sorted(scopes):
        old, new = _namespace(scope), _namespace(scope[:3])
        rows = ImageBlock.objects.filter(namespace=old)
        # a row without codec was read with the point's compression; once the
        # namespace is shared by every compression it needs its own
        rows.filter(codec="").update(codec=scope[3])
        rows.exclude(
            digest__in=ImageBlock.objects.filter(namespace=new).values("digest")
        ).update(namespace=new)


class Migration(migrations.Migration):
    dependencies = [
        ("imaging", "0009_store_sparse_codec"),
    ]

    operations = [migrations.RunPython(forward, migrations.RunPython.noop)]
