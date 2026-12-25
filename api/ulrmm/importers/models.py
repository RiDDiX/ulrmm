# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

import json

from django.db import models

from core.models import EncryptedTextField
from logs.models import BaseAuditModel, hmac_marker

# never change: stored secrets could no longer be decrypted
SECRET_INFO = b"importers.ImportSource.secret"
SNAPSHOT_INFO = b"importers.ImportSource.snapshot"
DEVICE_DATA_INFO = b"importers.ImportedDevice.data"
RUN_RESULT_INFO = b"importers.ImportRun.result"


class EncryptedJSONField(EncryptedTextField):
    """A dict stored encrypted like the key store values. What the other
    server hands out holds its secrets in plain text (key store values, web
    hook headers, script arguments), so the column never does."""

    def from_db_value(self, value, expression, connection):
        value = super().from_db_value(value, expression, connection)
        return json.loads(value) if value else {}

    def get_prep_value(self, value):
        return super().get_prep_value(json.dumps(value))


class SourceKind(models.TextChoices):
    UPSTREAM = "upstream", "Compatible RMM server"
    NINJAONE = "ninjaone", "NinjaOne"


class MigrateState(models.TextChoices):
    NONE = "", "Not sent"
    SENT = "sent", "Installer sent"
    FAILED = "failed", "Sending failed"
    LINKED = "linked", "Linked to an agent"


class RemoveState(models.TextChoices):
    NONE = "", "Not requested"
    WAITING_HERE = "waiting_here", "Waiting for the device here"
    WAITING_THERE = "waiting_there", "Waiting for the device over there"
    SENDING = "sending", "Removal being sent"
    REMOVED = "removed", "Old agent removed"
    NOT_REMOVED = "not_removed", "Old agent not removed"


class RunState(models.TextChoices):
    QUEUED = "queued", "Queued"
    RUNNING = "running", "Running"
    DONE = "done", "Done"
    FAILED = "failed", "Failed"
    CUT_OFF = "cut_off", "Cut off"


class ImportSource(BaseAuditModel):
    kind = models.CharField(max_length=20, choices=SourceKind.choices)
    name = models.CharField(max_length=100)
    url = models.CharField(max_length=255)
    verify_tls = models.BooleanField(default=True)
    # read from an export file: no server behind it, url and secret stay empty
    from_file = models.BooleanField(default=False)
    # non-secret settings of the source, e.g. a NinjaOne client id
    options = models.JSONField(default=dict, blank=True)
    # JSON object of the source's secrets (API key, client secret, password)
    secret = EncryptedTextField(hkdf_info=SECRET_INFO, blank=True, default="")
    # normalized data of the last fetch, see sources.base.validate
    snapshot = EncryptedJSONField(
        hkdf_info=SNAPSHOT_INFO, unreadable="{}", blank=True, default=dict
    )
    last_fetch = models.DateTimeField(null=True, blank=True)
    last_import = models.DateTimeField(null=True, blank=True)
    last_error = models.CharField(max_length=500, blank=True, default="")
    # pks of the roles, policies and alert templates this source created, by
    # part: only those are handed to imported users, completed later or exclude
    # a device
    created = models.JSONField(default=dict, blank=True)

    def __str__(self) -> str:
        return self.name

    @staticmethod
    def serialize(source):
        return {
            "id": source.pk,
            "kind": source.kind,
            "name": source.name,
            "url": source.url,
            "verify_tls": source.verify_tls,
            "from_file": source.from_file,
            "options": source.options,
            # the log shows that a secret changed, never the secret
            "secret": hmac_marker(source.secret),
        }


class ImportedObject(models.Model):
    """The object here that a row of the source is, by the id over there, so
    that a rename on either side makes no second one, see known.py."""

    source = models.ForeignKey(
        ImportSource, related_name="known", on_delete=models.CASCADE
    )
    # one of known.KINDS
    kind = models.CharField(max_length=20)
    # the id over there
    ref = models.CharField(max_length=255)
    # its name over there in lower case, as the stored devices refer to it: a
    # list, a site's also holds its client, a script's its shell
    key = models.JSONField(default=list)
    # pk of the object here, which can be deleted
    local_id = models.BigIntegerField()
    # when it was created over there, in UTC; "" where the source does not say
    stamp = models.CharField(max_length=40, blank=True, default="")

    class Meta:
        unique_together = (("source", "kind", "ref"),)

    def __str__(self) -> str:
        return f"{self.kind} {self.ref}"


class ImportRun(models.Model):
    """One import of a source and its report."""

    source = models.ForeignKey(
        ImportSource, related_name="runs", on_delete=models.CASCADE
    )
    # who asked for it; the name outlives the user
    username = models.CharField(max_length=255)
    parts = models.JSONField(default=list)
    activate = models.BooleanField(default=False)
    state = models.CharField(
        max_length=20, choices=RunState.choices, default=RunState.QUEUED
    )
    created_at = models.DateTimeField(auto_now_add=True)
    started_at = models.DateTimeField(null=True, blank=True)
    finished_at = models.DateTimeField(null=True, blank=True)
    # last_fetch of the source when the import was asked for
    snapshot_at = models.DateTimeField(null=True, blank=True)
    error = models.CharField(max_length=500, blank=True, default="")
    # the parts that are committed, written together with each of them
    finished = models.JSONField(default=list)
    # how many entries, for the list of runs
    added = models.PositiveIntegerField(default=0)
    left_out = models.PositiveIntegerField(default=0)
    # what engine.run returned; of a run that failed, its finished parts
    result = EncryptedJSONField(
        hkdf_info=RUN_RESULT_INFO, unreadable="{}", blank=True, default=dict
    )

    def __str__(self) -> str:
        return f"{self.source_id}: {self.state}"


class ImportedDevice(models.Model):
    """A device of the source. It becomes an agent once the ulrmm agent
    enrolls on it, see link.on_enroll."""

    source = models.ForeignKey(
        ImportSource, related_name="devices", on_delete=models.CASCADE
    )
    # the device's id in the source
    ref = models.CharField(max_length=255)
    site = models.ForeignKey(
        "clients.Site", null=True, blank=True, on_delete=models.SET_NULL
    )
    hostname = models.CharField(max_length=255)
    serial = models.CharField(max_length=255, blank=True, default="")
    plat = models.CharField(max_length=20, blank=True, default="")
    goarch = models.CharField(max_length=20, blank=True, default="")
    monitoring_type = models.CharField(max_length=20, blank=True, default="")
    os_name = models.CharField(max_length=255, blank=True, default="")
    # description, notes and custom field values, applied when it links
    data = EncryptedJSONField(
        hkdf_info=DEVICE_DATA_INFO, unreadable="{}", blank=True, default=dict
    )
    agent = models.ForeignKey(
        "agents.Agent",
        null=True,
        blank=True,
        related_name="+",
        on_delete=models.SET_NULL,
    )
    migrate_state = models.CharField(
        max_length=20, choices=MigrateState.choices, blank=True, default=""
    )
    migrate_error = models.CharField(max_length=500, blank=True, default="")
    sent_at = models.DateTimeField(null=True, blank=True)
    # removal of the other RMM's agent, see removal.py; null: not requested
    remove_requested_at = models.DateTimeField(null=True, blank=True)
    remove_state = models.CharField(
        max_length=20, choices=RemoveState.choices, blank=True, default=""
    )
    # when the state last changed; for a removed agent the time of removal
    remove_at = models.DateTimeField(null=True, blank=True)
    remove_reason = models.CharField(max_length=500, blank=True, default="")
    # set before the removal call goes out: its answer can get lost
    remove_tried_at = models.DateTimeField(null=True, blank=True)
    # outcome of the remote-control recovery after a removal
    recovery = models.CharField(max_length=500, blank=True, default="")
    # claim of the last recovery command; after a failed one it also spaces
    # the retries, see removal.recover_due
    recovery_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        unique_together = (("source", "ref"),)

    def __str__(self) -> str:
        return self.hostname
