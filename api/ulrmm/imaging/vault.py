# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

"""Key generations and authenticated ULBK v2 envelopes."""

import base64
import hashlib
import hmac
import secrets
import struct
import uuid
from datetime import timedelta

from django.core.cache import cache
from django.db import transaction
from django.utils import timezone
from django.views.decorators.debug import sensitive_variables

from cryptography.exceptions import InvalidTag
from cryptography.fernet import InvalidToken
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from rest_framework.exceptions import ValidationError

from remote.utils import decrypt_secret, encrypt_secret

from . import unlock
from .models import StorageKey
from .service import audit

HEADER = struct.Struct(">4sBBBB16s16sI12s")
CODECS = ("none", "gzip", "zstd")
PURPOSE = b"ulrmm.imaging.v2/"
KDF = dict(memory_cost=65536, iterations=3, lanes=4)


READING = "block verification or restore"


def _record(image, purpose):
    """A restore reads each block in a request of its own: reads of one point
    are recorded once an hour, every other access each time."""
    seen = f"imaging:key-read:{image.storage_key_id}:{image.pk}"
    if purpose == READING:
        if cache.get(seen):
            return
        # after the commit: a rollback takes the record along
        transaction.on_commit(lambda: cache.set(seen, 1, 3600), robust=True)
    audit(
        image.agent,
        "imaging",
        f"Backup key {image.storage_key_id} accessed for {purpose}, image {image.pk}.",
    )


def wipe(buf):
    buf[:] = bytes(len(buf))


def forget(image):
    for key in image.__dict__.pop("_chunk_keys", ()):
        wipe(key)


@sensitive_variables()
def _wrap_key(row, password):
    if not isinstance(password, str) or not 16 <= len(password) <= 8192:
        raise ValidationError(
            "Supply a passphrase or keyfile with at least 16 characters."
        )
    salt = bytes.fromhex(row.kdf["salt"])
    if row.kdf != {"salt": salt.hex(), **KDF} or len(salt) != 16:
        raise ValidationError("Unsupported backup key parameters.")
    return AESGCM(Argon2id(salt=salt, length=32, **KDF).derive(password.encode()))


@sensitive_variables()
def create_key(mode, password, actor):
    row = StorageKey(mode=mode)
    secret = bytearray(secrets.token_bytes(32))
    try:
        info = PURPOSE + row.id.bytes
        row.verifier = hmac.digest(secret, info, "sha256").hex()
        if mode == "escrow":
            row.wrapped = encrypt_secret(secret.hex(), info)
        else:
            row.kdf = {**KDF, "salt": secrets.token_hex(16)}
            nonce = secrets.token_bytes(12)
            row.wrapped = base64.b64encode(
                nonce + _wrap_key(row, password).encrypt(nonce, secret, info)
            ).decode()
        row.save(force_insert=True)
        audit(None, actor, f"Created {mode} backup key generation {row.id}.")
        return row
    finally:
        wipe(secret)


@sensitive_variables()
def unlock_key(row, password, seconds, actor):
    if row.mode != "zk":
        raise ValidationError("Only zero-knowledge keys can be unlocked.")
    data = base64.b64decode(row.wrapped, validate=True)
    try:
        secret = bytearray(
            _wrap_key(row, password).decrypt(
                data[:12], data[12:], PURPOSE + row.id.bytes
            )
        )
    except InvalidTag:
        raise ValidationError("Unable to unlock this backup key.") from None
    try:
        expires = timezone.now() + timedelta(seconds=seconds)
        unlock.start(row.id, secret, seconds)
        audit(
            None,
            actor,
            f"Unlocked backup key {row.id} for {seconds} seconds. Automatic lock at {expires.isoformat()}.",
        )
        return expires
    finally:
        wipe(secret)


def bind(image, rule, options):
    """Freeze the trust boundary for this point, including destination and route."""
    scope = options["dedup_scope"]
    if scope == "device":
        owner = image.agent_id
    elif scope == "site":
        owner = image.agent.site_id
    elif scope == "tenant":
        owner = image.agent.site.client_id
    else:
        owner = "global"
    if not owner or not image.target_id:
        raise ValidationError("A backup requires a resolved target and trust domain.")
    ref = uuid.uuid5(
        rule.storage_key_id,
        f"{image.target_id}/{image.destination}/{image.network_mode}/{scope}/{owner}",
    )
    if image.domain_ref and image.domain_ref != ref:
        raise ValidationError("The trust domain changed. Start a new backup.")
    image.storage_key = rule.storage_key
    image.domain_ref = ref
    image.protection = options


@sensitive_variables()
def keys(image, purpose):
    """Only domain keys enter the sealed agent claim. Never expose a repository root."""
    row = image.storage_key
    info = PURPOSE + row.id.bytes
    try:
        secret = (
            unlock.access(row.id)
            if row.mode == "zk"
            else bytearray.fromhex(decrypt_secret(row.wrapped, info))
        )
    except (InvalidToken, ValueError) as exc:
        raise unlock.Locked("Unable to unwrap the escrow key.") from exc
    try:
        if not hmac.compare_digest(
            row.verifier, hmac.digest(secret, info, "sha256").hex()
        ):
            raise unlock.Locked("Incorrect backup key.")
        if purpose:
            _record(image, purpose)
        domain = image.domain_ref.bytes
        return tuple(
            bytearray(hmac.digest(secret, label + domain, "sha256"))
            for label in (b"dedup/", b"data/")
        )
    finally:
        wipe(secret)


@sensitive_variables()
def claim(image):
    dedup, dek = keys(image, "sealed capture")
    try:
        return dict(
            domain=image.domain_ref.hex,
            key=image.storage_key_id.hex,
            dedup=dedup.hex(),
            dek=dek.hex(),
            sync_mode=image.protection["sync_mode"],
        )
    finally:
        wipe(dedup)
        wipe(dek)


def staging(image):
    return hashlib.sha256(b"pending/" + image.pk.bytes).hexdigest()


def namespace(ref):
    return hashlib.sha256(b"domain/" + ref.bytes).hexdigest()


def check_envelope(image, block, data):
    from .blocks import CorruptBlock

    if len(data) <= HEADER.size + 16:
        raise CorruptBlock
    header = data[: HEADER.size]
    magic, version, suite, codec, generation, domain, key, size, nonce = HEADER.unpack(
        header
    )
    if (magic, version, suite, generation, domain, key, size) != (
        b"ULBK",
        2,
        1,
        1,
        image.domain_ref.bytes,
        image.storage_key_id.bytes,
        block.size,
    ) or codec >= len(CODECS):
        raise CorruptBlock
    return header, codec, nonce


@sensitive_variables()
def open_chunk(image, block, data):
    from .blocks import CorruptBlock, decode

    header, codec, nonce = check_envelope(image, block, data)
    # ZK reads borrow fresh key material per block, even during long scrubs.
    # Record one access per request-local image, as with escrow.
    ephemeral = image.storage_key.mode == "zk"
    if not hasattr(image, "_chunk_keys"):
        purpose = None if getattr(image, "_zk_audited", False) else READING
        image._chunk_keys = keys(image, purpose)
        image._zk_audited = ephemeral
    dedup, dek = image._chunk_keys
    try:
        encoded = AESGCM(dek).decrypt(
            nonce, data[HEADER.size :], header + bytes.fromhex(block.digest)
        )
        return decode(encoded, CODECS[codec], block.size, block.digest, dedup)
    except InvalidTag:
        raise CorruptBlock from None
    finally:
        if ephemeral:
            forget(image)
