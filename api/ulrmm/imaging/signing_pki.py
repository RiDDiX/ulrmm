# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

"""An independent code-signing hierarchy. No enrollment or TLS key is reusable here."""

import base64
import json
import re
import secrets
from datetime import timedelta
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import pkcs12
from django.conf import settings
from django.utils import timezone
from django.utils.dateparse import parse_datetime
from django.views.decorators.debug import sensitive_variables

from remote.utils import decrypt_secret, encrypt_secret
from .models import SigningProvider
from .service import audit
from .vault import wipe

INTERNAL = "internal_pki"
LOCAL = "local_pkcs12"
HSM = "pkcs11_hsm"
CERTUM = "certum_oss"
MS = "ms_hardware_dev_center"
AZURE = "azure_artifact_signing"
SP = "signpath_foundation"
COSIGN = "sigstore_cosign"
OPT_IN = "allow_unsigned_or_test_signed_kernel_driver"
# Only these fields can ever be returned by the provider API.
FIELDS = {
    INTERNAL: (),
    LOCAL: (),
    HSM: ("device",),
    CERTUM: ("device",),
    MS: ("product", "ev_provider"),
    SP: ("organization", "project", "policy"),
    AZURE: ("region", "account", "profile"),
    COSIGN: ("issuer", "identity"),
}


class Refused(ValueError):
    """Fixed diagnostics safe to return to a caller."""


def check(ok, text="Invalid signing request."):
    if not ok:
        raise Refused(text)


def b64(data):
    return base64.b64encode(data).decode("ascii")


def un64(value):
    return base64.b64decode(value, validate=True)


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def fingerprint(cert):
    return cert.fingerprint(hashes.SHA256()).hex()


def certificates(row):
    return x509.load_pem_x509_certificates(row.chain.encode())


@sensitive_variables()
def protect(row, data):
    # Per-generation DEK, wrapped by the rotatable server KEK with role separation.
    purpose = b"ulrmm.code-signing/v1/" + row.id.bytes + row.kind.encode()
    dek = bytearray(secrets.token_bytes(32))
    try:
        nonce = secrets.token_bytes(12)
        return (
            encrypt_secret(dek.hex(), purpose)
            + "."
            + b64(nonce + AESGCM(dek).encrypt(nonce, canonical(data), purpose))
        )
    finally:
        wipe(dek)


def active(row):
    check(
        not row.revoked and (not row.expires_at or row.expires_at > timezone.now()),
        "Signing identity is revoked or expired.",
    )


@sensitive_variables()
def credentials(row):
    active(row)
    purpose = b"ulrmm.code-signing/v1/" + row.id.bytes + row.kind.encode()
    wrapped, payload = row.encrypted.split(".", 1)
    dek = bytearray.fromhex(decrypt_secret(wrapped, purpose))
    try:
        raw = un64(payload)
        return json.loads(AESGCM(dek).decrypt(raw[:12], raw[12:], purpose))
    finally:
        wipe(dek)


def hierarchy(uid):
    now = timezone.now()
    chain = []
    issuer = None
    for label, days, path in [
        ("Root", 3650, 1),
        ("Issuing CA", 1825, 0),
        ("Publisher", 365, None),
    ]:
        key = rsa.generate_private_key(public_exponent=65537, key_size=4096)
        name = x509.Name(
            [
                x509.NameAttribute(
                    x509.NameOID.COMMON_NAME,
                    f"ULRMM Code Signing {label} {str(uid)[:12]}",
                )
            ]
        )
        ca = path is not None
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(chain[0].subject if chain else name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=days))
            .add_extension(x509.BasicConstraints(ca, path), critical=True)
            .add_extension(
                x509.KeyUsage(not ca, False, False, False, False, ca, ca, False, False),
                critical=True,
            )
            .add_extension(
                x509.ExtendedKeyUsage([x509.ExtendedKeyUsageOID.CODE_SIGNING]),
                critical=False,
            )
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
                critical=False,
            )
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(
                    (issuer or key).public_key()
                ),
                critical=False,
            )
            .sign(issuer or key, hashes.SHA256())
        )
        chain.insert(0, cert)
        issuer = key
    # CA keys are intentionally ephemeral. Rotation creates a complete fresh chain.
    return key, chain


def key_bytes(key):
    return b64(
        key.private_bytes(ser.Encoding.DER, ser.PrivateFormat.PKCS8, ser.NoEncryption())
    )


def private(row):
    return ser.load_der_private_key(un64(credentials(row)["key"]), None)


def warning(row):
    if not row.expires_at:
        return None
    left = row.expires_at - timezone.now()
    return next((d for d in [0, 7, 30, 60] if left <= timedelta(days=d)), None)


@sensitive_variables()
def create(kind, name, options, secret, actor):
    check(
        isinstance(kind, str)
        and kind in FIELDS
        and isinstance(name, str)
        and 1 <= len(name) <= 96
    )
    check(
        isinstance(options, dict)
        and isinstance(secret, dict)
        and len(canonical(secret)) <= 4 << 20
    )
    opts = {}
    for k in FIELDS[kind]:
        v = options.get(k, "")
        check(
            isinstance(v, str)
            and re.fullmatch(r"[a-zA-Z0-9._/@:+-]{1,256}", v)
            and ".." not in v
        )
        opts[k] = v
    if kind == SP:
        check(all(re.fullmatch(r"[a-zA-Z0-9._-]+", value) for value in opts.values()))
    tsa = options.get("tsa", [])
    allowed = getattr(
        settings,
        "SIGNING_TSA_URLS",
        ["https://timestamp.digicert.com", "https://timestamp.acs.microsoft.com"],
    )
    check(
        isinstance(tsa, list)
        and len(tsa) <= 4
        and all(
            isinstance(s, str)
            and s.startswith("https://")
            and s in allowed
            and urlsplit(s).username is None
            and not urlsplit(s).query
            and not urlsplit(s).fragment
            for s in tsa
        ),
        "Use an approved timestamp authority.",
    )
    opts["tsa"] = tsa
    row = SigningProvider(kind=kind, name=name, options=opts)
    chain = []
    if options.get("expires"):
        dt = parse_datetime(options["expires"])
        check(dt and timezone.is_aware(dt))
        row.expires_at = dt
    if kind == INTERNAL:
        key, chain = hierarchy(row.pk)
        secret = {"key": key_bytes(key)}
    elif kind == LOCAL:
        key, leaf, rest = pkcs12.load_key_and_certificates(
            un64(secret["pfx"]), secret["password"].encode()
        )
        check(
            isinstance(key, rsa.RSAPrivateKey)
            and key.key_size >= 2048
            and leaf
            and leaf.public_key() == key.public_key()
        )
        secret = {"key": key_bytes(key)}
        chain = [leaf, *rest]
    elif kind in (CERTUM, HSM):
        check(
            re.fullmatch(r"pkcs11:[A-Za-z0-9;=.%_:-]{1,512}", secret["uri"])
            and "pin-" not in secret["uri"].lower()
        )
        check(
            isinstance(secret["pin"], str)
            and 0 < len(secret["pin"]) <= 256
            and not set("\r\n\0").intersection(secret["pin"])
        )
        chain = x509.load_pem_x509_certificates(secret["certificates"].encode())
        check(chain)
    elif kind in (MS, AZURE):
        check(
            all(
                re.fullmatch("[a-fA-F0-9-]{36}", secret[x])
                for x in ["tenant", "client"]
            )
            and secret["client_secret"]
        )
        if kind == MS:
            check(
                opts["product"].isdigit()
                and SigningProvider.objects.filter(
                    pk=opts["ev_provider"], revoked=False, kind__in=[HSM, LOCAL]
                ).exists(),
                "Choose an EV signing provider and a hardware product.",
            )
        else:
            check(
                re.fullmatch("[a-z0-9]{2,24}", opts["region"]) and tsa,
                "Azure requires an approved TSA and region.",
            )
    elif kind == SP:
        check(isinstance(secret.get("token"), str) and secret["token"])
    elif kind == COSIGN:
        check(
            secret.get("oidc")
            or (secret.get("cosign_key") and secret.get("public_key"))
        )
    if chain:
        leaf = chain[0]
        check(
            x509.ExtendedKeyUsageOID.CODE_SIGNING
            in leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
            and leaf.extensions.get_extension_for_class(
                x509.KeyUsage
            ).value.digital_signature
            and leaf.not_valid_before_utc <= timezone.now(),
            "A valid code-signing leaf is required.",
        )
        row.chain = "".join(c.public_bytes(ser.Encoding.PEM).decode() for c in chain)
        row.expires_at = min(c.not_valid_after_utc for c in chain)
    active(row)
    row.encrypted = protect(row, secret)
    row.save(force_insert=True)
    audit(None, actor, f"Created code-signing provider {row.pk} ({kind}).")
    return row


def public(row):
    chain = certificates(row) if row.chain else []
    return dict(
        id=row.pk,
        name=row.name,
        kind=row.kind,
        options=row.options,
        expires_at=row.expires_at,
        warning=warning(row),
        revoked=row.revoked,
        last_test=row.last_test,
        publisher=fingerprint(chain[0]) if chain else "",
        root=fingerprint(chain[-1]) if chain else "",
    )


def verify_manifest(row):
    active(row.provider)
    active(row.authority)
    check(row.authority.kind == INTERNAL and row.manifest and row.signature)
    leaf, ca, root = certificates(row.authority)
    root.verify_directly_issued_by(root)
    ca.verify_directly_issued_by(root)
    leaf.verify_directly_issued_by(ca)
    leaf.public_key().verify(
        un64(row.signature), row.manifest.encode(), padding.PKCS1v15(), hashes.SHA256()
    )
    doc = json.loads(row.manifest)
    check(
        doc["id"] == str(row.pk)
        and doc["provider"] == str(row.provider_id)
        and doc["name"] == row.name
    )
    return doc


def sign_manifest(row, doc):
    row.manifest = canonical(doc).decode()
    row.signature = b64(
        private(row.authority).sign(
            row.manifest.encode(), padding.PKCS1v15(), hashes.SHA256()
        )
    )
    verify_manifest(row)
