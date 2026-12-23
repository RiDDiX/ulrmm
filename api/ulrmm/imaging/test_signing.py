# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

import base64
import io
import secrets
import uuid
import zipfile
from datetime import timedelta
from unittest.mock import Mock

import pytest
import requests
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.fernet import InvalidToken
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import pkcs12
from django.core.files.uploadedfile import SimpleUploadedFile
from django.utils import timezone
from model_bakery import baker
from rest_framework.authtoken.models import Token
from rest_framework.test import APIClient

from deploy import signing as envelope
from deploy.tests.test_envelope import FakeAgent
from . import driver_rollout as rollout, recovery, signing_jobs as jobs
from . import signing_pki as pki, signing_remote as remote, signing_tools as tools
from .models import DriverHost, SigningProvider, SigningArtifact
from .service import append_events, chain_report


@pytest.fixture
def operator(db, tmp_path, settings, monkeypatch):
    settings.ISO_DIR = tmp_path / "iso"
    monkeypatch.setattr(recovery, "stepup_denied", lambda *a: None)
    monkeypatch.setattr(jobs.sign, "delay", lambda pk: None)
    user = baker.make(
        "accounts.User", username=uuid.uuid4().hex, is_superuser=True, is_active=True
    )
    c = APIClient()
    c.force_authenticate(user)
    return c


def call(c, action, **kw):
    return c.post(
        "/imaging/signing/" + action + "/",
        kw,
        secure=True,
        format="multipart" if "file" in kw else "json",
    )


@pytest.fixture
def ca(operator):
    result = call(operator, "create", kind=pki.INTERNAL, name=uuid.uuid4().hex)
    assert result.status_code == 201
    return SigningProvider.objects.get(pk=result.data["id"])


def test_pki_and_revocation(operator, ca):
    chain = pki.certificates(ca)
    assert len(chain) == 3
    for i, c in enumerate(chain):
        assert (
            c.public_key().key_size == 4096
            and c.signature_hash_algorithm.name == "sha256"
        )
        assert c.extensions.get_extension_for_class(x509.BasicConstraints).value.ca == (
            i > 0
        )
        assert c.extensions.get_extension_for_class(
            x509.KeyUsage
        ).value.digital_signature == (i == 0)
        assert (
            x509.ExtendedKeyUsageOID.CODE_SIGNING
            in c.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        )
    assert pki.credentials(ca)["key"] not in ca.encrypted
    assert ca.encrypted.encode() not in call(operator, "status").content
    result = call(operator, "test", provider=str(ca.pk))
    assert result.status_code == 202
    jobs.sign.run(str(result.data["id"]))
    job = SigningArtifact.objects.get(pk=result.data["id"])
    assert job.status == "signed" and jobs.verify(job)["method"] == "manifest"
    assert call(operator, "verify", artifact=str(job.pk)).status_code == 200
    with jobs.path(job).open("r+b") as f:
        b = f.read(1)
        f.seek(0)
        f.write(bytes([b[0] ^ 1]))
    assert call(operator, "verify", artifact=str(job.pk)).status_code == 400
    assert call(operator, "revoke", provider=str(ca.pk)).status_code == 200
    job.refresh_from_db()
    with pytest.raises(pki.Refused):
        pki.verify_manifest(job)
    assert append_events() > 0
    assert chain_report()["events"] > 0 and not chain_report()["breaks"]


def test_key_rotation_and_scope(operator, ca):
    other = SigningProvider(kind=ca.kind, encrypted=ca.encrypted)
    with pytest.raises(InvalidToken):
        pki.credentials(other)
    agent = baker.make("agents.Agent", agent_id=uuid.uuid4().hex)
    host = DriverHost.objects.create(agent=agent, authority=ca)
    result = call(operator, "rotate", provider=str(ca.pk))
    host.refresh_from_db()
    assert result.data["id"] == host.authority_id != ca.pk
    ca.refresh_from_db()
    assert ca.revoked and not ca.encrypted


def test_byoc(operator, ca):
    key = pki.private(ca)
    leaf, *rest = pki.certificates(ca)
    password = secrets.token_urlsafe(27)
    pfx = pkcs12.serialize_key_and_certificates(
        b"byo",
        key,
        leaf,
        rest,
        serialization.BestAvailableEncryption(password.encode()),
    )
    result = call(
        operator,
        "create",
        kind=pki.LOCAL,
        name=uuid.uuid4().hex,
        credentials=dict(pfx=pki.b64(pfx), password=password),
    )
    assert result.status_code == 201
    other = SigningProvider.objects.get(pk=result.data["id"])
    assert pki.private(other).public_key() == key.public_key()
    assert password not in other.encrypted and password.encode() not in result.content
    assert (
        call(
            operator,
            "create",
            kind=pki.LOCAL,
            name=uuid.uuid4().hex,
            credentials=dict(pfx=pki.b64(pfx), password=password + "x"),
        ).status_code
        == 400
    )


def test_module_digest(operator, ca, tmp_path):
    module = tmp_path / "sample.ko"
    module.write_bytes(b"\x7fELF" + secrets.token_bytes(128))
    signed = tmp_path / "signed.ko"
    tools.module(ca, module, signed)
    tools.verify_module(ca, signed)
    raw = bytearray(signed.read_bytes())
    raw[3] ^= 1
    signed.write_bytes(raw)
    with pytest.raises(pki.Refused):
        tools.verify_module(ca, signed)


def package():
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        for ext in ["inf", "sys", "cat", "pdb"]:
            z.writestr("cbt." + ext, secrets.token_bytes(100))
    return b.getvalue()


def agent_host(ca):
    a = baker.make(
        "agents.Agent", agent_id=uuid.uuid4().hex, plat="windows", goarch="amd64"
    )
    return DriverHost.objects.create(
        agent=a,
        authority=ca,
        telemetry={"sync": "ready", "root": pki.fingerprint(pki.certificates(ca)[-1])},
    )


def artifact(operator, ca):
    result = call(
        operator,
        "sign",
        provider=str(ca.pk),
        file=SimpleUploadedFile("cbt.zip", package()),
    )
    assert result.status_code == 202, result.data
    jobs.sign.run(str(result.data["id"]))
    return SigningArtifact.objects.get(pk=result.data["id"])


def test_canary_breaker(operator, ca, monkeypatch):
    job = artifact(operator, ca)
    pilot = agent_host(ca)
    rest = agent_host(ca)
    members = {"canary": [pilot.agent.agent_id], "fleet": [rest.agent.agent_id]}
    assert (
        call(operator, "rollout", artifact=str(job.pk), members=members).status_code
        == 400
    )
    campaign = rollout.schedule(job, members, 30, 5, 60, True, "admin")
    assert "activation" not in rollout.claim(rest)
    cmd = rollout.claim(pilot)["activation"]
    assert cmd[pki.OPT_IN]
    rollout.result(pilot, cmd["id"], "rollback", "watchdog")
    campaign.refresh_from_db()
    assert campaign.paused and not rollout.claim(rest).get("activation")
    assert append_events() > 0
    assert chain_report()["events"] > 0 and not chain_report()["breaks"]


def test_soak_timeout_and_tamper(operator, ca):
    job = artifact(operator, ca)
    original = job.manifest
    job.manifest = original + " "
    with pytest.raises(InvalidSignature):
        pki.verify_manifest(job)
    job.manifest = original
    pilot, group, rest = [agent_host(ca) for _ in range(3)]
    members = {
        w: [h.agent.agent_id] for w, h in zip(rollout.WAVES, [pilot, group, rest])
    }
    roll = rollout.schedule(job, members, 100, 5, 60, True, "admin")
    command = rollout.claim(pilot)["activation"]
    rollout.result(pilot, command["id"], "healthy", "confirmed")
    roll.refresh_from_db()
    assert roll.wave == "canary"
    rollout.evaluate(roll, timezone.now() + timedelta(seconds=101))
    assert roll.wave == "group"
    cmd = rollout.claim(group)["activation"]
    roll.driverassignment_set.filter(pk=cmd["id"]).update(
        updated_at=timezone.now() - timedelta(seconds=61)
    )
    rollout.tick()
    roll.refresh_from_db()
    assert roll.paused and not rollout.claim(rest).get("activation")


def test_sealed_channel(operator, ca):
    host = agent_host(ca)
    a = host.agent
    user = baker.make("accounts.User", username=a.agent_id, agent=a, is_active=True)
    c = APIClient()
    c.force_authenticate(user, Token.objects.create(user=user))
    route = f"/api/v3/{a.agent_id}/imaging/drivers/"
    assert c.post(route, {}, format="json", secure=True).status_code == 403
    keys = {c["kid"]: base64.b64decode(c["ed"]) for c in envelope.command_claim()}
    FakeAgent(a.agent_id, keys, master=secrets.token_bytes(32)).identity(a)
    response = c.post(
        route, {"secure_boot": "on"}, format="json", secure=True, HTTP_X_ULRMM_SEAL="1"
    )
    assert response["X-ULRMM-Sealed"] == "1"
    assert b"BEGIN CERTIFICATE" not in response.content
    host.refresh_from_db()
    assert host.telemetry["secure_boot"] == "on"


def test_invalid_config_and_expiry(operator):
    row = SigningProvider(kind=pki.SP)
    assert (
        call(
            operator,
            "create",
            kind=pki.INTERNAL,
            name="invalid",
            options={"tsa": ["http://localhost/"]},
        ).status_code
        == 400
    )
    for delay, expected in [(62, None), (59, 60), (29, 30), (6, 7), (-1, 0)]:
        row.expires_at = timezone.now() + timedelta(days=delay)
        assert pki.warning(row) == expected


def cloud(kind):
    secret = secrets.token_urlsafe(32)
    values = {
        "tenant": str(uuid.uuid4()),
        "client": str(uuid.uuid4()),
        "client_secret": secret,
    }
    if kind == pki.MS:
        ev = SigningProvider.objects.create(kind=pki.HSM, name=uuid.uuid4().hex)
        return {"product": "123456", "ev_provider": str(ev.pk)}, values
    if kind == pki.SP:
        return {
            "organization": str(uuid.uuid4()),
            "project": "sample",
            "policy": "test-signing",
        }, {"token": secret}
    if kind == pki.AZURE:
        return {
            "region": "weu",
            "account": "test",
            "profile": "dev",
            "tsa": ["https://timestamp.digicert.com"],
        }, values
    return {
        "identity": "agent@example.test",
        "issuer": "https://issuer.example.test",
    }, {"oidc": secret}


@pytest.mark.parametrize(
    "kind", [pki.MS, pki.SP, pki.AZURE, pki.COSIGN, pki.CERTUM, pki.HSM]
)
def test_provider_contract(operator, ca, kind, monkeypatch, settings):
    if kind in (pki.HSM, pki.CERTUM):
        opts, values = {"device": "test"}, {
            "pin": secrets.token_urlsafe(22),
            "uri": "pkcs11:object=dev",
            "certificates": ca.chain,
        }
        settings.SIGNING_PKCS11_DEVICES = {"test": ("engine", "module")}
    else:
        opts, values = cloud(kind)
    result = call(
        operator,
        "create",
        name=uuid.uuid4().hex,
        kind=kind,
        options=opts,
        credentials=values,
    )
    assert result.status_code == 201, result.data
    provider = SigningProvider.objects.get(pk=result.data["id"])
    assert pki.credentials(provider) == values
    for key in ["token", "pin", "client_secret", "oidc"]:
        if key in values:
            assert (
                values[key] not in provider.encrypted
                and values[key].encode() not in result.content
            )
    calls = []

    def cli(args, **kw):
        calls.append(str(args))
        if args[0] == "gcab":
            args[3].write_bytes(b"MSCF")
        if "-out" in args:
            args[-1].write_bytes(b"MZ")
        if "sign-blob" in args:
            args[-2].write_bytes(b"bundle")

    monkeypatch.setattr(tools, "run", cli)
    ref = str(uuid.uuid4()) if kind == pki.SP else "67890"

    def api(method, url, **kw):
        calls.append(method + " " + url)
        reply = Mock(headers={"Location": "https://app.signpath.io/" + ref})
        reply.json.return_value = {
            "access_token": secrets.token_hex(16),
            "id": ref,
            "status": "Completed",
            "productId": 123456,
            "workflowStatus": {"state": "completed"},
            "downloads": {
                "items": [
                    {"url": "https://fixtures.blob.core.windows.net/test", "type": s}
                    for s in ("initialPackage", "signedPackage")
                ]
            },
        }
        return reply

    monkeypatch.setattr(remote, "request", api)
    monkeypatch.setattr(
        remote, "download", lambda url, dst, **kw: dst.write_bytes(package())
    )
    if kind == pki.MS:
        monkeypatch.setattr(
            tools, "authenticode", lambda ev, src, dst: dst.write_bytes(b"MSCF")
        )
    name = (
        "sample.zip"
        if kind == pki.MS
        else "sample.exe" if kind != pki.COSIGN else "sample.iso"
    )
    response = call(
        operator,
        "test",
        provider=str(provider.pk),
        authority=str(ca.pk),
        file=SimpleUploadedFile(name, package()),
    )
    assert response.status_code == 202
    pk = str(response.data["id"])
    jobs.sign.run(pk)
    if kind in (pki.SP, pki.MS):
        assert SigningArtifact.objects.get(pk=pk).status == "pending"
        jobs.sign.run(pk)
    job = SigningArtifact.objects.get(pk=pk)
    assert job.status == "signed", job.detail
    assert {
        pki.MS: "/commit",
        pki.SP: "/Status",
        pki.AZURE: "TRUSTEDSIGNING",
        pki.COSIGN: "verify-blob",
        pki.CERTUM: "pkcs11module",
        pki.HSM: "pkcs11module",
    }[kind] in str(calls)
    assert all(
        value not in str(calls)
        for key, value in values.items()
        if key in ("pin", "oidc", "token", "client_secret")
    )
    provider.refresh_from_db()
    assert provider.last_test == "signed"


def test_short_outage_keeps_a_submission(operator, ca, monkeypatch):
    opts, values = cloud(pki.SP)
    provider = call(
        operator,
        "create",
        name=uuid.uuid4().hex,
        kind=pki.SP,
        options=opts,
        credentials=values,
    ).data["id"]

    def submit(submission):
        pk = call(
            operator,
            "sign",
            provider=str(provider),
            authority=str(ca.pk),
            file=SimpleUploadedFile("sample.exe", package()),
        ).data["id"]
        SigningArtifact.objects.filter(pk=pk).update(submission=submission)
        return pk

    def poll(pk, answer):
        monkeypatch.setattr(remote.requests, "request", Mock(side_effect=[*answer]))
        SigningArtifact.objects.filter(pk=pk, status="queued").update(status="pending")
        jobs.sign.run(str(pk))
        job = SigningArtifact.objects.get(pk=pk)
        return job.status, jobs.path(job, "input").exists()

    done = Mock(status_code=200)
    done.json.return_value = {"status": "Completed"}
    cut = Mock(status_code=200, __enter__=lambda r: r, __exit__=lambda *a: None)
    cut.iter_content.side_effect = requests.exceptions.ChunkedEncodingError
    waiting = Mock(status_code=200)
    waiting.json.return_value = {"status": "InProgress"}
    pk = submit(str(uuid.uuid4()))
    for answer in (
        [requests.ConnectionError()],
        [Mock(status_code=503)],
        [Mock(status_code=429)],
        [done, cut],
    ):
        assert poll(pk, answer) == ("pending", True)
        assert "unavailable" in SigningArtifact.objects.get(pk=pk).detail
    assert poll(pk, [waiting]) == ("pending", True)
    assert SigningArtifact.objects.get(pk=pk).detail == ""
    assert poll(pk, [Mock(status_code=403)]) == ("failed", False)
    # without a submission nothing waits at the provider
    assert poll(submit(""), [requests.ConnectionError()]) == ("failed", False)


def test_stalled_signing_claim_fails_and_stays_failed(operator, ca, monkeypatch):
    result = call(
        operator,
        "sign",
        provider=str(ca.pk),
        file=SimpleUploadedFile("cbt.zip", package()),
    )
    pk = str(result.data["id"])
    verify = jobs.verify

    def late(job):
        # the worker outlives its claim: the tick fails the job meanwhile
        doc = verify(job)
        SigningArtifact.objects.filter(pk=pk).update(
            started_at=timezone.now() - timedelta(minutes=21)
        )
        rollout.tick()
        return doc

    monkeypatch.setattr(jobs, "verify", late)
    jobs.sign.run(pk)
    job = SigningArtifact.objects.get(pk=pk)
    assert job.status == "failed" and "worker stopped" in job.detail
    assert not any(jobs.path(job, p).exists() for p in ("input", "signed", "bundle"))
    # a worker that died leaves processing behind
    second = call(
        operator,
        "sign",
        provider=str(ca.pk),
        file=SimpleUploadedFile("cbt.zip", package()),
    ).data["id"]
    SigningArtifact.objects.filter(pk=second).update(
        status="processing", started_at=timezone.now() - timedelta(minutes=19)
    )
    rollout.tick()
    assert SigningArtifact.objects.get(pk=second).status == "processing"
    SigningArtifact.objects.filter(pk=second).update(
        started_at=timezone.now() - timedelta(minutes=21)
    )
    rollout.tick()
    job = SigningArtifact.objects.get(pk=second)
    assert job.status == "failed" and not jobs.path(job, "input").exists()


def test_overview_counts_and_bounded_items(operator, ca):
    from .models import DriverAssignment

    roll = rollout.schedule(
        artifact(operator, ca),
        {"canary": [agent_host(ca).agent.agent_id]},
        30,
        5,
        60,
        True,
        "admin",
    )
    site = baker.make("clients.Site")
    hosts = DriverHost.objects.bulk_create(
        DriverHost(agent=a, authority=ca)
        for a in baker.make("agents.Agent", site=site, _quantity=240, _bulk_create=True)
    )
    DriverAssignment.objects.bulk_create(
        DriverAssignment(rollout=roll, host=h, wave="fleet") for h in hosts
    )
    DriverAssignment.objects.filter(
        pk__in=list(
            roll.driverassignment_set.filter(wave="fleet").values_list("pk", flat=True)[
                :3
            ]
        )
    ).update(status="failed")
    data = call(operator, "status").data
    item = next(r for r in data["rollouts"] if r["id"] == roll.pk)
    assert len(item["items"]) == 200
    assert [i["status"] for i in item["items"][:3]] == ["failed"] * 3
    assert item["counts"] == {
        "canary": {"waiting": 1},
        "fleet": {"waiting": 237, "failed": 3},
    }
