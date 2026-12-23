# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

"""Signing integrations with fixed service origins and resumable submission IDs."""

import contextlib
import os
import re
import shutil
import zipfile
from urllib.parse import urlsplit

import requests
from django.conf import settings

from . import signing_pki as pki, signing_tools as tools
from .signing_pki import Refused, check
from .service import audit


class Unavailable(Refused):
    """No answer for now; the submission at the provider goes on."""


def request(method, url, **kwargs):
    try:
        r = requests.request(
            method, url, timeout=(8, 120), allow_redirects=False, **kwargs
        )
        if r.status_code in (408, 429) or r.status_code >= 500:
            raise Unavailable("Signing service unavailable.")
        check(200 <= r.status_code < 300, "Signing service rejected the request.")
        return r
    except requests.RequestException:
        raise Unavailable("Signing service unavailable.") from None


def download(url, path, **options):
    with request("GET", url, stream=True, **options) as response, path.open(
        "xb"
    ) as out:
        for chunk in response.iter_content(chunk_size=1 << 20):
            check(
                out.tell() + len(chunk) <= tools.LIMIT,
                "Signing service response exceeds size limit.",
            )
            out.write(chunk)


def blob(reply, kind):
    link = next(
        (x["url"] for x in reply["downloads"]["items"] if x.get("type") == kind), ""
    )
    u = urlsplit(link)
    check(
        u.scheme == "https"
        and u.hostname
        and u.hostname.endswith(".blob.core.windows.net")
        and not u.username
        and not u.password
        and u.port in (None, 443),
        "Unexpected Partner Center storage URL.",
    )
    return link


def remember(job, ref):
    ref = str(ref)
    check(re.fullmatch(r"[a-zA-Z0-9-]{1,100}", ref))
    job.submission = ref
    job.save(update_fields=["submission"])
    audit(
        None, job.actor, f"Signing submission {ref} for {job.pk} via {job.provider_id}."
    )


def microsoft(job, src, dst):
    row = job.provider
    opts = row.options
    secret = pki.credentials(row)
    token = request(
        "POST",
        f"https://login.microsoftonline.com/{secret['tenant']}/oauth2/token",
        data=dict(
            grant_type="client_credentials",
            client_id=secret["client"],
            client_secret=secret["client_secret"],
            resource="https://manage.devcenter.microsoft.com",
        ),
    ).json()["access_token"]
    headers = {"Authorization": "Bearer " + token}
    base = (
        "https://manage.devcenter.microsoft.com/v2.0/my/hardware/products/"
        + opts["product"]
        + "/submissions"
    )
    ev = pki.SigningProvider.objects.get(
        pk=opts["ev_provider"], kind__in=[pki.LOCAL, pki.HSM]
    )
    pki.active(ev)
    if not job.submission:
        if job.name.lower().endswith(".hlkx"):
            tools.verify_pe(src, ev)
            package = src
        else:
            cabinet = tools.cab(src, dst.parent)
            package = dst.parent / "signed.cab"
            tools.authenticode(ev, cabinet, package)
            audit(
                None,
                job.actor,
                f"EV CAB for {job.pk} via {ev.pk}, SHA256 {tools.digest(package)}.",
            )
        reply = request(
            "POST",
            base,
            headers=headers,
            json={"name": "ULRMM-" + str(job.pk), "type": "initial"},
        ).json()
        remember(job, reply["id"])
        with package.open("rb") as file:
            request(
                "PUT",
                blob(reply, "initialPackage"),
                headers={"x-ms-blob-type": "BlockBlob"},
                data=file,
            )
        request("POST", f"{base}/{job.submission}/commit", headers=headers)
        return False
    reply = request("GET", base + "/" + job.submission, headers=headers).json()
    check(
        str(reply["id"]) == job.submission
        and str(reply["productId"]) == opts["product"]
    )
    state = reply.get("workflowStatus", {}).get("state", "").lower()
    check(
        state not in ("failed", "canceled", "cancelled", "error", "rejected")
        and reply.get("commitStatus") != "CommitFailed",
        "Hardware signing failed.",
    )
    if state != "completed":
        return False
    download(blob(reply, "signedPackage"), dst)
    check(zipfile.is_zipfile(dst), "Hardware service returned no signed package.")
    return True


def signpath(job, src, dst):
    row = job.provider
    opts = row.options
    headers = {"Authorization": "Bearer " + pki.credentials(row)["token"]}
    base = f"https://app.signpath.io/Api/v1/{opts['organization']}/SigningRequests/"
    if not job.submission:
        check(src.stat().st_size <= 128 << 20)
        with src.open("rb") as file:
            reply = request(
                "POST",
                base + "SubmitWithArtifact",
                headers=headers,
                files={"artifact": (job.name, file)},
                data=dict(
                    projectSlug=opts["project"], signingPolicySlug=opts["policy"]
                ),
            )
        remember(
            job, urlsplit(reply.headers["Location"]).path.rstrip("/").split("/")[-1]
        )
        return False
    url = base + job.submission
    status = request("GET", url + "/Status", headers=headers).json()
    check(
        status["status"] in ("InProgress", "WaitingForApproval", "Completed"),
        "SignPath request failed or was denied.",
    )
    if status["status"] != "Completed":
        return False
    download(url + "/SignedArtifact", dst, headers=headers)
    tools.verify_pe(dst, row)
    return True


def azure(row, src, dst):
    secret = pki.credentials(row)
    opts = row.options
    token = request(
        "POST",
        f"https://login.microsoftonline.com/{secret['tenant']}/oauth2/v2.0/token",
        data=dict(
            grant_type="client_credentials",
            client_id=secret["client"],
            client_secret=secret["client_secret"],
            scope="https://codesigning.azure.net/.default",
        ),
    ).json()["access_token"]
    with tools.memory(token.encode()) as password:

        def sign(url):
            shutil.copyfile(src, dst)
            tools.run(
                [
                    "jsign",
                    "--storetype",
                    "TRUSTEDSIGNING",
                    "--keystore",
                    opts["region"] + ".codesigning.azure.net",
                    "--storepass",
                    "file:" + password,
                    "--alias",
                    opts["account"] + "/" + opts["profile"],
                    "--alg",
                    "SHA-256",
                    "--tsaurl",
                    url,
                    "--tsmode",
                    "RFC3161",
                    dst,
                ]
            )

        return tools.timestamped(row, dst, sign)


def cosign(row, src, bundle, container=False):
    secret = pki.credentials(row)
    opts = row.options
    env = dict(os.environ)
    with contextlib.ExitStack() as stack:

        def mem(val):
            return stack.enter_context(tools.memory(val.encode()))

        if secret.get("oidc"):
            identity = ["--identity-token", mem(secret["oidc"])]
            verify = [
                "--certificate-identity",
                opts["identity"],
                "--certificate-oidc-issuer",
                opts["issuer"],
            ]
        else:
            identity = ["--key", mem(secret["cosign_key"])]
            verify = ["--key", mem(secret["public_key"])]
            env["COSIGN_PASSWORD"] = secret.get("password", "")
        if container:
            check(src.stat().st_size < 512)
            ref = src.read_text().strip()
            check(
                re.fullmatch(r"[a-z0-9.-]+/[a-z0-9._/-]+@sha256:[a-f0-9]{64}", ref)
                and ref.split("/")[0]
                in getattr(settings, "SIGNING_OCI_REGISTRIES", []),
                "Supply an approved immutable registry digest.",
            )
            tools.run(["cosign", "sign", "--yes", *identity, ref], env=env)
            tools.run(["cosign", "verify", *verify, ref])
        else:
            tools.run(
                ["cosign", "sign-blob", "--yes", *identity, "--bundle", bundle, src],
                env=env,
            )
            tools.run(["cosign", "verify-blob", *verify, "--bundle", bundle, src])
