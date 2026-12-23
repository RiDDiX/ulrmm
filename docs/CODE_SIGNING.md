# Code and driver signing

Sign programs, driver packages, kernel modules and recovery media, decide which devices trust your certificate, and roll out a driver in stages. Open **Settings → Code & Driver Signing** as a superuser. It needs HTTPS and the two-factor code, and server and agents `1.16.12.2026` or later.

> **Not tested on real systems yet:** the external providers with real accounts, the Windows kernel driver (source only, not signed) and Secure Boot enrolment. Try every provider with a test file and every driver on spare machines first.

## First setup

1. In **Providers**, create an **Internal PKI**. It is needed in every case: it also signs the manifests for files signed by an external provider. Note the SHA-256 fingerprints of the root and the publisher.
2. Choose **Test signature**. The internal PKI needs no file for this. With an external provider the test is a real order: it uploads the file and can cost money.
3. In **Host trust**, select the devices and choose **Assign trust**. After their next contact, compare the fingerprints they report.
4. In **Sign & verify**, choose the identity and the file, then **Sign artifact**. At status `signed`, choose **Verify** and download the file and its manifest.

A signature proves who signed a file and that it has not changed. It does not prove that the file is safe.

## Choose a provider

**Compare options** shows the same list in the dashboard.

| Provider | For | What you need |
| --- | --- | --- |
| **Internal PKI** | Your own managed devices, Linux modules, ISO files | Nothing |
| **Local certificate** | Programs signed with your own certificate | A PFX file with password, or a PKCS#11 token |
| **Microsoft Hardware Dev Center** | Windows kernel drivers | Partner account, hardware product and an EV certificate |
| **SignPath Foundation** | Windows programs of approved open source projects | Approved project and API token |
| **Certum OSS** | Windows programs of open source developers | Certificate on a card or a SimplySign session |
| **Azure Artifact Signing** | Windows programs, no kernel drivers | Validated account, signer role and a timestamp service |
| **Sigstore / Cosign** | ISO files, SBOMs and containers | A short-lived OIDC token or a key pair |

Public services can publish your identity and the checksum of a file. Do not send customer data or personalised recovery media to them. Windows SmartScreen can still warn about a correctly signed program.

## Server tools and settings

Install only what your provider needs on the machine that runs the Celery worker:

| Tool | Needed for |
| --- | --- |
| `osslsigncode` | Windows programs with the internal PKI, a PFX file or a token |
| OpenSSL PKCS#11 engine and the vendor library | Tokens and Certum |
| `gcab` | Microsoft Hardware Dev Center |
| `jsign` with Java | Azure Artifact Signing |
| `cosign` | Sigstore |

The Docker images include only `osslsigncode`. These optional settings go into `ulrmm/local_settings.py`; restart the services after a change:

```python
# timestamp services you allow, the first two are the default
SIGNING_TSA_URLS = [
    "https://timestamp.digicert.com",
    "https://timestamp.acs.microsoft.com",
]
# CA file that checks the timestamps
SIGNING_TSA_CA = "/etc/ssl/certs/ca-certificates.crt"
# name in the dashboard: (engine folder, vendor library)
SIGNING_PKCS11_DEVICES = {
    "token": (
        "/usr/lib/x86_64-linux-gnu/engines-3",
        "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
    ),
}
# registries Cosign may sign in
SIGNING_OCI_REGISTRIES = ["registry.example.com"]
```

A file can have up to 512 MiB, a driver package up to 128 MiB. Files and keys are kept in `code-signing` next to the server's ISO folder, which must stay at mode `0700`. `backup.sh` takes them along. Stored credentials are encrypted and never shown again.

Without a timestamp, a Windows signature stops being valid when the certificate expires.

## Expiry, rotation and revocation

- The dashboard warns 60, 30 and 7 days before an identity expires and again when it has expired. The internal publisher certificate is valid for 365 days. For an external provider, enter the expiry date yourself.
- **Rotate** replaces the internal certificate chain at once and revokes the old one. Devices need the new trust, and Linux devices need the new key in their firmware. For a gradual change, create a second internal PKI and move the devices in groups.
- When a cloud provider does not answer, the job stays queued and is tried again for a while. A refused login or file ends the job at once.
- **Revoke** deletes the stored credentials and removes the trust from managed devices at their next contact. Revoke a certificate from another issuer there too.

## Linux kernel modules and Secure Boot

1. Build the module for the exact kernel of the target, without a signature and uncompressed.
2. Sign it with the internal PKI and do not change the file after that.
3. Download `publisher.cer` and compare its fingerprint with the one in **Host trust**.
4. On the target, check the key and enrol it if needed:

```sh
sha256sum publisher.cer
mokutil --test-key publisher.cer
sudo mokutil --import publisher.cer
```

5. Restart the device and confirm the key in MokManager at its console. ULRMM never restarts a device for this and never changes Secure Boot.

Every kernel update needs a newly built and signed module. To hand over a signed `blksnap.ko` with its certificate and checksums as one file, run this in the server repository:

```sh
python3 riddix/scripts/package_blksnap.py blksnap.ko publisher.cer \
  "$PUBLISHER_SHA256" "$KERNEL_RELEASE" blksnap-mok.tar
```

## Windows kernel driver

The agent repository holds the source of an optional change-tracking driver in `drivers/windows`. Backups work without it. Windows loads it on normal systems only with a signature from the Microsoft Hardware Dev Center.

For a lab machine with Secure Boot off and test signing already on, a package signed by the internal PKI can be used after you tick **Allow private test-signed Windows drivers on these hosts only**. The agent refuses it on every other machine and does not change the boot settings. `signtool.exe` must be installed on the target.

## Roll out a driver

1. In **Driver rollouts**, choose the signed package and sort the devices into `canary`, `group` and `fleet`. A device can be in one wave only, and `canary` must not be empty.
2. Set the waiting time after each wave, the error limit and the watchdog. The defaults are 3600 seconds, 5 % and 300 seconds.
3. Choose **Start canary**. The next wave starts by itself when every device of the wave has answered and the waiting time is over. An offline device therefore holds the rollout.

One failed device in `canary` pauses the rollout. Later waves pause when failures pass the limit. **Pause** stops further activations; a device that already started finishes its own.

Each device checks the package before it installs it. If the driver does not report as healthy in time, the agent disables it and reports a rollback. This works only while the system and the agent start, so keep console access and a recovery medium ready.

After a pause, read **Activation and rollback history**, fix the cause and start a new rollout.
