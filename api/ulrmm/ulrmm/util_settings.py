# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

"""URL and domain helpers used while settings are being assembled.

Imported by ``ulrmm.settings`` before Django is configured, so it must
not import ``django.conf.settings`` or anything that does.
"""

import ipaddress
from urllib.parse import urlparse

import tldextract

# use the snapshot bundled with tldextract; never fetch the suffix list
_extract = tldextract.TLDExtract(suffix_list_urls=())


def get_webdomain(url: str) -> str:
    return urlparse(url).netloc


def is_ipv4(host: str) -> bool:
    try:
        ipaddress.IPv4Address(host)
    except ValueError:
        return False
    return True


def get_root_domain(subdomain: str) -> str:
    if is_ipv4(subdomain):
        return subdomain
    parts = _extract(subdomain)
    if parts.suffix:
        return f"{parts.domain}.{parts.suffix}"
    # no public suffix (api.rmm.lan): drop the first label like the installer
    return subdomain.split(".", 1)[1] if "." in subdomain else subdomain


def csrf_cookie_domain(api_host: str) -> str | None:
    # browsers refuse Domain=<ip>, IP mode keeps the cookie on its host
    return None if is_ipv4(api_host) else get_root_domain(api_host)


def get_backend_url(subdomain: str, proto: str, port) -> str:
    url = f"{proto}://{subdomain}"
    if port:
        url = f"{url}:{port}"
    return url
