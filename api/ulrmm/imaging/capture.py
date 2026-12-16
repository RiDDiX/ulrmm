# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

import json

from rest_framework.exceptions import ValidationError

from .runs import CountersSerializer


def validate_manifest(body, image, size):
    """The provider, length and source are frozen before publication."""
    policy = image.protection.get("capture", {})
    data = body.get("layout")
    if (
        not image.domain_ref
        or not isinstance(data, dict)
        or data.get("version") != 1
        or data.get("mode") != policy.get("mode")
        or data.get("source") != policy.get("source")
        or len(json.dumps(data)) > 768 * 1024
    ):
        raise ValidationError("Missing or mismatched capture manifest.")
    if data["mode"] == "files":
        if data.get("format") != "pax" or size % 512:
            raise ValidationError("Invalid archive boundary.")
    elif (
        type(data.get("size")) is not int
        or data["size"] != size
        or data.get("sector_size") not in (512, 4096)
        or size % data["sector_size"]
    ):
        raise ValidationError("Invalid disk geometry or incomplete capture.")
    counters = CountersSerializer(data=body.get("counters"))
    counters.is_valid(raise_exception=True)
    if (
        not {
            "snapshot_engine",
            "cbt_mode",
            "snapshot_ms",
            "app_consistency_status",
            "blocks_skipped_unallocated",
            "cache_peak_bytes",
        }
        <= counters.validated_data.keys()
        or counters.validated_data["cache_peak_bytes"] > policy["cache_mib"] << 20
    ):
        raise ValidationError("Incomplete telemetry or backup cache limit exceeded.")
    return data
