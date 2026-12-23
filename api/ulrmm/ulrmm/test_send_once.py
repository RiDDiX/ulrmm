# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

import asyncio
import datetime as dt
from unittest.mock import AsyncMock, patch

import pytest
from django.utils import timezone as djangotime
from nats.errors import NoRespondersError
from nats.errors import TimeoutError as NatsTimeoutError

from deploy import envelope
from ulrmm.nats_utils import a_nats_send_once


def send(minutes=5, **request):
    fake = AsyncMock(**request)
    with patch("ulrmm.nats_utils.envelope.request", fake):
        state = asyncio.run(
            a_nats_send_once(
                nc=None,
                sub="a",
                payload=b"x",
                timeout=1,
                not_after=djangotime.now() + dt.timedelta(minutes=minutes),
            )
        )
    return state, fake.await_count


@pytest.mark.parametrize(
    "error, state",
    [
        # the device never saw the command
        (NoRespondersError(), "not_sent"),
        (envelope.Refused(envelope.TIMEOUT, "no handshake answer"), "not_sent"),
        (envelope.Refused(envelope.SEC2_REQUIRED, "refused"), "not_sent"),
        # it may have
        (envelope.Refused(envelope.REPLY_REFUSED), "no_reply"),
        (NatsTimeoutError(), "no_reply"),
        (ConnectionResetError(), "no_reply"),
        (ValueError(), "no_reply"),
    ],
)
def test_states(error, state):
    assert send(side_effect=error) == (state, 1)


def test_reply_and_deadline():
    assert send(return_value=b"") == ("replied", 1)
    assert send(minutes=0, return_value=b"") == ("not_sent", 0)
