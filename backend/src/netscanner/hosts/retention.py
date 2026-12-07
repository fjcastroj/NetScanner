# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""One application of the end-host data retention (add-host-location D9).

The collector applies it every hour, and every discovery run applies it
before reading anything, so a stopped collector does not keep expired data
for longer than until the next run. Only counts are logged, never an address.
"""

from __future__ import annotations

import logging
from datetime import timedelta
from typing import Protocol

log = logging.getLogger("netscanner.hosts")


class RetentionStore(Protocol):
    async def apply_host_retention(
        self, retention: timedelta, batch: int = 1000
    ) -> dict[str, int]: ...


async def purge_host_data(store: RetentionStore, retention: timedelta) -> dict[str, int]:
    """Apply ``NETSCANNER_HOST_RETENTION`` once; log the counts when anything was removed."""
    counts = await store.apply_host_retention(retention)
    if any(counts.values()):
        log.info("host retention: %s", counts)
    return counts
