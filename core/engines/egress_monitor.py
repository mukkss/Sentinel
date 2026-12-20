"""
Sentinel — Egress Monitor (watch-only)

Flags agent traffic to destinations that are not on the approved allowlist.
Flagging means logging a WARNING and incrementing a counter. Nothing is
ever dropped, killed or blocked.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass

logger = logging.getLogger("sentinel.egress")


@dataclass(frozen=True)
class EgressFinding:
    agent_name: str
    destination_host: str
    destination_port: int | None
    reason: str = "not_in_allowlist"


def _normalize(host: str) -> str:
    return host.strip().lower().rstrip(".")


class EgressMonitor:
    def __init__(self, allowlist: list[str]) -> None:
        self._allowlist = [_normalize(entry) for entry in allowlist if entry.strip()]
        self.findings_total = 0
        if not self._allowlist:
            logger.info("Egress monitoring idle: no SENTINEL_EGRESS_ALLOWLIST configured")

    def _is_allowed(self, host: str) -> bool:
        for entry in self._allowlist:
            if entry.startswith("*."):
                if host.endswith(entry[1:]):
                    return True
            elif host == entry:
                return True
        return False

    def check(self, agent_name: str, destination_host: str, destination_port: int | None) -> EgressFinding | None:
        if not self._allowlist:
            return None
        host = _normalize(destination_host)
        if self._is_allowed(host):
            return None
        self.findings_total += 1
        logger.warning(
            "Egress to unapproved destination: agent=%s host=%s port=%s (watch-only, not blocked)",
            agent_name, destination_host, destination_port,
        )
        return EgressFinding(agent_name, destination_host, destination_port)
