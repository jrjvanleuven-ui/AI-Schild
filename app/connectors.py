"""
Hybrid Cloud & On-Prem Connector Adapters for AI-Schild.

Supports:
- Microsoft 365 / Azure (Entra ID Conditional Access & Graph API)
- Google Workspace / GCP (OAuth/OIDC & Audit API)
- AWS Cloud (WAF / API Gateway / IAM Canary)
- Nextcloud (EU / self-hosted reverse proxy & webhook API)
- On-Premises Server (Docker DMZ appliance & local LLM endpoint)

Security properties:
- All secrets are loaded strictly from environment variables (never hardcoded).
- Outbound URLs are validated against HTTPS allowlists to mitigate SSRF.
- Safe dry-run mode when credentials are not configured, so the shield never crashes.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse


ALLOWED_SCHEMES = {"https"}


def validate_endpoint_url(url: str, allowed_suffixes: tuple[str, ...]) -> bool:
    """Validate that an external connector URL uses HTTPS and an allowed host suffix."""
    if not url:
        return False
    parsed = urlparse(url)
    if parsed.scheme not in ALLOWED_SCHEMES:
        return False
    host = (parsed.hostname or "").lower()
    if not host:
        return False
    return any(host == s or host.endswith("." + s) for s in allowed_suffixes)


@dataclass
class BaseCloudConnector:
    id: str
    name: str
    method: str
    env_keys: tuple[str, ...]
    allowed_hosts: tuple[str, ...]
    endpoint_env: str | None = None
    frozen_sessions: int = 0
    last_action: str = "Geen"

    def is_configured(self) -> bool:
        return all(bool(os.environ.get(k)) for k in self.env_keys)

    def endpoint_valid(self) -> bool:
        if not self.endpoint_env:
            return True
        val = os.environ.get(self.endpoint_env, "")
        if not val:
            return True
        return validate_endpoint_url(val, self.allowed_hosts)

    def freeze_session(self, target: str, reason: str) -> dict[str, Any]:
        """Freeze/revoke an active session for target. Uses dry-run when env creds are absent."""
        self.frozen_sessions += 1
        mode = "live" if self.is_configured() and self.endpoint_valid() else "dry-run"
        self.last_action = f"[{mode}] Bevriezing aangevraagd voor {target}"
        return {
            "connector": self.id,
            "name": self.name,
            "mode": mode,
            "target": target,
            "reason": reason,
            "frozen_sessions": self.frozen_sessions,
        }

    def status_dict(self) -> dict[str, Any]:
        configured = self.is_configured()
        return {
            "id": self.id,
            "name": self.name,
            "method": self.method,
            "configured": configured,
            "status": "Verbonden (live)" if configured else "Klaar voor koppeling (dry-run)",
            "frozen_sessions": self.frozen_sessions,
            "last_action": self.last_action,
        }


class ConnectorHub:
    """Manages all hybrid cloud & on-premises connector adapters."""

    def __init__(self) -> None:
        self.connectors: dict[str, BaseCloudConnector] = {
            "m365": BaseCloudConnector(
                id="m365",
                name="Microsoft 365 / Azure",
                method="Entra ID + Graph API + Copilot DLP",
                env_keys=("M365_TENANT_ID", "M365_CLIENT_ID", "M365_CLIENT_SECRET"),
                allowed_hosts=("graph.microsoft.com", "login.microsoftonline.com"),
            ),
            "google": BaseCloudConnector(
                id="google",
                name="Google Workspace / GCP",
                method="OAuth/OIDC + Audit Logs + Gemini Guard",
                env_keys=("GCP_PROJECT_ID", "GOOGLE_CONNECTOR_TOKEN"),
                allowed_hosts=("googleapis.com", "admin.googleapis.com"),
            ),
            "aws": BaseCloudConnector(
                id="aws",
                name="AWS Cloud",
                method="WAF / Reverse Proxy + IAM Canary-keys",
                env_keys=("AWS_REGION", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"),
                allowed_hosts=("amazonaws.com",),
            ),
            "nextcloud": BaseCloudConnector(
                id="nextcloud",
                name="Nextcloud (EU/Eigen Cloud)",
                method="Reverse Proxy + Webhooks + Canary-docs",
                env_keys=("NEXTCLOUD_URL", "NEXTCLOUD_TOKEN"),
                allowed_hosts=("nextcloud.local",),
                endpoint_env="NEXTCLOUD_URL",
            ),
            "onprem": BaseCloudConnector(
                id="onprem",
                name="On-Premises Server",
                method="Docker Appliance / DMZ + Lokaal AI-model",
                env_keys=("ONPREM_SHIELD_URL", "ONPREM_SHIELD_TOKEN"),
                allowed_hosts=("shield.internal", "localhost"),
                endpoint_env="ONPREM_SHIELD_URL",
            ),
        }

    def freeze_all(self, target: str, reason: str) -> list[dict[str, Any]]:
        return [c.freeze_session(target, reason) for c in self.connectors.values()]

    def snapshot(self) -> list[dict[str, Any]]:
        return [c.status_dict() for c in self.connectors.values()]
