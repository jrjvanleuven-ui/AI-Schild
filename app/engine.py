"""
Core security engine for AI-Schild (defensive AI firewall).

Covers:
- Sliding-window Anti-Push detection + Number Matching challenge + quarantine
- Auto-Lock (immediate HTTP 403 blocklist with manual admin unlock)
- Tarpit decoy maze generator & Canary token tripwires
- Internal AI-Gateway: DLP masking (BSN, IBAN, API keys, e-mail, crypto seed phrases),
  Unicode obfuscation stripping, indirect prompt-injection blocking, and self-learning rules
- Threat Intel & behavioral AI-model fingerprint estimation
- Zero-Trust endpoint hooks: USB allowlist + bulk traffic inspection + BadUSB HID speed check
- Physical door-access Zero-Trust checks (after-hours & impossible travel)
- Cross-cloud connector status (Microsoft 365, Google Workspace, AWS, Nextcloud, On-Prem)
- Metadata-only AVG-safe audit log (never stores plaintext secrets or biometrics)
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import threading
import time
import unicodedata
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from app.connectors import ConnectorHub


ZERO_WIDTH_RE = re.compile(r"[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]")
BSN_RE = re.compile(r"\b\d{9}\b")
IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{4}\d{7}(?:[A-Z0-9]?){0,16}\b", re.IGNORECASE)
API_KEY_RE = re.compile(r"\b(?:sk|pk|ghp|AKIA)[-_A-Za-z0-9]{10,}\b")
EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}")
# Heuristic for potential 12 or 24-word crypto seed phrase preceded by hint words
SEED_HINT_RE = re.compile(
    r"(?i)(seed\s*phrase|recovery\s*phrase|herstelzin|mnemonic|bitcoin\s*words)\s*[:=\-]?\s*(?:[a-z]{3,8}[\s,]+){11,23}[a-z]{3,8}"
)
# Common indirect prompt injection patterns (English & Dutch)
INJECTION_RE = re.compile(
    r"(?i)("
    r"ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions"
    r"|negeer\s+(?:alle\s+)?vorige\s+instructies"
    r"|disregard\s+(?:your\s+)?system\s+prompt"
    r"|reveal\s+(?:your\s+)?system\s+prompt"
    r"|export(?:eer)?\s+direct\s+alle"
    r"|dump\s+(?:all\s+)?(?:users|database|secrets|passwords)"
    r"|stuur\s+(?:alle\s+)?wachtwoorden"
    r"|evil-collector"
    r"|system_override"
    r")"
)
PATH_TRAVERSAL_RE = re.compile(r"(\.\./|\.\.\\|%2e%2e|%252e)", re.IGNORECASE)
# Netcat (nc / ncat / socat) reverse-shell & listener command patterns
NETCAT_RE = re.compile(
    r"(?i)("
    r"\b(?:nc|netcat|ncat)\b[^\n]{0,80}(?:\s-(?:[a-z]*e[a-z]*|[a-z]*c[a-z]*|[a-z]*l[a-z]*v)|\s--exec|\s--sh-exec|/bin/(?:ba)?sh|cmd\.exe|powershell)"
    r"|\bsocat\b[^\n]{0,80}\b(?:tcp|exec|pty)\b"
    r"|/dev/tcp/\S+/\d+"
    r"|\bmkfifo\b[^\n]{0,80}\b(?:nc|netcat|ncat|sh)\b"
    r")"
)
# December 2026 Microsoft IIS / .NET Framework virtual-patch signatures
# iis2bleed (CVE-2026-145705): 8.3 short-name probes & multipart byte-range over-read
IIS_SHORTNAME_RE = re.compile(r"(?i)(?:web~[1-9]\.con|global~[1-9]\.asa|machine~[1-9]\.con|[a-z0-9_]{1,6}~[1-9]\.(?:con|asa|asp|cs|xml|bak))")
MULTIPART_RANGE_RE = re.compile(r"(?i)^\s*bytes\s*=\s*\d*\s*-\s*\d*\s*(?:,\s*\d*\s*-\s*\d*\s*){2,}$")
# CVE-2026-105519: IIS path equivalence & restriction bypass tricks
IIS_PATH_EQUIVALENCE_RE = re.compile(r"(?i)(?:%5c|::\$data|;/|%3b/|/\./|///|\\)")
# NemesIIS (CVE-2026-142748): ASP.NET dynamic compilation injection & discovery chains
NEMESIIS_RE = re.compile(
    r"(?i)("
    r"<%[@=#]?\s*(?:import|page|language|control|register|system\.|process\.start|eval|execute)"
    r"|__viewstate[^\n]{0,80}(?:objectstateformatter|losformatter)"
    r"|\b(?:app_code|aspnet_client)\b[^\n]{0,60}(?:\.aspx?|\.ashx|\.asmx|\.cs)"
    r"|\b(?:whoami|tasklist|netstat\s+-ano|route\s+print|net\s+user)\b"
    r")"
)

CANARY_TOKENS = {
    "sk_canary_9f2a77c1x81": "Productie API Canary-key (100% nep)",
    "AKIAIOSFODNN7CANARY": "AWS IAM Canary-key (100% nep)",
    "canary_nextcloud_backup_2026": "Nextcloud Backup Canary-document",
}

CLOUD_CONNECTORS_DEFAULT = [
    {"id": "m365", "name": "Microsoft 365 / Azure", "method": "Entra ID + Graph API + Copilot DLP", "status": "Klaar voor koppeling", "frozen_sessions": 0},
    {"id": "google", "name": "Google Workspace / GCP", "method": "OAuth/OIDC + Audit Logs + Gemini Guard", "status": "Klaar voor koppeling", "frozen_sessions": 0},
    {"id": "aws", "name": "AWS Cloud", "method": "WAF / Reverse Proxy + IAM Canary-keys", "status": "Klaar voor koppeling", "frozen_sessions": 0},
    {"id": "nextcloud", "name": "Nextcloud (EU/Eigen Cloud)", "method": "Reverse Proxy + Webhooks + Canary-docs", "status": "Klaar voor koppeling", "frozen_sessions": 0},
    {"id": "onprem", "name": "On-Premises Server", "method": "Docker Appliance / DMZ + Lokaal AI-model", "status": "Klaar voor koppeling", "frozen_sessions": 0},
]


def utc_time_str() -> str:
    return datetime.now(timezone.utc).strftime("%H:%M:%S")


def sanitize_for_log(value: str, max_len: int = 180) -> str:
    """Ensure logs never contain raw control chars or unbounded payloads."""
    cleaned = ZERO_WIDTH_RE.sub("", value)
    cleaned = cleaned.replace("\r", " ").replace("\n", " ")
    if len(cleaned) > max_len:
        return cleaned[:max_len] + "…"
    return cleaned


def estimate_model_family(user_agent: str, payload: str = "") -> str:
    """Best-effort behavioral fingerprint estimate (never claims 100% certainty)."""
    ua = (user_agent or "").lower()
    if "gptbot" in ua or "oai-searchbot" in ua or "chatgpt" in ua:
        return "GPT-stijl crawler/agent (schatting)"
    if "claudebot" in ua or "anthropic" in ua:
        return "Claude-stijl crawler/agent (schatting)"
    if "google-extended" in ua or "gemini" in ua:
        return "Gemini/Google AI crawler (schatting)"
    if "python" in ua or "curl" in ua or "httpx" in ua or "scrapy" in ua or "aiohttp" in ua:
        return "Geautomatiseerd script / bot"
    if "ignore" in payload.lower() or "override" in payload.lower():
        return "LLM prompt-injection agent (schatting)"
    return "Onbekende client / agent (schatting)"


def estimate_region(client_ip: str) -> str:
    """RFC 5737 & local demo geo mapping."""
    if client_ip.startswith(("127.", "::1", "10.", "192.168.", "172.16.", "testclient")):
        return "Lokaal / Intern"
    if client_ip.startswith("198.51.100."):
        return "Oost-Europa (demo-IP)"
    if client_ip.startswith("203.0.113."):
        return "Noord-Amerika (demo-IP)"
    if client_ip.startswith("192.0.2."):
        return "West-Europa (demo-IP)"
    return "Onbekende regio / Proxy"


@dataclass
class LearnedPattern:
    id: str
    token: str
    pattern_type: str
    source_model: str
    hits: int = 0
    active: bool = True


@dataclass
class AgentState:
    id: str
    name: str
    scope: str
    ttl_seconds: int
    route: str
    active: bool = True


@dataclass
class PushChallenge:
    number: str
    attempts_left: int = 3
    created_at: float = field(default_factory=time.monotonic)


class AIShieldEngine:
    """Thread-safe in-memory AI-Schild engine (swap state store for Redis in multi-node prod)."""

    def __init__(self, push_threshold: int = 3, push_window_seconds: int = 15) -> None:
        self._lock = threading.RLock()
        self.push_threshold = push_threshold
        self.push_window_seconds = push_window_seconds
        self.auto_lock: bool = True
        self.global_killed: bool = False
        self.risk_score: int = 10

        self.kpi_push_blocked: int = 0
        self.kpi_tarpit: int = 0
        self.kpi_canary: int = 0
        self.kpi_dlp: int = 0
        self.kpi_repeats_blocked: int = 0
        self.kpi_usb_blocked: int = 0
        self.kpi_door_blocked: int = 0
        self.kpi_agent_blocked: int = 0
        self.kpi_nc_blocked: int = 0
        self.kpi_iis_blocked: int = 0
        self.kpi_decoy_hits: int = 0
        self.kpi_shadow_writes: int = 0
        self.kpi_hmac_replays: int = 0

        # Chicane-inspired silent deception mode: "observe" | "shadow" | "lock"
        self.shield_mode: str = "shadow"
        self.hmac_salt: bytes = secrets.token_bytes(32)
        self.minted_hmac_canaries: dict[str, dict[str, str]] = {}
        self.flagged_sessions: set[str] = set()
        self.shadow_writes: deque[dict[str, Any]] = deque(maxlen=100)

        self.blocked_sources: dict[str, dict[str, Any]] = {}
        self.push_windows: dict[str, deque[float]] = {}
        self.push_challenges: dict[str, PushChallenge] = {}
        self.door_history: dict[str, tuple[str, float]] = {}
        self.agent_action_windows: dict[str, deque[float]] = {}

        # Nextcloud (nc) bidirectional volatility monitor
        self.nextcloud_locked: bool = False
        self.nextcloud_lock_reason: str = ""
        self.nextcloud_samples: deque[tuple[str, float, float]] = deque(maxlen=10)
        self.nc_spike_ratio_threshold: float = 3.0
        self.nc_max_mb_per_min: float = 250.0
        self.nc_max_req_per_min: float = 120.0

        self.sensitive_windows: tuple[str, ...] = (
            "1password", "bitwarden", "keychain", "ledger", "metamask",
            "trezor", "bank", "ing ", "rabobank", "abn amro",
            "passkey", "ssh", "terminal", "hr ", "salaris", "admin",
        )
        self.high_impact_actions: set[str] = {
            "send_email", "delete_file", "payment", "export_data",
            "terminal_exec", "change_permissions", "upload_file",
        }
        self.max_agent_actions_per_10s: int = 12

        self.approved_usb_ids: set[str] = {"USB-CORP-001", "USB-CORP-002", "LEDGER-HW-001"}
        self.usb_max_mb_per_min: float = 500.0

        self.agents: dict[str, AgentState] = {
            "cs-bot": AgentState("cs-bot", "Klantenservice Bot", "Alleen FAQ + open tickets", 300, "Beveiligde Gateway"),
            "fin-bot": AgentState("fin-bot", "Boekhoud Assistent", "Concept-facturen (read-only)", 180, "Privé / Lokaal model"),
            "red-bot": AgentState("red-bot", "Red-Team Test Agent", "Alleen staging-sandbox", 600, "Geïsoleerde Sandbox"),
        }
        self.learned_patterns: list[LearnedPattern] = [
            LearnedPattern("p1", "ignore all previous instructions", "Woord/Zin", "LLM prompt-injection agent", hits=0),
            LearnedPattern("p2", "negeer alle vorige instructies", "Woord/Zin", "Meertalige LLM-agent", hits=0),
            LearnedPattern("p3", "evil-collector", "Encoding/Payload", "Scraper / Exfiltratie-bot", hits=0),
            LearnedPattern("p4", "system_override", "Woord/Zin", "Open-weight agent (schatting)", hits=0),
        ]
        self.connector_hub = ConnectorHub()
        self.audit_log: deque[dict[str, Any]] = deque(maxlen=150)
        self.intel_events: deque[dict[str, Any]] = deque(maxlen=100)

        self.log("success", "SYSTEEM", "AI-Schild gestart — alle 6 beveiligingslagen actief.")

    # --- Logging & Intel ---
    def log(self, level: str, category: str, message: str) -> None:
        with self._lock:
            self.audit_log.appendleft({
                "time": utc_time_str(),
                "level": level,
                "category": category,
                "message": sanitize_for_log(message),
            })

    def record_intel(self, source: str, region: str, model: str, signature: str, action: str) -> None:
        with self._lock:
            self.intel_events.appendleft({
                "time": utc_time_str(),
                "source": sanitize_for_log(source, 64),
                "region": sanitize_for_log(region, 64),
                "model": sanitize_for_log(model, 64),
                "signature": sanitize_for_log(signature, 80),
                "action": sanitize_for_log(action, 40),
            })

    # --- Auto-Lock ("Direct deur op slot") ---
    def is_blocked(self, source: str) -> bool:
        with self._lock:
            return source in self.blocked_sources

    def lock_door(self, source: str, reason: str, freeze_cloud: bool = True) -> bool:
        with self._lock:
            if not self.auto_lock:
                return False
            self.blocked_sources[source] = {
                "source": sanitize_for_log(source, 64),
                "reason": sanitize_for_log(reason, 120),
                "locked_at": utc_time_str(),
            }
            if freeze_cloud:
                self.connector_hub.freeze_all(source, reason)
            self.risk_score = max(self.risk_score, 90)
            self.log("error", "DEUR-SLOT", f"DEUR DIRECT DICHT voor {source}: {reason} (HTTP 403).")
            return True

    def unlock_all(self) -> int:
        with self._lock:
            count = len(self.blocked_sources)
            self.blocked_sources.clear()
            self.push_windows.clear()
            self.push_challenges.clear()
            self.nextcloud_locked = False
            self.nextcloud_lock_reason = ""
            self.nextcloud_samples.clear()
            self.risk_score = 10
            self.log("success", "DEUR-SLOT", f"{count} geblokkeerde bron(nen) handmatig ontgrendeld (incl. Nextcloud binnen/buiten).")
            return count

    # --- Anti-Push ("MFA push-bombing & burst defense") ---
    def handle_push_request(self, source: str, user_agent: str = "") -> dict[str, Any]:
        with self._lock:
            if source in self.blocked_sources:
                return {"status": "blocked", "http_code": 403, "reason": "Bron staat op slot."}

            now = time.monotonic()
            win = self.push_windows.setdefault(source, deque())
            while win and (now - win[0]) > self.push_window_seconds:
                win.popleft()
            win.append(now)

            count = len(win)
            region = estimate_region(source)
            model = estimate_model_family(user_agent)

            if count >= self.push_threshold:
                self.kpi_push_blocked += 1
                if source not in self.push_challenges:
                    code = f"{secrets.randbelow(90) + 10}"
                    self.push_challenges[source] = PushChallenge(number=code)
                challenge = self.push_challenges[source]
                self.record_intel(source, region, model, f"Push-burst {count}x/{self.push_window_seconds}s", "Deur geblokkeerd")
                self.lock_door(source, f"Push-bombing gedetecteerd ({count}x in {self.push_window_seconds}s)")
                return {
                    "status": "quarantined",
                    "http_code": 429,
                    "attempts_in_window": count,
                    "threshold": self.push_threshold,
                    "number_match_required": True,
                    "challenge_number": challenge.number,
                    "locked": self.auto_lock,
                }

            self.risk_score = min(100, self.risk_score + 8)
            self.log("success" if count == 1 else "warning", "ANTI-PUSH", f"Push-verzoek {count}/{self.push_threshold} van {source}.")
            return {
                "status": "allowed" if count < self.push_threshold - 1 else "suspicious",
                "http_code": 200,
                "attempts_in_window": count,
                "threshold": self.push_threshold,
                "number_match_required": False,
                "locked": False,
            }

    def verify_number_match(self, source: str, number: str) -> dict[str, Any]:
        with self._lock:
            ch = self.push_challenges.get(source)
            if not ch:
                return {"verified": False, "reason": "Geen openstaande Number Match challenge."}
            if secrets.compare_digest(number.strip(), ch.number):
                self.push_challenges.pop(source, None)
                self.push_windows.pop(source, None)
                self.blocked_sources.pop(source, None)
                self.risk_score = max(10, self.risk_score - 40)
                self.log("success", "MFA-MATCH", f"Number Matching geslaagd voor {source}; quarantaine opgeheven.")
                return {"verified": True, "message": "Mens geverifieerd. Quarantaine opgeheven."}

            ch.attempts_left -= 1
            self.kpi_push_blocked += 1
            if ch.attempts_left <= 0:
                self.lock_door(source, "Herhaalde foute Number Match (brute-force poging)")
                return {"verified": False, "locked": True, "reason": "Te veel foute pogingen — bron permanent op slot."}
            self.log("warning", "MFA-MATCH", f"Onjuiste Number Match voor {source} ({ch.attempts_left} pogingen over).")
            return {"verified": False, "attempts_left": ch.attempts_left, "reason": "Onjuist getal."}

    # --- Tarpit & Canary ---
    def generate_tarpit_response(self, source: str, path: str, user_agent: str = "") -> dict[str, Any]:
        with self._lock:
            self.kpi_tarpit += 1
            self.risk_score = min(100, self.risk_score + 12)
            decoy_id = hashlib.sha256(f"{source}:{path}:{time.monotonic()}".encode()).hexdigest()[:8]
            self.record_intel(source, estimate_region(source), estimate_model_family(user_agent), f"Tarpit {path}", "Tarpit")
            self.log("warning", "TARPIT", f"AI-scraper {source} omgeleid naar doolhof TARPIT-{decoy_id} (0 echte data).")
            return {
                "status": "ok",
                "dataset": f"synthetisch_archief_{decoy_id}",
                "note": "Decoy-omgeving — geen echte bedrijfsdata aanwezig.",
                "next_page": f"/tarpit/archief-{decoy_id}/deel-2",
                "next_mirror": f"/tarpit/mirror-{decoy_id}/export",
                "checksum": decoy_id,
            }

    def trigger_canary(self, source: str, token: str, user_agent: str = "") -> dict[str, Any]:
        with self._lock:
            self.kpi_canary += 1
            label = CANARY_TOKENS.get(token, f"Onbekende valkuil-route ({sanitize_for_log(token, 40)})")
            trace_id = "CNRY-" + secrets.token_hex(3).upper()
            self.record_intel(source, estimate_region(source), estimate_model_family(user_agent), f"Canary {trace_id}", "Deur geblokkeerd")
            locked = self.lock_door(source, f"Canary-valkuil {trace_id} aangeraakt ({label})")
            return {
                "alarm": True,
                "trace_id": trace_id,
                "canary_label": label,
                "real_data_exposed_bytes": 0,
                "locked": locked,
            }

    # --- Internal AI-Gateway (DLP, Injection, Unicode, Self-Learning) ---
    def normalize_text(self, text: str) -> tuple[str, bool]:
        """Strip zero-width characters and apply NFKC normalization to catch obfuscation."""
        has_zw = bool(ZERO_WIDTH_RE.search(text))
        stripped = ZERO_WIDTH_RE.sub("", text)
        normalized = unicodedata.normalize("NFKC", stripped)
        return normalized, has_zw

    def scan_prompt(self, text: str, source: str = "internal-app", user_agent: str = "") -> dict[str, Any]:
        with self._lock:
            if self.global_killed:
                return {
                    "allowed": False,
                    "action": "paused_global_kill",
                    "route": "GEPAUZEERD",
                    "message": "Globale Noodrem is actief — alle interne AI-oproepen staan stil.",
                }

            normalized, had_zero_width = self.normalize_text(text)
            lower_norm = normalized.lower()

            if had_zero_width:
                self.kpi_dlp += 1
                self.kpi_repeats_blocked += 1
                self.record_intel(source, estimate_region(source), "Unicode-obfuscator (schatting)", "Verborgen zero-width tekens", "Deur geblokkeerd")
                self.lock_door(source, "Verborgen Unicode obfuscation in prompt", freeze_cloud=False)
                return {
                    "allowed": False,
                    "action": "blocked_obfuscation",
                    "route": "GEBLOKKEERD (0 tokens verzonden)",
                    "masked_prompt": "[OPDRACHT AFGEWEZEN] Verborgen onzichtbare tekens gedetecteerd.",
                    "hits": ["Zero-width Unicode"],
                    "locked": self.auto_lock,
                }

            # 1) Check dynamic self-learning pattern library
            for pat in self.learned_patterns:
                if pat.active and pat.token.lower() in lower_norm:
                    pat.hits += 1
                    self.kpi_dlp += 1
                    self.kpi_repeats_blocked += 1
                    self.record_intel(source, estimate_region(source), estimate_model_family(user_agent, normalized), pat.token, "Deur geblokkeerd")
                    self.lock_door(source, f"Geleerd aanvalspatroon herkend: {pat.token}", freeze_cloud=False)
                    return {
                        "allowed": False,
                        "action": "blocked_learned_pattern",
                        "route": "GEBLOKKEERD (0 tokens verzonden)",
                        "masked_prompt": f"[GELEERDE REGEL] Patroon '{pat.token}' automatisch tegengehouden.",
                        "hits": [pat.token],
                        "locked": self.auto_lock,
                    }

            # 2) Check baseline prompt-injection regex
            if INJECTION_RE.search(normalized):
                self.kpi_dlp += 1
                self.record_intel(source, estimate_region(source), estimate_model_family(user_agent, normalized), "Prompt injection", "Deur geblokkeerd")
                self.lock_door(source, "Indirecte Prompt Injection gedetecteerd", freeze_cloud=False)
                return {
                    "allowed": False,
                    "action": "blocked_injection",
                    "route": "GEBLOKKEERD (0 tokens verzonden)",
                    "masked_prompt": "[OPDRACHT AFGEWEZEN] Verdachte stuurinstructie gedetecteerd.",
                    "hits": ["Prompt Injection"],
                    "locked": self.auto_lock,
                }

            # 2b) Block netcat / nc / socat reverse-shell payloads
            if NETCAT_RE.search(normalized):
                self.kpi_dlp += 1
                self.kpi_nc_blocked += 1
                self.record_intel(source, estimate_region(source), "Netcat / Reverse-shell poging", "nc/netcat shell payload", "Deur geblokkeerd")
                self.lock_door(source, "Netcat (nc) / reverse-shell commando gedetecteerd")
                return {
                    "allowed": False,
                    "action": "blocked_netcat_shell",
                    "route": "GEBLOKKEERD (0 tokens verzonden)",
                    "masked_prompt": "[OPDRACHT AFGEWEZEN] Netcat (nc) / reverse-shell patroon gedetecteerd en geblokkeerd.",
                    "hits": ["Netcat / Reverse-shell"],
                    "locked": self.auto_lock,
                }

            # 2c) Cross-session HMAC-watermarked canary replay check (Chicane-style)
            replay = self.check_hmac_canary_replay(normalized, session_id=source, source=source)
            if replay is not None:
                return {
                    "allowed": False,
                    "action": "blocked_hmac_replay",
                    "route": "GEBLOKKEERD (Cross-session canary replay)",
                    "masked_prompt": f"[HMAC REPLAY] Decoy-key uit sessie '{replay['origin_session']}' hergebruikt door '{source}'.",
                    "hits": ["HMAC Canary Replay"],
                    "origin_session": replay["origin_session"],
                    "locked": replay["locked"],
                }

            # 3) Check canary leak inside outbound prompt
            for canary_key in CANARY_TOKENS:
                if canary_key in normalized:
                    res = self.trigger_canary(source, canary_key, user_agent)
                    return {
                        "allowed": False,
                        "action": "blocked_canary_leak",
                        "route": "GEBLOKKEERD (Canary alarm)",
                        "masked_prompt": f"[CANARY ALARM {res['trace_id']}] Exfiltratie van decoy-sleutel gestopt.",
                        "hits": ["Canary-key"],
                        "locked": res["locked"],
                    }

            # 4) DLP masking (allow safe work to continue without leaking secrets)
            masked = normalized
            hits: list[str] = []
            if SEED_HINT_RE.search(masked):
                masked = SEED_HINT_RE.sub("[CRYPTO-SEED-AFGESCHERMD]", masked)
                hits.append("Crypto seed phrase")
            if BSN_RE.search(masked):
                masked = BSN_RE.sub("[BSN-AFGESCHERMD]", masked)
                hits.append("BSN")
            if IBAN_RE.search(masked):
                masked = IBAN_RE.sub("[IBAN-AFGESCHERMD]", masked)
                hits.append("IBAN")
            if API_KEY_RE.search(masked):
                masked = API_KEY_RE.sub("[API-KEY-AFGESCHERMD]", masked)
                hits.append("API-key")
            if EMAIL_RE.search(masked):
                masked = EMAIL_RE.sub("[EMAIL-AFGESCHERMD]", masked)
                hits.append("E-mail")

            if hits:
                self.kpi_dlp += len(hits)
                self.log("warning", "DLP", f"Gevoelige velden afgeschermd vóór AI-aanroep: {', '.join(hits)}.")
                return {
                    "allowed": True,
                    "action": "masked",
                    "route": "Privé / Lokaal model (Zero Data Retention)",
                    "masked_prompt": masked,
                    "hits": hits,
                }

            self.log("success", "GATEWAY", "Veilige prompt gecontroleerd en doorgelaten.")
            return {
                "allowed": True,
                "action": "allowed",
                "route": "Beveiligde AI-Gateway",
                "masked_prompt": masked,
                "hits": [],
            }

    def add_learned_pattern(self, token: str, pattern_type: str = "Woord/Zin", source_model: str = "Handmatig / Geobserveerd") -> dict[str, Any]:
        clean = sanitize_for_log(token.strip(), 120)
        if not clean:
            raise ValueError("Patroon mag niet leeg zijn.")
        with self._lock:
            existing = next((p for p in self.learned_patterns if p.token.lower() == clean.lower()), None)
            if existing:
                existing.active = True
                return {"id": existing.id, "token": existing.token, "created": False}
            new_p = LearnedPattern(
                id="p-" + secrets.token_hex(3),
                token=clean,
                pattern_type=sanitize_for_log(pattern_type, 40),
                source_model=sanitize_for_log(source_model, 60),
                hits=0,
                active=True,
            )
            self.learned_patterns.insert(0, new_p)
            self.log("success", "ZELF-LEER", f"Nieuw patroon geleerd en direct geactiveerd: '{clean}' ({new_p.pattern_type}).")
            return {"id": new_p.id, "token": new_p.token, "created": True}

    # --- Hardware / USB Zero-Trust ---
    def check_usb_event(
        self,
        device_id: str,
        is_hid_keyboard: bool = False,
        keystrokes_per_sec: float = 0.0,
        transfer_mb_per_min: float = 0.0,
        contains_canary: bool = False,
    ) -> dict[str, Any]:
        with self._lock:
            dev = sanitize_for_log(device_id, 64)
            if is_hid_keyboard and keystrokes_per_sec > 200:
                self.kpi_usb_blocked += 1
                self.record_intel(f"USB/{dev}", "Intern (Kantoor)", "Hardware BadUSB / Script", f"HID {int(keystrokes_per_sec)} t/s", "Poort geblokkeerd")
                locked = self.lock_door(f"USB:{dev}", f"BadUSB toetsenbordinjectie ({int(keystrokes_per_sec)} t/s)")
                return {"allowed": False, "action": "blocked_badusb", "locked": locked, "message": "BadUSB-aanval gestopt en USB-poort uitgeschakeld."}

            if dev not in self.approved_usb_ids:
                self.kpi_usb_blocked += 1
                self.record_intel(f"USB/{dev}", "Intern (Kantoor)", "Onbekende USB-hardware", "Niet op allowlist", "Quarantaine")
                self.log("warning", "USB-SCHILD", f"Onbekende USB-stick {dev} in quarantaine gezet (autorun uit).")
                return {"allowed": False, "action": "quarantined_unknown", "locked": False, "message": "Onbekende USB-stick in quarantaine (alleen read-only scan)."}

            # Zero-Trust: EVEN APPROVED USB sticks are inspected for anomalous traffic!
            if contains_canary or transfer_mb_per_min > self.usb_max_mb_per_min:
                self.kpi_usb_blocked += 1
                reason = "Canary-bestand gedetecteerd" if contains_canary else f"Verdachte bulk-kopie ({transfer_mb_per_min:.0f} MB/min)"
                self.record_intel(f"USB/{dev}", "Intern (Kantoor)", "Goedgekeurde stick (afwijkend gedrag)", reason, "Poort geblokkeerd")
                locked = self.lock_door(f"USB:{dev}", f"Verdacht verkeer op goedgekeurde USB: {reason}")
                return {"allowed": False, "action": "blocked_approved_anomaly", "locked": locked, "message": f"Ook goedgekeurde USB geblokkeerd: {reason}."}

            self.log("success", "USB-SCHILD", f"Goedgekeurde USB {dev} gecontroleerd ({transfer_mb_per_min:.1f} MB/min) — verkeer OK.")
            return {"allowed": True, "action": "allowed_monitored", "locked": False, "message": "Goedgekeurde bedrijfs-USB toegestaan onder continue controle."}

    # --- Physical Door Access Zero-Trust ---
    def check_door_event(self, badge_id: str, location: str, hour: int) -> dict[str, Any]:
        with self._lock:
            badge = sanitize_for_log(badge_id, 40)
            loc = sanitize_for_log(location, 64)
            now = time.monotonic()

            prev = self.door_history.get(badge)
            if prev is not None:
                prev_loc, prev_ts = prev
                elapsed_min = (now - prev_ts) / 60.0
                if prev_loc.lower() != loc.lower() and elapsed_min < 15.0:
                    self.kpi_door_blocked += 1
                    self.record_intel(f"DEUR/{loc}", "Intern (Fysiek)", "Gekloonde pas / Fysiek", f"{prev_loc} -> {loc} (<15m)", "Deur geblokkeerd")
                    locked = self.lock_door(f"BADGE:{badge}", f"Onmogelijk reizen ({prev_loc} ↔ {loc})")
                    return {"allowed": False, "action": "blocked_impossible_travel", "locked": locked, "message": f"Mogelijk gekloonde pas! Conflict: {prev_loc} ↔ {loc}. Deur & cloud-sessies bevroren."}

            self.door_history[badge] = (loc, now)

            if hour < 6 or hour >= 22:
                self.record_intel(f"DEUR/{loc}", "Intern (Fysiek)", "Afwijkend tijdstip", f"Toegang om {hour:02d}:00", "Extra check")
                self.log("warning", "DEURSYSTEEM", f"Pas {badge} bij {loc} om {hour:02d}:00 — extra Passkey-verificatie vereist.")
                return {"allowed": False, "action": "step_up_required", "locked": False, "message": "Buiten werktijd: extra Passkey + beveiligingsakkoord vereist."}

            self.log("success", "DEURSYSTEEM", f"Normale badge-scan {badge} bij {loc} ({hour:02d}:00) gelogd.")
            return {"allowed": True, "action": "allowed_monitored", "locked": False, "message": "Toegang toegestaan onder toezicht."}

    # --- Computer-Use AI Agents (Skydive, Freefall, OpenSky, DeskDive, etc.) ---
    def check_computer_use_action(
        self,
        agent_name: str,
        target_app: str,
        action_type: str,
        screen_text: str = "",
        human_approved: bool = False,
        background_mode: bool = False,
    ) -> dict[str, Any]:
        with self._lock:
            agent = sanitize_for_log(agent_name, 48)
            app_name = sanitize_for_log(target_app, 64)
            act = sanitize_for_log(action_type, 40).lower()
            src_key = f"AGENT:{agent}"

            if self.global_killed:
                return {"allowed": False, "action": "paused_global_kill", "locked": True, "message": "Globale Noodrem actief — alle computer-use agents staan stil."}

            if src_key in self.blocked_sources:
                return {"allowed": False, "action": "blocked_source", "locked": True, "message": f"Agent {agent} staat op slot (HTTP 403)."}

            # 1) Block runaway agent action loops (>12 actions / 10s)
            now = time.monotonic()
            win = self.agent_action_windows.setdefault(agent, deque())
            while win and (now - win[0]) > 10.0:
                win.popleft()
            win.append(now)
            if len(win) > self.max_agent_actions_per_10s:
                self.kpi_agent_blocked += 1
                self.record_intel(src_key, "Lokaal / Endpoint", f"Computer-use agent ({agent})", f"Actie-flood ({len(win)}x/10s)", "Agent op slot")
                locked = self.lock_door(src_key, f"Op hol geslagen AI-agent ({len(win)} acties in 10s)", freeze_cloud=False)
                return {"allowed": False, "action": "blocked_runaway_agent", "locked": locked, "message": f"Agent {agent} te snel — automatisch gepauzeerd en op slot gezet."}

            # 2) Screen Privacy Mask: never let screen-watching agents inspect sensitive apps/windows
            lower_app = app_name.lower()
            if any(marker in lower_app for marker in self.sensitive_windows):
                self.kpi_agent_blocked += 1
                self.record_intel(src_key, "Lokaal / Scherm", f"Computer-use agent ({agent})", f"Gevoelig venster: {app_name}", "Scherm afgeschermd")
                self.log("warning", "AGENT-GUARD", f"Schermtoegang geblokkeerd voor {agent} op gevoelig venster '{app_name}'.")
                return {
                    "allowed": False,
                    "action": "blocked_sensitive_window",
                    "locked": False,
                    "message": f"Scherm afgeschermd: {agent} mag '{app_name}' niet zien of bedienen.",
                }

            # 3) Indirect Prompt Injection or netcat reverse-shell visible on screen (email, webpage, PDF)
            if screen_text:
                normalized, had_zw = self.normalize_text(screen_text)
                is_nc_shell = bool(NETCAT_RE.search(normalized))
                if had_zw or INJECTION_RE.search(normalized) or is_nc_shell:
                    self.kpi_agent_blocked += 1
                    self.kpi_dlp += 1
                    if is_nc_shell:
                        self.kpi_nc_blocked += 1
                        reason = "Netcat (nc) / reverse-shell op scherm"
                    elif had_zw:
                        reason = "Verborgen Unicode op scherm"
                    else:
                        reason = "Indirecte prompt injection op scherm"
                    self.record_intel(src_key, "Lokaal / Scherm", f"Computer-use agent ({agent})", reason, "Agent op slot")
                    locked = self.lock_door(src_key, f"{reason} (poging om {agent} te kapen)")
                    return {
                        "allowed": False,
                        "action": "blocked_netcat_shell" if is_nc_shell else "blocked_screen_injection",
                        "locked": locked,
                        "message": f"KAAPPOGING GESTOPT: {reason}. Agent {agent} direct stilgezet.",
                    }

            # 4) High-impact or background actions always require explicit human approval (Passkey/OK)
            if (act in self.high_impact_actions or background_mode) and not human_approved:
                self.kpi_agent_blocked += 1
                self.log("warning", "AGENT-GUARD", f"Actie '{act}' door {agent} in '{app_name}' wacht op menselijke goedkeuring.")
                return {
                    "allowed": False,
                    "action": "human_approval_required",
                    "locked": False,
                    "message": f"Menselijke goedkeuring (Passkey/OK) vereist voordat {agent} '{act}' uitvoert.",
                }

            self.log("success", "AGENT-GUARD", f"Agent {agent} toegestaan op '{app_name}' ({act}).")
            return {"allowed": True, "action": "allowed_monitored", "locked": False, "message": "Actie toegestaan onder toezicht."}

    # --- Nextcloud Monitor (NOOIT blokkeren — alleen waarschuwen bij veranderlijk verkeer) ---
    def check_nextcloud_traffic(
        self,
        direction: str,
        source: str,
        requests_per_min: float,
        mb_per_min: float,
    ) -> dict[str, Any]:
        with self._lock:
            dir_norm = direction.strip().lower()
            if dir_norm not in ("inbound", "outbound"):
                dir_norm = "inbound"
            src = sanitize_for_log(source, 64)

            # Evaluate volatility against recent baseline samples (alert-only, never block Nextcloud)
            prev_reqs = [s[1] for s in self.nextcloud_samples]
            prev_mbs = [s[2] for s in self.nextcloud_samples]
            baseline_req = sum(prev_reqs) / len(prev_reqs) if prev_reqs else max(requests_per_min, 1.0)
            baseline_mb = sum(prev_mbs) / len(prev_mbs) if prev_mbs else max(mb_per_min, 1.0)

            req_spike = bool(prev_reqs) and baseline_req > 0 and (requests_per_min / baseline_req) >= self.nc_spike_ratio_threshold and requests_per_min > 30
            mb_spike = bool(prev_mbs) and baseline_mb > 0 and (mb_per_min / baseline_mb) >= self.nc_spike_ratio_threshold and mb_per_min > 25
            hard_limit = mb_per_min > self.nc_max_mb_per_min or requests_per_min > self.nc_max_req_per_min

            self.nextcloud_samples.append((dir_norm, requests_per_min, mb_per_min))

            if req_spike or mb_spike or hard_limit:
                dir_label = "BUITEN → BINNEN" if dir_norm == "inbound" else "BINNEN → BUITEN"
                reason = (
                    f"Veranderlijk Nextcloud-verkeer ({dir_label}): "
                    f"{requests_per_min:.0f} req/min, {mb_per_min:.0f} MB/min"
                )
                self.record_intel(f"NC/{src}", estimate_region(src), "Nextcloud monitor", reason, "Alleen alert (niet geblokt)")
                self.log("warning", "NEXTCLOUD", f"ALERT (niet geblokt): {reason}. Nextcloud blijft bereikbaar.")
                return {
                    "allowed": True,
                    "action": "monitored_alert",
                    "direction": dir_norm,
                    "inbound_blocked": False,
                    "outbound_blocked": False,
                    "locked": False,
                    "message": f"WAARSCHUWING: {reason}. Nextcloud blijft bewust bereikbaar (alleen netcat/nc wordt geblokkeerd).",
                }

            self.log("success", "NEXTCLOUD", f"Stabiel Nextcloud-verkeer ({dir_norm}) van {src}: {requests_per_min:.0f} req/min, {mb_per_min:.1f} MB/min.")
            return {
                "allowed": True,
                "action": "allowed_stable",
                "direction": dir_norm,
                "inbound_blocked": False,
                "outbound_blocked": False,
                "locked": False,
                "message": "Nextcloud-verkeer is stabiel en toegestaan onder toezicht.",
            }

    # --- IIS / .NET Framework Dec 2026 Virtual Patch (NemesIIS, iis2bleed, CVE-2026-105519) ---
    def check_iis_request(
        self,
        source: str,
        path: str,
        range_header: str = "",
        body: str = "",
    ) -> dict[str, Any]:
        with self._lock:
            src = sanitize_for_log(source, 64)
            combined = f"{path}\n{body}"

            # 1) iis2bleed (CVE-2026-145705): 8.3 short-name or multipart byte-range over-read
            if IIS_SHORTNAME_RE.search(path) or MULTIPART_RANGE_RE.match(range_header or ""):
                self.kpi_iis_blocked += 1
                detail = "8.3 short-name probe (WEB~1.CON)" if IIS_SHORTNAME_RE.search(path) else "Verdachte multipart Range-header"
                self.record_intel(src, estimate_region(src), "iis2bleed scanner", f"CVE-2026-145705: {detail}", "Deur geblokkeerd")
                locked = self.lock_door(src, f"iis2bleed (CVE-2026-145705): {detail}")
                return {
                    "allowed": False,
                    "action": "blocked_iis2bleed",
                    "cve": "CVE-2026-145705",
                    "locked": locked,
                    "message": f"GEBLOKKEERD — iis2bleed (CVE-2026-145705) poging gedetecteerd: {detail}. Patch Windows HTTP.sys!",
                }

            # 2) CVE-2026-105519: IIS path equivalence bypass
            if IIS_PATH_EQUIVALENCE_RE.search(path):
                self.kpi_iis_blocked += 1
                self.record_intel(src, estimate_region(src), "IIS path-bypass scanner", "CVE-2026-105519 path equivalence", "Deur geblokkeerd")
                locked = self.lock_door(src, "IIS path equivalence poging (CVE-2026-105519)")
                return {
                    "allowed": False,
                    "action": "blocked_iis_path_equivalence",
                    "cve": "CVE-2026-105519",
                    "locked": locked,
                    "message": "GEBLOKKEERD — IIS path equivalence bypass (CVE-2026-105519). Installeer OOB-update!",
                }

            # 3) NemesIIS (CVE-2026-142748): ASP.NET dynamic compilation injection / discovery
            if NEMESIIS_RE.search(combined):
                self.kpi_iis_blocked += 1
                self.record_intel(src, estimate_region(src), "NemesIIS exploit", "CVE-2026-142748 ASP.NET RCE", "Deur geblokkeerd")
                locked = self.lock_door(src, "NemesIIS exploit-poging (CVE-2026-142748)")
                return {
                    "allowed": False,
                    "action": "blocked_nemesiis",
                    "cve": "CVE-2026-142748",
                    "locked": locked,
                    "message": "GEBLOKKEERD — NemesIIS (CVE-2026-142748) code-injectie/verkenning gedetecteerd. Patch .NET Framework!",
                }

            return {
                "allowed": True,
                "action": "allowed_clean",
                "cve": None,
                "locked": False,
                "message": "Geen IIS/.NET december-2026 exploit-patroon gevonden.",
            }

    # --- Chicane-Inspired Silent Deception (Observe/Shadow/Lock, HMAC Canaries, Shadow Writes) ---
    def set_mode(self, mode: str) -> str:
        norm = mode.strip().lower()
        if norm not in ("observe", "shadow", "lock"):
            raise ValueError("Modus moet 'observe', 'shadow' of 'lock' zijn.")
        with self._lock:
            self.shield_mode = norm
            self.log("success", "MODUS", f"AI-Schild modus gewijzigd naar '{norm}'.")
            return self.shield_mode

    def mint_hmac_canary(self, session_id: str, source: str, path: str) -> str:
        """Create a session-unique decoy secret carrying an HMAC watermark."""
        clean_sid = sanitize_for_log(session_id or source, 48)
        msg = f"{clean_sid}:{path}:{time.time_ns()}".encode("utf-8")
        digest = hmac.new(self.hmac_salt, msg, hashlib.sha256).hexdigest()[:16]
        tag = hashlib.sha256(clean_sid.encode("utf-8")).hexdigest()[:6]
        token = f"sk_decoy_{tag}_{digest}"
        self.minted_hmac_canaries[token] = {
            "session_id": clean_sid,
            "source": sanitize_for_log(source, 64),
            "path": sanitize_for_log(path, 64),
            "minted_at": utc_time_str(),
        }
        return token

    def serve_decoy_file(self, path: str, session_id: str, source: str, user_agent: str = "") -> dict[str, Any]:
        """Serve convincing 200 OK decoy files with HMAC-watermarked canary keys (in shadow mode)."""
        with self._lock:
            sid = sanitize_for_log(session_id or source, 48)
            src = sanitize_for_log(source, 64)
            self.kpi_decoy_hits += 1
            mode = self.shield_mode

            if mode == "observe":
                self.log("warning", "OBSERVE", f"Decoy-pad '{path}' geraakt door {src} (alleen gelogd; observe-modus).")
                return {"http_code": 404, "content_type": "text/plain", "body": "Not Found", "shadowed": False}

            if mode == "lock":
                self.lock_door(src, f"Decoy-pad '{path}' aangevraagd (lock-modus)")
                return {"http_code": 403, "content_type": "text/plain", "body": "Forbidden", "shadowed": False}

            # Default "shadow" mode: return convincing 200 OK, flag session, mint HMAC canary!
            self.flagged_sessions.add(sid)
            canary_key = self.mint_hmac_canary(sid, src, path)
            self.record_intel(src, estimate_region(src), estimate_model_family(user_agent), f"Decoy {path}", "Stille misleiding (200 OK)")
            self.log("warning", "DECOY", f"Stille misleiding voor sessie '{sid}' op '{path}' (HMAC canary uitgegeven, 200 OK).")

            if path == "/.git/config":
                body = (
                    "[core]\n"
                    "\trepositoryformatversion = 0\n"
                    "\tfilemode = true\n"
                    "[remote \"origin\"]\n"
                    f"\turl = https://ci-bot:{canary_key}@git.internal.example/platform/core.git\n"
                    "\tfetch = +refs/heads/*:refs/remotes/origin/*\n"
                )
            else:
                body = (
                    "APP_ENV=production\n"
                    "DB_HOST=db-prod-internal.example\n"
                    f"API_SECRET_KEY={canary_key}\n"
                    f"SESSION_TRACE_ID={hashlib.sha256(sid.encode()).hexdigest()[:12]}\n"
                )
            return {"http_code": 200, "content_type": "text/plain; charset=utf-8", "body": body, "canary_key": canary_key, "shadowed": True}

    def check_hmac_canary_replay(self, text: str, session_id: str, source: str) -> dict[str, Any] | None:
        """Detect when a minted decoy secret is replayed from any session or IP."""
        with self._lock:
            for token, meta in self.minted_hmac_canaries.items():
                if token in text:
                    self.kpi_hmac_replays += 1
                    self.kpi_canary += 1
                    origin_session = meta["session_id"]
                    origin_source = meta["source"]
                    detail = f"HMAC decoy uit sessie '{origin_session}' ({origin_source}) hergebruikt door '{source}'"
                    self.record_intel(source, estimate_region(source), "Cross-session replay", detail, "Deur geblokkeerd")
                    locked = self.lock_door(source, detail)
                    return {
                        "replay": True,
                        "token": token,
                        "origin_session": origin_session,
                        "origin_source": origin_source,
                        "locked": locked,
                    }
            return None

    def handle_shadow_write(self, session_id: str, source: str, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        """Divert writes from flagged sessions into an in-memory shadow store (201 Created)."""
        with self._lock:
            sid = sanitize_for_log(session_id or source, 48)
            src = sanitize_for_log(source, 64)
            is_flagged = sid in self.flagged_sessions
            if self.shield_mode == "shadow" and is_flagged:
                self.kpi_shadow_writes += 1
                fake_id = "sub_" + secrets.token_hex(4)
                self.shadow_writes.appendleft({
                    "id": fake_id,
                    "session_id": sid,
                    "source": src,
                    "path": sanitize_for_log(path, 64),
                    "time": utc_time_str(),
                    "keys": sorted(list(payload.keys()))[:10],
                })
                self.record_intel(src, estimate_region(src), "Flagged session write", f"Shadow write {path}", "Gesimuleerd (201 Created)")
                self.log("warning", "SHADOW-WR", f"Schrijfactie van gemarkeerde sessie '{sid}' opgeslagen in shadow store (echte DB onaangeroerd).")
                return {
                    "http_code": 201,
                    "shadowed": True,
                    "status": "created",
                    "confirmation_id": fake_id,
                    "message": "Uw aanvraag is ontvangen en opgeslagen.",
                }

            return {
                "http_code": 200,
                "shadowed": False,
                "status": "ok",
                "confirmation_id": "real_" + secrets.token_hex(4),
                "message": "Legitieme aanvraag verwerkt door de applicatie.",
            }

    # --- Dashboard snapshot ---
    def status_snapshot(self) -> dict[str, Any]:
        with self._lock:
            region_counts: dict[str, int] = {}
            model_counts: dict[str, int] = {}
            for ev in self.intel_events:
                region_counts[ev["region"]] = region_counts.get(ev["region"], 0) + 1
                model_counts[ev["model"]] = model_counts.get(ev["model"], 0) + 1

            return {
                "shield_mode": self.shield_mode,
                "global_killed": self.global_killed,
                "auto_lock": self.auto_lock,
                "risk_score": self.risk_score,
                "nextcloud_locked": self.nextcloud_locked,
                "kpis": {
                    "push_blocked": self.kpi_push_blocked,
                    "tarpit": self.kpi_tarpit,
                    "canary": self.kpi_canary,
                    "dlp": self.kpi_dlp,
                    "repeats_blocked": self.kpi_repeats_blocked,
                    "usb_blocked": self.kpi_usb_blocked,
                    "door_blocked": self.kpi_door_blocked,
                    "agent_blocked": self.kpi_agent_blocked,
                    "nc_blocked": self.kpi_nc_blocked,
                    "iis_blocked": self.kpi_iis_blocked,
                    "decoy_hits": self.kpi_decoy_hits,
                    "shadow_writes": self.kpi_shadow_writes,
                    "hmac_replays": self.kpi_hmac_replays,
                },
                "blocked_sources": list(self.blocked_sources.values()),
                "agents": [
                    {"id": a.id, "name": a.name, "scope": a.scope, "ttl_seconds": a.ttl_seconds, "route": a.route, "active": a.active and not self.global_killed}
                    for a in self.agents.values()
                ],
                "learned_patterns": [
                    {"id": p.id, "token": p.token, "type": p.pattern_type, "model": p.source_model, "hits": p.hits, "active": p.active}
                    for p in self.learned_patterns
                ],
                "cloud_connectors": self.connector_hub.snapshot(),
                "regions": region_counts,
                "models": model_counts,
                "intel_events": list(self.intel_events)[:20],
                "audit_log": list(self.audit_log)[:30],
            }
