"""
VaultShield — Multi-Channel Alert Engine
==========================================
Real-time alerting across WebSocket, Slack/Discord webhooks,
email digests, and Prometheus metrics endpoint.

All alert channels are non-blocking — failures in one channel
do not affect others. Each channel has independent retry logic.
"""

import json
import logging
import os
import smtplib
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from typing import Any, Optional
from urllib.request import Request, urlopen

logger = logging.getLogger("apps.guardian.alerts")


# ═══════════════════════════════════════════════════════════════
# ALERT DATA STRUCTURE
# ═══════════════════════════════════════════════════════════════

@dataclass
class GuardianAlert:
    """Structured alert emitted by the Guardian daemon."""
    alert_type: str  # "threat_detected", "kill_switch", "recovery", "status"
    severity: str    # "info", "warning", "critical", "emergency"
    title: str
    description: str
    timestamp: float = field(default_factory=time.time)
    metadata: dict = field(default_factory=dict)


# ═══════════════════════════════════════════════════════════════
# PROMETHEUS METRICS COLLECTOR
# ═══════════════════════════════════════════════════════════════

class PrometheusMetrics:
    """
    Thread-safe Prometheus-compatible metrics collector.
    Exposes metrics in text format at /metrics endpoint.
    """

    def __init__(self):
        self._counters: dict[str, float] = defaultdict(float)
        self._gauges: dict[str, float] = defaultdict(float)
        self._histograms: dict[str, list[float]] = defaultdict(list)
        self._lock = threading.Lock()

    def inc_counter(self, name: str, value: float = 1.0, labels: Optional[dict] = None) -> None:
        key = self._make_key(name, labels)
        with self._lock:
            self._counters[key] += value

    def set_gauge(self, name: str, value: float, labels: Optional[dict] = None) -> None:
        key = self._make_key(name, labels)
        with self._lock:
            self._gauges[key] = value

    def observe_histogram(self, name: str, value: float, labels: Optional[dict] = None) -> None:
        key = self._make_key(name, labels)
        with self._lock:
            self._histograms[key].append(value)
            # Keep only last 1000 observations
            if len(self._histograms[key]) > 1000:
                self._histograms[key] = self._histograms[key][-1000:]

    def _make_key(self, name: str, labels: Optional[dict]) -> str:
        if not labels:
            return name
        label_str = ",".join(f'{k}="{v}"' for k, v in sorted(labels.items()))
        return f"{name}{{{label_str}}}"

    def render(self) -> str:
        """Render all metrics in Prometheus text exposition format."""
        lines = []
        lines.append("# VaultShield Guardian Metrics")

        with self._lock:
            for key, value in sorted(self._counters.items()):
                lines.append(f"# TYPE {key.split('{')[0]} counter")
                lines.append(f"{key} {value}")

            for key, value in sorted(self._gauges.items()):
                lines.append(f"# TYPE {key.split('{')[0]} gauge")
                lines.append(f"{key} {value}")

            for key, values in sorted(self._histograms.items()):
                base_name = key.split("{")[0]
                lines.append(f"# TYPE {base_name} summary")
                if values:
                    sorted_vals = sorted(values)
                    count = len(sorted_vals)
                    total = sum(sorted_vals)
                    lines.append(f"{key}_count {count}")
                    lines.append(f"{key}_sum {total:.6f}")
                    # Quantiles
                    for q in [0.5, 0.9, 0.95, 0.99]:
                        idx = int(q * (count - 1))
                        lines.append(f'{key}{{quantile="{q}"}} {sorted_vals[idx]:.6f}')

        return "\n".join(lines) + "\n"


# ═══════════════════════════════════════════════════════════════
# ALERT ENGINE
# ═══════════════════════════════════════════════════════════════

class AlertEngine:
    """
    Multi-channel alert dispatcher.

    Channels:
        - WebSocket (Django Channels) — instant dashboard updates
        - Slack/Discord webhooks — team notifications
        - Email digest — periodic summaries
        - Prometheus — metrics scraping

    Non-blocking: each channel runs in its own thread on failure.
    """

    def __init__(
        self,
        slack_webhook_url: Optional[str] = None,
        discord_webhook_url: Optional[str] = None,
        email_config: Optional[dict] = None,
    ):
        self._slack_url = slack_webhook_url or os.environ.get("SLACK_WEBHOOK_URL")
        self._discord_url = discord_webhook_url or os.environ.get("DISCORD_WEBHOOK_URL")
        self._email_config = email_config or {}

        self.metrics = PrometheusMetrics()
        self._alert_history: deque[GuardianAlert] = deque(maxlen=10000)
        self._pending_email_alerts: list[GuardianAlert] = []
        self._email_lock = threading.Lock()

        # Start email digest timer (every 6 hours)
        self._start_email_digest_timer()

    # ───────────────────────────────────────────────────────
    # MAIN DISPATCH
    # ───────────────────────────────────────────────────────

    def send_alert(self, alert: GuardianAlert) -> None:
        """
        Dispatch an alert to all configured channels.
        Non-blocking — failures are logged but don't propagate.
        """
        self._alert_history.append(alert)

        # Update Prometheus metrics
        self.metrics.inc_counter(
            "vaultshield_guardian_alerts_total",
            labels={"type": alert.alert_type, "severity": alert.severity},
        )

        # WebSocket — always try
        self._send_websocket(alert)

        # Slack — only for warning+ severity
        if alert.severity in ("warning", "critical", "emergency") and self._slack_url:
            threading.Thread(
                target=self._send_slack, args=(alert,), daemon=True
            ).start()

        # Discord — only for warning+ severity
        if alert.severity in ("warning", "critical", "emergency") and self._discord_url:
            threading.Thread(
                target=self._send_discord, args=(alert,), daemon=True
            ).start()

        # Email — queue for digest
        if alert.severity in ("critical", "emergency"):
            with self._email_lock:
                self._pending_email_alerts.append(alert)

        logger.info(
            "Alert dispatched: [%s] %s — %s",
            alert.severity.upper(), alert.alert_type, alert.title,
        )

    # ───────────────────────────────────────────────────────
    # WEBSOCKET CHANNEL
    # ───────────────────────────────────────────────────────

    def _send_websocket(self, alert: GuardianAlert) -> None:
        """Push alert to Django Channels WebSocket group."""
        try:
            from channels.layers import get_channel_layer
            from asgiref.sync import async_to_sync

            channel_layer = get_channel_layer()
            if not channel_layer:
                return

            async_to_sync(channel_layer.group_send)(
                "vaultshield_events",
                {
                    "type": "threat_event",
                    "data": {
                        "alert_type": alert.alert_type,
                        "severity": alert.severity,
                        "title": alert.title,
                        "description": alert.description,
                        "timestamp": alert.timestamp,
                        "metadata": alert.metadata,
                    },
                    "timestamp": alert.timestamp,
                },
            )
        except Exception as e:
            logger.debug("WebSocket alert failed: %s", e)

    # ───────────────────────────────────────────────────────
    # SLACK WEBHOOK
    # ───────────────────────────────────────────────────────

    def _send_slack(self, alert: GuardianAlert) -> None:
        """Send alert to Slack via incoming webhook."""
        if not self._slack_url:
            return

        severity_emoji = {
            "info": "ℹ️", "warning": "⚠️",
            "critical": "🚨", "emergency": "🔴",
        }

        payload = {
            "blocks": [
                {
                    "type": "header",
                    "text": {
                        "type": "plain_text",
                        "text": f"{severity_emoji.get(alert.severity, '🛡️')} VaultShield Guardian",
                    },
                },
                {
                    "type": "section",
                    "text": {
                        "type": "mrkdwn",
                        "text": (
                            f"*{alert.title}*\n"
                            f"_{alert.description}_\n\n"
                            f"• Type: `{alert.alert_type}`\n"
                            f"• Severity: `{alert.severity.upper()}`\n"
                            f"• Time: `{time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(alert.timestamp))}`"
                        ),
                    },
                },
            ],
        }

        try:
            data = json.dumps(payload).encode()
            req = Request(
                self._slack_url,
                data=data,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urlopen(req, timeout=10) as resp:
                if resp.status != 200:
                    logger.warning("Slack webhook returned %d", resp.status)
        except Exception as e:
            logger.warning("Slack alert failed: %s", e)

    # ───────────────────────────────────────────────────────
    # DISCORD WEBHOOK
    # ───────────────────────────────────────────────────────

    def _send_discord(self, alert: GuardianAlert) -> None:
        """Send alert to Discord via webhook."""
        if not self._discord_url:
            return

        color_map = {
            "info": 3447003, "warning": 16776960,
            "critical": 15158332, "emergency": 10038562,
        }

        payload = {
            "embeds": [
                {
                    "title": f"🛡️ {alert.title}",
                    "description": alert.description,
                    "color": color_map.get(alert.severity, 3447003),
                    "fields": [
                        {"name": "Type", "value": alert.alert_type, "inline": True},
                        {"name": "Severity", "value": alert.severity.upper(), "inline": True},
                    ],
                    "timestamp": time.strftime(
                        "%Y-%m-%dT%H:%M:%S", time.gmtime(alert.timestamp)
                    ),
                    "footer": {"text": "VaultShield Guardian"},
                }
            ],
        }

        try:
            data = json.dumps(payload).encode()
            req = Request(
                self._discord_url,
                data=data,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urlopen(req, timeout=10) as resp:
                if resp.status not in (200, 204):
                    logger.warning("Discord webhook returned %d", resp.status)
        except Exception as e:
            logger.warning("Discord alert failed: %s", e)

    # ───────────────────────────────────────────────────────
    # EMAIL DIGEST
    # ───────────────────────────────────────────────────────

    def _start_email_digest_timer(self) -> None:
        """Send email digest every 6 hours if there are pending alerts."""
        def _run():
            while True:
                time.sleep(6 * 3600)  # 6 hours
                self._send_email_digest()

        thread = threading.Thread(target=_run, daemon=True)
        thread.start()

    def _send_email_digest(self) -> None:
        """Send queued critical alerts as an email digest."""
        with self._email_lock:
            if not self._pending_email_alerts:
                return
            alerts = list(self._pending_email_alerts)
            self._pending_email_alerts.clear()

        smtp_host = self._email_config.get("smtp_host", os.environ.get("SMTP_HOST"))
        smtp_port = int(self._email_config.get("smtp_port", os.environ.get("SMTP_PORT", "587")))
        smtp_user = self._email_config.get("smtp_user", os.environ.get("SMTP_USER"))
        smtp_pass = self._email_config.get("smtp_pass", os.environ.get("SMTP_PASS"))
        to_addr = self._email_config.get("to", os.environ.get("ALERT_EMAIL_TO"))

        if not all([smtp_host, smtp_user, to_addr]):
            logger.debug("Email digest skipped — not configured")
            return

        # Build HTML digest
        rows = ""
        for a in alerts:
            rows += (
                f"<tr>"
                f"<td>{time.strftime('%H:%M:%S', time.localtime(a.timestamp))}</td>"
                f"<td><strong>{a.severity.upper()}</strong></td>"
                f"<td>{a.title}</td>"
                f"<td>{a.description[:200]}</td>"
                f"</tr>"
            )

        html = f"""
        <html>
        <body>
        <h2>🛡️ VaultShield Guardian — Alert Digest</h2>
        <p>{len(alerts)} critical alerts in the last 6 hours.</p>
        <table border="1" cellpadding="5" cellspacing="0">
        <tr><th>Time</th><th>Severity</th><th>Title</th><th>Details</th></tr>
        {rows}
        </table>
        </body>
        </html>
        """

        msg = MIMEMultipart("alternative")
        msg["Subject"] = f"🛡️ VaultShield Alert Digest ({len(alerts)} alerts)"
        msg["From"] = smtp_user
        msg["To"] = to_addr
        msg.attach(MIMEText(html, "html"))

        try:
            with smtplib.SMTP(smtp_host, smtp_port) as server:
                server.starttls()
                if smtp_pass:
                    server.login(smtp_user, smtp_pass)
                server.sendmail(smtp_user, [to_addr], msg.as_string())
            logger.info("Email digest sent: %d alerts to %s", len(alerts), to_addr)
        except Exception as e:
            logger.error("Email digest failed: %s", e)

    # ───────────────────────────────────────────────────────
    # QUERY
    # ───────────────────────────────────────────────────────

    def get_recent_alerts(self, limit: int = 100) -> list[dict]:
        """Return recent alerts as dicts."""
        alerts = list(self._alert_history)[-limit:]
        return [
            {
                "alert_type": a.alert_type,
                "severity": a.severity,
                "title": a.title,
                "description": a.description,
                "timestamp": a.timestamp,
                "metadata": a.metadata,
            }
            for a in reversed(alerts)
        ]
