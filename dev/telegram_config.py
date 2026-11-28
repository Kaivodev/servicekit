"""Settings for the two local mock Telegram bots and payment notices."""
from pathlib import Path
import secrets


def telegram_settings(root, service, compose, existing, write):
    if service == "payment":
        defaults = {"AIPAY_PAYMENT_SELLER_NOTICES_ENABLED": "true",
                    "AIPAY_PAYMENT_SELLER_LOW_INVENTORY_NOTICE_INTERVAL": "5m"}
        return {k: v for k, v in defaults.items() if k not in existing}
    if service != "backend":
        return {}
    token = root / "inputs/backend/upstream-bot-token"
    if not token.exists():
        token.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        write(token, "10002:" + secrets.token_urlsafe(32))
    inputs = Path("/run/kaivo/inputs") if compose else token.parent
    defaults = {"AIPAY_TELEGRAM_UPSTREAM_ENABLED": "true",
                "AIPAY_TELEGRAM_UPSTREAM_BOT_TOKEN_FILE": str(inputs / token.name),
                "AIPAY_TELEGRAM_UPSTREAM_WEBHOOK_URL": "https://merchant.aipay.test/telegram/upstream/webhook"}
    if "AIPAY_TELEGRAM_UPSTREAM_WEBHOOK_SECRET" not in existing:
        defaults["AIPAY_TELEGRAM_UPSTREAM_WEBHOOK_SECRET"] = secrets.token_urlsafe(32)
    return {k: v for k, v in defaults.items() if k not in existing}
