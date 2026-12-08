"""Carga de configuración (config.toml) y credenciales (.env)."""

from __future__ import annotations

import os
import sys
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv

CATEGORIES = (
    "phishing",
    "spam",
    "publicidad",
    "newsletter",
    "notificacion",
    "personal",
    "otro",
)

DEFAULT_ACTIONS = {
    "phishing": "move:MailSweeper/Phishing",
    "spam": "trash",
    "publicidad": "trash",
    "newsletter": "none",
    "notificacion": "none",
    "personal": "none",
    "otro": "none",
}


class ConfigError(Exception):
    pass


@dataclass
class ImapSettings:
    host: str
    port: int
    user: str
    password: str
    folders: list[str] = field(default_factory=lambda: ["INBOX"])
    trash_folder: str = ""
    max_message_bytes: int = 2_000_000


@dataclass
class ScanSettings:
    limit: int = 50
    since_days: int = 30
    unread_only: bool = False
    skip_flagged: bool = True


@dataclass
class ClassifierSettings:
    model: str = "claude-opus-5-5"
    effort: str = "low"
    workers: int = 4
    max_body_chars: int = 6000
    min_confidence: float = 0.80
    # api = API key (saldo de la Console) | max = tu plan vía Claude Code (`claude -p`)
    backend: str = "api"
    # Modelo para el modo max (vacío = el mismo que `model`)
    max_model: str = ""
    cli_path: str = ""


@dataclass
class Config:
    imap: ImapSettings
    scan: ScanSettings
    classifier: ClassifierSettings
    actions: dict[str, str]
    allow: list[str]
    block: list[str]
    backend: str = "imap"  # imap | outlook
    outlook_account: str = ""  # cuenta/almacén de Outlook a usar (vacío = el predeterminado)


def parse_action(action: str) -> tuple[str, str | None]:
    """'trash' -> ('trash', None); 'move:A/B' -> ('move', 'A/B'); 'none' -> ('none', None)."""
    action = action.strip()
    if action in ("none", "trash"):
        return action, None
    if action.startswith("move:") and action[5:].strip():
        return "move", action[5:].strip()
    raise ConfigError(f"Acción no válida: {action!r} (usa 'none', 'trash' o 'move:<carpeta>')")


def load_config(config_path: str | Path | None = None, env_path: str | Path | None = None) -> Config:
    load_dotenv(env_path or ".env")

    data: dict = {}
    path = Path(config_path or "config.toml")
    if path.exists():
        with path.open("rb") as fh:
            data = tomllib.load(fh)
    elif config_path:
        raise ConfigError(f"No existe el archivo de configuración: {path}")

    imap_d = data.get("imap", {})
    backend = os.environ.get("MAIL_BACKEND", "imap").strip().lower() or "imap"
    if backend not in ("imap", "outlook"):
        raise ConfigError(f"MAIL_BACKEND no válido: {backend!r} (usa 'imap' u 'outlook')")
    if backend == "outlook" and sys.platform != "win32":
        raise ConfigError("MAIL_BACKEND=outlook solo funciona en Windows con Outlook clásico instalado")
    host = os.environ.get("IMAP_HOST", "").strip()
    user = os.environ.get("IMAP_USER", "").strip()
    password = os.environ.get("IMAP_PASSWORD", "")
    if backend == "imap":
        missing = [n for n, v in (("IMAP_HOST", host), ("IMAP_USER", user), ("IMAP_PASSWORD", password)) if not v]
        if missing:
            raise ConfigError(f"Faltan variables en .env: {', '.join(missing)} (ver .env.example)")

    imap = ImapSettings(
        host=host,
        port=int(os.environ.get("IMAP_PORT", "993")),
        user=user,
        password=password,
        folders=list(imap_d.get("folders", ["INBOX"])),
        trash_folder=str(imap_d.get("trash_folder", "")),
        max_message_bytes=int(imap_d.get("max_message_bytes", 2_000_000)),
    )
    scan = ScanSettings(**{k: v for k, v in data.get("scan", {}).items() if k in ScanSettings.__dataclass_fields__})
    classifier = ClassifierSettings(
        **{k: v for k, v in data.get("classifier", {}).items() if k in ClassifierSettings.__dataclass_fields__}
    )
    if classifier.effort not in ("low", "medium", "high", "xhigh", "max"):
        raise ConfigError(f"classifier.effort no válido: {classifier.effort!r}")
    classifier.backend = os.environ.get("CLAUDE_BACKEND", classifier.backend).strip().lower() or "api"
    if classifier.backend not in ("api", "max"):
        raise ConfigError(f"CLAUDE_BACKEND no válido: {classifier.backend!r} (usa 'api' o 'max')")
    classifier.cli_path = os.environ.get("CLAUDE_CLI_PATH", classifier.cli_path).strip()

    actions = dict(DEFAULT_ACTIONS)
    for cat, act in data.get("actions", {}).items():
        if cat not in CATEGORIES:
            raise ConfigError(f"Categoría desconocida en [actions]: {cat!r}")
        actions[cat] = act
    for act in actions.values():
        parse_action(act)  # valida

    lists = data.get("lists", {})
    return Config(
        imap=imap,
        scan=scan,
        classifier=classifier,
        actions=actions,
        allow=[s.strip().lower() for s in lists.get("allow", []) if s.strip()],
        block=[s.strip().lower() for s in lists.get("block", []) if s.strip()],
        backend=backend,
        outlook_account=os.environ.get("OUTLOOK_ACCOUNT", "").strip(),
    )
