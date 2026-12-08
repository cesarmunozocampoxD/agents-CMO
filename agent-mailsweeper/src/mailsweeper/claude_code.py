"""Clasificador que usa tu plan Claude Max a través del Claude Code instalado (`claude -p`).

Mismo prompt y mismo esquema JSON que el clasificador por API. Uso personal: ejecuta el
programa oficial `claude` con TU sesión; no distribuyas este modo a otras personas.

Medidas de seguridad (el contenido del correo no es de fiar):
- sin herramientas (`--tools ""`), sin MCP y con permisos denegados por defecto;
- prompt de sistema propio (sustituye al de Claude Code) y una carpeta de trabajo vacía;
- sin guardar sesiones;
- se quitan del entorno las variables que harían que Claude Code use una API key en vez
  de tu plan (en modo -p la API key tiene prioridad sobre el inicio de sesión).
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import threading
from pathlib import Path

from pydantic import ValidationError

from mailsweeper.classifier import (
    OUTPUT_SCHEMA,
    SYSTEM_PROMPT,
    Classification,
    ClassificationError,
    FatalClassifierError,
    _Output,
    render_email,
)
from mailsweeper.config import ClassifierSettings
from mailsweeper.heuristics import Signals
from mailsweeper.parser import ParsedEmail

# Variables que harían que `claude -p` no use tu plan Max.
STRIP_ENV = (
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_AUTH_TOKEN",
    "ANTHROPIC_BASE_URL",
    "ANTHROPIC_PROFILE",
    "ANTHROPIC_FEDERATION_RULE_ID",
    "ANTHROPIC_ORGANIZATION_ID",
    "CLAUDE_CODE_USE_BEDROCK",
    "CLAUDE_CODE_USE_VERTEX",
    "CLAUDE_CODE_USE_FOUNDRY",
)
TIMEOUT_SECONDS = 300
MAX_PARALLEL = 2  # cada llamada arranca un proceso de Claude Code; no saturar el plan

LOGIN_HINT = (
    "Claude Code no tiene una sesión válida de tu plan. Lo más fiable para un script: en PowerShell "
    "ejecuta `claude setup-token`, inicia sesión con tu cuenta Max y pon el token que muestra en .env "
    "como CLAUDE_CODE_OAUTH_TOKEN=... (dura un año). Alternativa: ejecuta `claude`, escribe /login y sal con /exit."
)


def find_claude(explicit: str = "") -> str:
    """Ruta al ejecutable nativo de Claude Code.

    Se evita el lanzador `claude.cmd` de npm: pasar el esquema JSON a través de cmd.exe
    es frágil (comillas y caracteres especiales).
    """
    candidates = [explicit] if explicit else []
    appdata = os.environ.get("APPDATA", "")
    home = Path.home()
    candidates += [
        str(home / ".local" / "bin" / "claude.exe"),  # instalador nativo
        os.path.join(appdata, "npm", "node_modules", "@anthropic-ai", "claude-code", "bin", "claude.exe"),  # npm
        shutil.which("claude.exe") or "",
        shutil.which("claude") or "",
    ]
    for c in candidates:
        if c and os.path.isfile(c) and not c.lower().endswith((".cmd", ".bat", ".ps1")):
            return c
    raise FatalClassifierError(
        "No encontré Claude Code (claude.exe). Instálalo o indica su ruta con CLAUDE_CLI_PATH en .env."
    )


# Variables CLAUDE* que sí se conservan: credencial explícita del usuario y su configuración.
KEEP_CLAUDE_ENV = {"CLAUDE_CODE_OAUTH_TOKEN", "CLAUDE_CONFIG_DIR", "CLAUDE_CODE_GIT_BASH_PATH"}


def _child_env() -> dict[str, str]:
    """Entorno limpio para `claude -p`.

    Además de las variables que forzarían el uso de una API key, se quitan las CLAUDE*/
    CLAUDECODE internas: si MailSweeper se lanza desde dentro de una sesión de Claude Code
    (terminal o app de escritorio), el proceso hijo las heredaría, se creería parte de esa
    sesión e intentaría usar su credencial en vez de tu /login.
    """
    return {
        k: v
        for k, v in os.environ.items()
        if k not in STRIP_ENV and not (k.upper().startswith("CLAUDE") and k.upper() not in KEEP_CLAUDE_ENV)
    }


def interpret(returncode: int, stdout: str, stderr: str) -> tuple[Classification, dict]:
    """Convierte la salida JSON de `claude -p` en Classification (o lanza el error adecuado)."""
    try:
        out = json.loads(stdout)
    except json.JSONDecodeError:
        detail = (stderr or stdout).strip()[:300]
        if "login" in detail.lower() or "authenticat" in detail.lower():
            raise FatalClassifierError(LOGIN_HINT)
        raise ClassificationError(f"Claude Code no devolvió JSON (código {returncode}): {detail}")

    text = str(out.get("result") or "")
    low = text.lower()
    if out.get("is_error") or returncode != 0:
        if "authenticat" in low or "oauth" in low or "log in" in low or "/login" in low:
            raise FatalClassifierError(LOGIN_HINT)
        if "limit" in low and ("session" in low or "weekly" in low or "usage" in low or "reset" in low):
            raise FatalClassifierError(f"alcanzaste el límite de uso de tu plan: {text[:200]}")
        if "credit balance" in low:
            raise FatalClassifierError(
                "Claude Code está usando una API key sin saldo en vez de tu plan Max. "
                "Revisa `claude auth status` y quita la API key de su configuración."
            )
        if "does not support this model" in low or "or newer is required" in low:
            raise FatalClassifierError(
                f"tu Claude Code es demasiado antiguo para este modelo: {text[:200]} "
                "Ejecuta `claude update`, o elige otro modelo con [classifier].max_model en config.toml."
            )
        raise ClassificationError(f"error de Claude Code: {text[:200] or out.get('subtype')}")

    data = out.get("structured_output")
    if data is None:  # algunas versiones devuelven el JSON solo como texto
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ClassificationError("Claude Code no devolvió la salida estructurada") from exc
    try:
        parsed = _Output.model_validate(data)
    except ValidationError as exc:
        raise ClassificationError(f"JSON inválido: {exc}") from exc

    usage = out.get("usage") or {}
    stats = {
        "input": int(usage.get("input_tokens") or 0),
        "output": int(usage.get("output_tokens") or 0),
        "cache_read": int(usage.get("cache_read_input_tokens") or 0),
        "cache_write": int(usage.get("cache_creation_input_tokens") or 0),
        "equiv_cost_usd": float(out.get("total_cost_usd") or 0.0),
    }
    return (
        Classification(
            category=parsed.categoria,
            confidence=min(1.0, max(0.0, parsed.confianza)),
            reasons=parsed.razones[:3],
            phishing_indicators=parsed.indicadores_phishing,
        ),
        stats,
    )


class ClaudeCodeClassifier:
    """Clasifica con `claude -p` usando la sesión de tu plan (Max/Pro) en este PC."""

    backend = "max"
    max_parallel = MAX_PARALLEL

    def __init__(self, settings: ClassifierSettings, exe: str = "", runner=subprocess.run):
        self.settings = settings
        self.exe = find_claude(exe) if runner is subprocess.run else (exe or "claude.exe")
        self._run = runner
        self.usage = {"input": 0, "output": 0, "cache_read": 0, "cache_write": 0, "equiv_cost_usd": 0.0,
                      "calls": 0, "backend": "max"}
        self._lock = threading.Lock()
        # Carpeta vacía como directorio de trabajo: ningún CLAUDE.md ni configuración de proyecto.
        self.workdir = tempfile.mkdtemp(prefix="mailsweeper-cc-")
        self.system_prompt_file = os.path.join(self.workdir, "system_prompt.txt")
        Path(self.system_prompt_file).write_text(SYSTEM_PROMPT, encoding="utf-8")
        self._schema = json.dumps(OUTPUT_SCHEMA)

    def close(self) -> None:
        shutil.rmtree(self.workdir, ignore_errors=True)

    def command(self) -> list[str]:
        return [
            self.exe, "-p",
            "--output-format", "json",
            "--json-schema", self._schema,
            "--system-prompt-file", self.system_prompt_file,
            "--tools", "",
            "--disallowedTools", "mcp__*",
            "--strict-mcp-config",
            "--permission-mode", "dontAsk",
            "--no-session-persistence",
            "--max-turns", "3",
            "--model", self.settings.model,
            "--effort", self.settings.effort,
        ]

    def classify(self, email: ParsedEmail, signals: Signals) -> Classification:
        prompt = render_email(email, signals, self.settings.max_body_chars)
        try:
            proc = self._run(
                self.command(), input=prompt, capture_output=True, text=True, encoding="utf-8",
                errors="replace", env=_child_env(), cwd=self.workdir, timeout=TIMEOUT_SECONDS,
                # Sin ventana de consola por llamada cuando corre desatendido (pythonw / Programador de tareas).
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except FileNotFoundError as exc:
            raise FatalClassifierError(f"No se pudo ejecutar Claude Code ({self.exe}).") from exc
        except subprocess.TimeoutExpired as exc:
            raise ClassificationError(f"Claude Code no respondió en {TIMEOUT_SECONDS} s") from exc

        classification, stats = interpret(proc.returncode, proc.stdout or "", proc.stderr or "")
        with self._lock:
            self.usage["calls"] += 1
            for k in ("input", "output", "cache_read", "cache_write", "equiv_cost_usd"):
                self.usage[k] += stats[k]
        return classification
