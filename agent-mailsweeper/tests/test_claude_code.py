import json
import subprocess
from types import SimpleNamespace

import pytest
from helpers import make_email

from mailsweeper.claude_code import LOGIN_HINT, ClaudeCodeClassifier, interpret
from mailsweeper.classifier import ClassificationError, FatalClassifierError, make_classifier
from mailsweeper.config import ClassifierSettings
from mailsweeper.heuristics import analyze
from mailsweeper.parser import parse_email

OK = {"categoria": "phishing", "confianza": 0.9, "razones": ["suplanta al banco"], "indicadores_phishing": ["DMARC fail"]}


def _out(**kw):
    base = {"type": "result", "subtype": "success", "is_error": False, "result": "", "structured_output": OK,
            "total_cost_usd": 0.0123, "usage": {"input_tokens": 1000, "output_tokens": 50,
                                                 "cache_read_input_tokens": 0, "cache_creation_input_tokens": 0}}
    base.update(kw)
    return json.dumps(base)


def test_interpret_success():
    c, stats = interpret(0, _out(), "")
    assert c.category == "phishing" and c.confidence == 0.9
    assert stats["input"] == 1000 and stats["equiv_cost_usd"] == pytest.approx(0.0123)


def test_interpret_structured_output_as_text_fallback():
    c, _ = interpret(0, _out(structured_output=None, result=json.dumps(OK)), "")
    assert c.category == "phishing"


@pytest.mark.parametrize(
    "rc, stdout, fatal_text",
    [
        (1, _out(is_error=True, structured_output=None,
                 result="Failed to authenticate. API Error: 401 OAuth access token has expired."), "/login"),
        (1, _out(is_error=True, structured_output=None,
                 result="You've hit your session limit · resets 3:45pm"), "límite"),
        (1, _out(is_error=True, structured_output=None,
                 result="Credit balance is too low"), "API key"),
        (1, _out(is_error=True, structured_output=None,
                 result="API Error: 400 Claude Code 2.1.183 does not support this model; "
                        "version 2.1.280 or newer is required."), "claude update"),
    ],
)
def test_interpret_fatal_errors(rc, stdout, fatal_text):
    with pytest.raises(FatalClassifierError, match=fatal_text):
        interpret(rc, stdout, "")


def test_interpret_per_email_errors():
    with pytest.raises(ClassificationError):
        interpret(1, _out(is_error=True, structured_output=None, result="Something odd"), "")
    with pytest.raises(ClassificationError):
        interpret(0, "no es json", "")
    with pytest.raises(ClassificationError):
        interpret(0, _out(structured_output={"categoria": "inventada"}), "")


def test_classify_runs_claude_safely(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-test")
    monkeypatch.setenv("ANTHROPIC_BASE_URL", "http://proxy")
    monkeypatch.setenv("CLAUDECODE", "1")
    monkeypatch.setenv("CLAUDE_CODE_SESSION_ID", "host-session")
    monkeypatch.setenv("CLAUDE_CODE_OAUTH_TOKEN", "token-del-usuario")
    seen = {}

    def runner(cmd, **kw):
        seen.update(cmd=cmd, **kw)
        return SimpleNamespace(returncode=0, stdout=_out(), stderr="")

    clf = ClaudeCodeClassifier(ClassifierSettings(model="claude-sonnet-5-5", effort="low"), exe="claude.exe",
                               runner=runner)
    email = parse_email(make_email(subject="Cuenta suspendida", text="Verifica tu cuenta"), 1, "INBOX")
    c = clf.classify(email, analyze(email))
    clf.close()

    cmd = seen["cmd"]
    assert c.category == "phishing"
    assert cmd[cmd.index("--tools") + 1] == ""  # sin herramientas
    assert "--no-session-persistence" in cmd and "--strict-mcp-config" in cmd and "--bare" not in cmd
    assert cmd[cmd.index("--model") + 1] == "claude-sonnet-5-5"
    assert cmd[cmd.index("--permission-mode") + 1] == "dontAsk"
    assert "ANTHROPIC_API_KEY" not in seen["env"] and "ANTHROPIC_BASE_URL" not in seen["env"]
    # Variables internas de una sesión de Claude Code anfitriona: fuera. Token del usuario: se queda.
    assert "CLAUDECODE" not in seen["env"] and "CLAUDE_CODE_SESSION_ID" not in seen["env"]
    assert seen["env"]["CLAUDE_CODE_OAUTH_TOKEN"] == "token-del-usuario"
    assert seen["cwd"] == clf.workdir
    assert "Cuenta suspendida" in seen["input"]  # el correo va por stdin, no en la línea de comandos
    assert clf.usage["calls"] == 1 and clf.usage["equiv_cost_usd"] > 0


def test_classify_timeout_is_per_email_error():
    def runner(cmd, **kw):
        raise subprocess.TimeoutExpired(cmd, 1)

    clf = ClaudeCodeClassifier(ClassifierSettings(), exe="claude.exe", runner=runner)
    email = parse_email(make_email(), 1, "INBOX")
    with pytest.raises(ClassificationError):
        clf.classify(email, analyze(email))
    clf.close()


def test_make_classifier_selects_backend(monkeypatch):
    monkeypatch.setattr("mailsweeper.claude_code.find_claude", lambda explicit="": "claude.exe")
    clf = make_classifier(ClassifierSettings(backend="max", model="claude-opus-5-5", max_model="claude-haiku-5-5"))
    assert clf.backend == "max" and clf.settings.model == "claude-haiku-5-5"
    clf.close()
    assert LOGIN_HINT
