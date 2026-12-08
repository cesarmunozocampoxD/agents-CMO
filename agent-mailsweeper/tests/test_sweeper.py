import threading

import pytest
from helpers import FakeMailbox, make_config, make_email

from mailsweeper.classifier import Classification, ClassificationError, FatalClassifierError
from mailsweeper.report import render
from mailsweeper.store import Store
from mailsweeper.sweeper import Sweeper

EMAILS = {
    1: make_email(from_="Tienda <ofertas@tienda.com>", subject="50% de descuento", message_id="<m1@t>"),
    2: make_email(from_="Banco <alerta@banco-seguro.xyz>", subject="Cuenta suspendida", message_id="<m2@t>"),
    3: make_email(from_="Ana <ana@gmail.com>", subject="Cena el sábado", message_id="<m3@t>"),
    4: make_email(from_="Rara <x@raro.com>", subject="Dudoso", message_id="<m4@t>"),
    5: make_email(from_="Roto <roto@x.com>", subject="Falla API", message_id="<m5@t>"),
}
ANSWERS = {
    "50% de descuento": ("publicidad", 0.95),
    "Cuenta suspendida": ("phishing", 0.97),
    "Cena el sábado": ("personal", 0.99),
    "Dudoso": ("spam", 0.55),
}


class FakeClassifier:
    def __init__(self):
        self.calls = 0
        self.usage = {}
        self.lock = threading.Lock()

    def classify(self, email, signals):
        with self.lock:
            self.calls += 1
        if email.subject == "Falla API":
            raise ClassificationError("error de la API (500)")
        cat, conf = ANSWERS[email.subject]
        return Classification(cat, conf, ["motivo"], ["indicio"] if cat == "phishing" else [])


@pytest.fixture
def env(tmp_path):
    mb = FakeMailbox({"INBOX": EMAILS})
    store = Store(tmp_path / "t.db")
    clf = FakeClassifier()
    sw = Sweeper(make_config(), mb, clf, store, log=lambda *_: None)
    yield mb, store, clf, sw
    store.close()


def _by_subject(scan):
    return {d.email.subject: d for d in scan.decisions}


def test_dry_run_plans_without_touching_mailbox(env):
    mb, store, clf, sw = env
    scan = sw.scan_folder("INBOX", limit=50)
    d = _by_subject(scan)
    assert d["50% de descuento"].action == "trash"
    assert (d["Cuenta suspendida"].action, d["Cuenta suspendida"].dest) == ("move", "MailSweeper/Phishing")
    assert d["Cena el sábado"].action == "none"
    assert d["Dudoso"].action == "none" and "confianza baja" in d["Dudoso"].note
    assert d["Falla API"].error and d["Falla API"].action == "none"
    assert mb.moves == [] and mb.readonly is True

    run = store.start_run(False, ["INBOX"])
    sw.record(run, scan)
    text = render([scan], applied=False, actions=make_config().actions)
    assert "PHISHING" in text and "papelera" in text and "revisar a mano" in text


def test_apply_reuses_cached_classifications_and_moves(env):
    mb, store, clf, sw = env
    sw.record(store.start_run(False, ["INBOX"]), sw.scan_folder("INBOX", 50))
    calls_after_dry_run = clf.calls

    scan = sw.scan_folder("INBOX", 50)
    assert clf.calls == calls_after_dry_run + 1  # solo se reintenta el que falló
    sw.apply(scan)
    run = store.start_run(True, ["INBOX"])
    sw.record(run, scan)

    assert len(mb.folders["Trash"]) == 1
    assert len(mb.folders["MailSweeper/Phishing"]) == 1
    assert set(mb.folders["INBOX"]) == {3, 4, 5}
    statuses = {r["subject"]: r["status"] for r in store.run_messages(run)}
    assert statuses["50% de descuento"] == "done" and statuses["Cena el sábado"] == "kept"
    assert statuses["Falla API"] == "error"

    # Siguiente ejecución: los ya tratados (incluido el dudoso, que se dejó para revisión
    # manual) no se vuelven a analizar; solo se reintenta el que dio error.
    nxt = sw.scan_folder("INBOX", 50)
    assert {d.email.subject for d in nxt.decisions} == {"Falla API"}


def test_restore_returns_mail_and_is_not_touched_again(env):
    mb, store, clf, sw = env
    scan = sw.scan_folder("INBOX", 50)
    sw.apply(scan)
    run = store.start_run(True, ["INBOX"])
    sw.record(run, scan)

    restored, problems = sw.restore(run)
    assert restored == 2 and problems == []
    assert mb.folders["Trash"] == {} and mb.folders["MailSweeper/Phishing"] == {}
    assert len(mb.folders["INBOX"]) == 5

    again = _by_subject(sw.scan_folder("INBOX", 50))
    assert again["50% de descuento"].action == "none"
    assert again["50% de descuento"].classification.source == "restored"


def test_allowlist_blocklist_and_spoofed_allowlist(tmp_path):
    emails = {
        1: make_email(from_="Ana <ana@gmail.com>", subject="Cena el sábado"),
        2: make_email(from_="Spam <a@pesado.com>", subject="x"),
        3: make_email(from_="Banco <alerta@banco.com>", subject="Cuenta suspendida",
                      auth="mx; spf=fail; dkim=fail; dmarc=fail"),
    }
    cfg = make_config()
    cfg.allow = ["ana@gmail.com", "@banco.com"]
    cfg.block = ["@pesado.com"]
    clf = FakeClassifier()
    store = Store(tmp_path / "t.db")
    sw = Sweeper(cfg, FakeMailbox({"INBOX": emails}), clf, store, log=lambda *_: None)
    d = _by_subject(sw.scan_folder("INBOX", 50))
    store.close()

    assert d["Cena el sábado"].classification.source == "allowlist" and d["Cena el sábado"].action == "none"
    assert d["x"].classification.source == "blocklist" and d["x"].action == "trash"
    # En lista de confianza pero falla DMARC: se analiza igualmente y se detecta.
    assert d["Cuenta suspendida"].classification.category == "phishing"
    assert clf.calls == 1


def test_fatal_error_stops_calls_but_keeps_finished_work(env):
    mb, store, clf, sw = env
    sw.cfg.classifier.workers = 1  # orden determinista
    original = clf.classify
    calls = []

    def flaky(email, signals):
        calls.append(email.subject)
        if len(calls) > 2:
            raise FatalClassifierError("sin saldo")
        return original(email, signals)

    clf.classify = flaky
    scan = sw.scan_folder("INBOX", 50)
    assert sw.fatal_error == "sin saldo"
    assert len(calls) == 3  # tras el error fatal no se envían más peticiones
    # Llamadas: 'Falla API' (error normal), 'Dudoso' (ok), la 3.ª fatal; las 2 restantes no se envían.
    done = [d for d in scan.decisions if d.classification]
    stopped = [d for d in scan.decisions if d.error and "sin saldo" in d.error]
    assert [d.email.subject for d in done] == ["Dudoso"]
    assert len(stopped) == 3

    # Se puede guardar y aplicar lo clasificado; lo fallido se reintenta después.
    sw.apply(scan)
    run = store.start_run(True, ["INBOX"])
    sw.record(run, scan)
    nxt = sw.scan_folder("INBOX", 50)  # fatal_error sigue activo: no llama a Claude
    assert len(calls) == 3 and all(d.error for d in nxt.decisions)


def _simulate(sw, store):
    scan = sw.scan_folder("INBOX", 50)
    run = store.start_run(False, ["INBOX"])
    sw.record(run, scan)
    return run


def test_apply_reviewed_applies_only_what_was_simulated(env):
    mb, store, clf, sw = env
    sim = _simulate(sw, store)
    calls = clf.calls
    # Llega un correo nuevo entre la simulación y la aplicación.
    mb.folders["INBOX"][6] = make_email(from_="Otra <promo@otra.com>", subject="50% de descuento", message_id="<m6@t>")

    scans, notes = sw.scan_reviewed(sim)
    assert notes == [] and clf.calls == calls  # no se llama a Claude
    assert {d.email.message_id for s in scans for d in s.decisions} == {"<m1@t>", "<m2@t>"}

    run = store.start_run(True, ["INBOX"])
    for s in scans:
        sw.apply(s)
        sw.record(run, s)
    assert store.copy_as_kept(sim, run) == 2  # 'Cena el sábado' y 'Dudoso'
    assert len(mb.folders["Trash"]) == 1 and len(mb.folders["MailSweeper/Phishing"]) == 1
    assert 6 in mb.folders["INBOX"]  # el nuevo no se tocó

    # Siguiente ejecución: lo revisado no vuelve; el nuevo y el que falló sí.
    nxt = sw.scan_folder("INBOX", 50)
    assert {d.email.message_id for d in nxt.decisions} == {"<m5@t>", "<m6@t>"}


def test_apply_reviewed_skips_what_changed_since_simulation(env):
    mb, store, clf, sw = env
    sim = _simulate(sw, store)
    del mb.folders["INBOX"][1]  # lo moviste tú a otra carpeta
    sw.cfg.actions["phishing"] = "none"  # cambiaste la configuración

    scans, notes = sw.scan_reviewed(sim)
    assert [d for s in scans for d in s.decisions] == []
    assert any("ya no está" in n for n in notes) and any("configuración cambió" in n for n in notes)


def test_cli_from_run(env, monkeypatch, capsys):
    import contextlib

    from mailsweeper import cli

    mb, store, clf, sw = env
    sim = _simulate(sw, store)
    db = store.db.execute("PRAGMA database_list").fetchone()["file"]
    monkeypatch.setattr(cli, "open_mailbox", lambda cfg: contextlib.nullcontext(mb))
    parse = cli.build_parser().parse_args

    assert cli.cmd_scan(parse(["--db", db, "scan", "--from-run", str(sim)]), sw.cfg) == 2  # falta --apply
    assert cli.cmd_scan(parse(["--db", db, "scan", "--apply", "--from-run", "999"]), sw.cfg) == 2
    assert cli.cmd_scan(parse(["--db", db, "scan", "--apply", "--yes", "--from-run", str(sim)]), sw.cfg) == 0
    assert "Hecho: 2 correos movidos" in capsys.readouterr().out
    applied = store.last_applied_run()
    # Una ejecución aplicada no se puede volver a usar como simulación.
    assert cli.cmd_scan(parse(["--db", db, "scan", "--apply", "--from-run", str(applied)]), sw.cfg) == 2
