"""Orquestación: buscar -> analizar -> clasificar -> decidir -> (opcional) aplicar."""

from __future__ import annotations

import json
import threading
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Callable, Protocol

from mailsweeper.classifier import Classification, ClassificationError, FatalClassifierError
from mailsweeper.config import Config, parse_action
from mailsweeper.heuristics import Signals, analyze, matches_list
from mailsweeper.mailbox import PartialMoveError
from mailsweeper.parser import ParsedEmail, parse_email
from mailsweeper.store import Record, Store


class _Skipped(Exception):
    """El correo no se envió a Claude porque la clasificación ya se había detenido."""


class Classifier(Protocol):
    def classify(self, email: ParsedEmail, signals: Signals) -> Classification: ...


@dataclass
class Decision:
    email: ParsedEmail
    signals: Signals
    classification: Classification | None
    action: str = "none"  # none | trash | move
    dest: str | None = None  # carpeta destino tal como está en la config (None para trash/none)
    note: str = ""  # por qué se decidió así (p. ej. "confianza baja")
    error: str | None = None
    status: str = "planned"
    server_dest: str | None = None  # nombre real de la carpeta destino en el servidor


@dataclass
class FolderScan:
    folder: str
    uidvalidity: int
    decisions: list[Decision] = field(default_factory=list)


def decide(email: ParsedEmail, signals: Signals, cls: Classification | None, cfg: Config) -> tuple[str, str | None, str]:
    if cls is None:
        return "none", None, "sin clasificar"
    if cls.source == "allowlist":
        return "none", None, "lista de confianza"
    if cls.source == "restored":
        return "none", None, "lo restauraste tú en una ejecución anterior"
    action, folder = parse_action(cfg.actions[cls.category])
    if action != "none" and cls.source != "blocklist" and cls.confidence < cfg.classifier.min_confidence:
        return "none", None, f"confianza baja ({cls.confidence:.2f}): revisar a mano"
    return action, folder, ""


class Sweeper:
    def __init__(self, cfg: Config, mailbox, classifier: Classifier, store: Store,
                 log: Callable[[str], None] = print):
        self.cfg = cfg
        self.mb = mailbox
        self.classifier = classifier
        self.store = store
        self.log = log
        # Error que impide seguir llamando a Claude (sin saldo, credenciales...). Lo ya
        # clasificado se conserva; el resto queda como error y se reintenta otro día.
        self.fatal_error: str | None = None
        self._stop = threading.Event()
        self._fatal_lock = threading.Lock()

    # -- análisis -------------------------------------------------------------------
    def scan_folder(self, folder: str, limit: int, reclassify: bool = False) -> FolderScan:
        scan_cfg = self.cfg.scan
        uidvalidity = self.mb.select(folder, readonly=True)  # solo lectura durante el análisis
        uids = self.mb.search(scan_cfg.since_days, scan_cfg.unread_only, scan_cfg.skip_flagged)
        handled = self.store.handled_uids(folder, uidvalidity)
        pending = [u for u in uids if u not in handled][:limit]
        result = FolderScan(folder, uidvalidity)
        if not pending:
            self.log(f"[{folder}] nada nuevo que revisar.")
            return result
        self.log(f"[{folder}] descargando {len(pending)} correos...")

        to_classify: list[Decision] = []
        restored_ids = self.store.restored_message_ids()
        for raw in self.mb.fetch(pending):
            try:
                email = parse_email(raw.raw, raw.uid, folder, raw.size, raw.headers_only)
            except Exception as exc:  # un correo corrupto no debe parar todo
                email = ParsedEmail(uid=raw.uid, folder=folder, size=raw.size)
                result.decisions.append(Decision(email, Signals(), None, error=f"no se pudo leer: {exc}"))
                continue
            signals = analyze(email)
            d = Decision(email, signals, None)
            result.decisions.append(d)

            if email.message_id and email.message_id in restored_ids:
                # El usuario ya deshizo una acción sobre este correo: no volver a tocarlo.
                d.classification = Classification("otro", 1.0, ["restaurado por el usuario"], source="restored")
            elif matches_list(email.from_addr, self.cfg.block):
                d.classification = Classification("spam", 1.0, ["remitente en la lista de bloqueo"], source="blocklist")
            elif matches_list(email.from_addr, self.cfg.allow):
                if signals.auth_failed:
                    signals.add("remitente en lista de confianza pero FALLA la autenticación (posible suplantación)", 3)
                    to_classify.append(d)
                else:
                    d.classification = Classification("otro", 1.0, ["remitente en la lista de confianza"], source="allowlist")
            elif not reclassify and (cached := self.store.cached_classification(folder, uidvalidity, raw.uid)):
                d.classification = cached
            else:
                to_classify.append(d)

        if to_classify:
            self.log(f"[{folder}] clasificando {len(to_classify)} correos con Claude...")
            self._classify_all(to_classify)

        for d in result.decisions:
            if d.error is None:
                d.action, d.dest, d.note = decide(d.email, d.signals, d.classification, self.cfg)
        return result

    def _classify_one(self, d: Decision) -> Classification:
        # Freno compartido entre hilos: tras un error fatal no se envía ninguna petición más.
        if self._stop.is_set():
            raise _Skipped()
        try:
            return self.classifier.classify(d.email, d.signals)
        except FatalClassifierError as exc:
            with self._fatal_lock:
                if self.fatal_error is None:
                    self.fatal_error = str(exc)
            self._stop.set()
            raise

    def _classify_all(self, decisions: list[Decision]) -> None:
        if self._stop.is_set():
            for d in decisions:
                d.error = f"no clasificado: {self.fatal_error}"
            return
        workers = max(1, min(self.cfg.classifier.workers,
                             getattr(self.classifier, "max_parallel", self.cfg.classifier.workers)))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {pool.submit(self._classify_one, d): d for d in decisions}
            for fut in as_completed(futures):
                d = futures[fut]
                try:
                    d.classification = fut.result()
                except (_Skipped, FatalClassifierError):
                    d.error = f"no clasificado: {self.fatal_error}"
                except ClassificationError as exc:
                    d.error = str(exc)
                except Exception as exc:  # error inesperado en un correo concreto
                    d.error = f"error inesperado: {exc!r}"

    def scan_reviewed(self, run_id: int) -> tuple[list[FolderScan], list[str]]:
        """Prepara la aplicación de una simulación ya revisada (`scan --apply --from-run N`).

        Solo incluye los correos a los que esa simulación les asignó una acción, con la misma
        clasificación. No llama a Claude y no toca los correos que llegaron después. Devuelve
        también avisos sobre los que ya no se pueden aplicar: ya no están en la carpeta, los
        restauraste, ahora están en la lista de confianza o la configuración cambió.
        """
        rows = [r for r in self.store.run_messages(run_id, status="planned")
                if r["action"] and r["action"] != "none" and not r["error"]]
        by_folder: dict[str, list] = defaultdict(list)
        for r in rows:
            by_folder[r["folder"]].append(r)

        restored_ids = self.store.restored_message_ids()
        scans: list[FolderScan] = []
        notes: list[str] = []
        for folder, items in by_folder.items():
            result = FolderScan(folder, self.mb.select(folder, readonly=True))
            scans.append(result)
            wanted: dict = {}  # uid actual -> fila de la simulación
            for r in items:
                label = f"{r['from_addr']} - {r['subject']!r}"
                if not r["message_id"]:
                    notes.append(f"sin Message-ID, no se puede localizar: {label}")
                elif r["message_id"] in restored_ids:
                    notes.append(f"lo restauraste después de la simulación: {label}")
                elif not (uids := self.mb.find_by_message_id(r["message_id"])):
                    notes.append(f"ya no está en {folder}: {label}")
                else:
                    wanted.update({u: r for u in uids})

            for raw in self.mb.fetch(list(wanted)) if wanted else []:
                r = wanted[raw.uid]
                label = f"{r['from_addr']} - {r['subject']!r}"
                try:
                    email = parse_email(raw.raw, raw.uid, folder, raw.size, raw.headers_only)
                except Exception as exc:
                    notes.append(f"no se pudo leer ({exc}): {label}")
                    continue
                if email.message_id != r["message_id"]:
                    notes.append(f"el correo encontrado no coincide: {label}")
                    continue
                if matches_list(email.from_addr, self.cfg.allow):
                    notes.append(f"ahora está en la lista de confianza: {label}")
                    continue
                signals = analyze(email)
                cls = Classification(
                    category=r["category"], confidence=r["confidence"],
                    reasons=json.loads(r["reasons"] or "[]"),
                    phishing_indicators=json.loads(r["phishing_indicators"] or "[]"),
                    source="blocklist" if r["source"] == "blocklist" else "cache",
                )
                d = Decision(email, signals, cls)
                d.action, d.dest, d.note = decide(email, signals, cls, self.cfg)
                now = d.action if d.action != "move" else f"move:{d.dest}"
                if now != r["action"]:
                    notes.append(f"la configuración cambió ({r['action']} -> {now}), no se toca: {label}")
                    continue
                result.decisions.append(d)
        return scans, notes

    # -- aplicación -----------------------------------------------------------------
    def apply(self, scan: FolderScan) -> None:
        """Ejecuta las acciones de una carpeta ya analizada."""
        uidvalidity = self.mb.select(scan.folder, readonly=False)
        if uidvalidity != scan.uidvalidity:
            for d in scan.decisions:
                d.status, d.error = "error", "la carpeta cambió (UIDVALIDITY) entre análisis y aplicación"
            return

        groups: dict[str, list[Decision]] = defaultdict(list)
        for d in scan.decisions:
            if d.error:
                d.status = "error"
            elif d.action == "none":
                d.status = "kept"
            else:
                groups["\x00trash" if d.action == "trash" else d.dest or ""].append(d)

        for key, items in groups.items():
            try:
                server_dest = self.mb.trash_folder() if key == "\x00trash" else self.mb.ensure_folder(key)
                self.mb.move([d.email.uid for d in items], server_dest)
                for d in items:
                    d.status, d.server_dest = "done", server_dest
            except PartialMoveError as exc:
                for d in items:
                    if d.email.uid in exc.failed:
                        d.status, d.error = "error", f"no se pudo mover: {exc}"
                    else:
                        d.status, d.server_dest = "done", server_dest
            except Exception as exc:
                for d in items:
                    d.status, d.error = "error", f"no se pudo mover: {exc}"

    # -- historial ------------------------------------------------------------------
    def record(self, run_id: int, scan: FolderScan) -> None:
        for d in scan.decisions:
            e = d.email
            self.store.add(
                run_id,
                Record(
                    folder=scan.folder, uidvalidity=scan.uidvalidity, uid=e.uid, message_id=e.message_id,
                    from_addr=e.from_addr, subject=e.subject, date=e.date, classification=d.classification,
                    signals=d.signals.items, unsubscribe=e.list_unsubscribe,
                    action=d.action if d.action != "move" else f"move:{d.dest}",
                    dest_folder=d.server_dest, status=d.status, error=d.error,
                ),
            )

    # -- deshacer -------------------------------------------------------------------
    def restore(self, run_id: int) -> tuple[int, list[str]]:
        rows = self.store.run_messages(run_id, status="done")
        by_dest: dict[str, list] = defaultdict(list)
        for r in rows:
            by_dest[r["dest_folder"]].append(r)
        restored, problems = 0, []
        for dest, items in by_dest.items():
            self.mb.select(dest, readonly=False)
            for r in items:
                if not r["message_id"]:
                    problems.append(f"sin Message-ID, no se puede localizar: {r['subject']!r}")
                    continue
                uids = self.mb.find_by_message_id(r["message_id"])
                if not uids:
                    problems.append(f"no está en {dest} (¿papelera vaciada?): {r['subject']!r}")
                    continue
                self.mb.move(uids, r["folder"])
                self.store.set_status(r["id"], "restored")
                restored += 1
        return restored, problems
