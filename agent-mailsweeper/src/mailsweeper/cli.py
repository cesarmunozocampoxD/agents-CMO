"""Línea de comandos: mailsweeper scan | restore | history | folders."""

from __future__ import annotations

import argparse
import sys

from mailsweeper import report
from mailsweeper.classifier import FatalClassifierError, make_classifier
from mailsweeper.config import ConfigError, load_config
from mailsweeper.mailbox import MailboxError, open_mailbox
from mailsweeper.store import Store
from mailsweeper.sweeper import Sweeper


def _confirm(question: str) -> bool:
    try:
        return input(f"{question} [s/N] ").strip().lower() in ("s", "si", "sí", "y", "yes")
    except EOFError:
        return False


def cmd_apply_reviewed(args, cfg) -> int:
    """scan --apply --from-run N: aplica exactamente lo que se revisó en la simulación N."""
    n = args.from_run
    store = Store(args.db)
    try:
        info = store.run_info(n)
        if not info:
            print(f"Error: no existe la ejecución #{n}.", file=sys.stderr)
            return 2
        if info["applied"]:
            print(f"Error: la ejecución #{n} ya era una ejecución aplicada; indica una simulación.", file=sys.stderr)
            return 2
        with open_mailbox(cfg) as mb:
            sweeper = Sweeper(cfg, mb, None, store)  # type: ignore[arg-type]  # no se clasifica nada
            scans, notes = sweeper.scan_reviewed(n)
            pending = sum(len(s.decisions) for s in scans)
            print(f"Simulación #{n} ({info['started_at']}): {pending} acciones por aplicar, "
                  "sin volver a clasificar ni tocar correos nuevos.")
            if notes:
                print(f"\nNo se aplicarán ({len(notes)}):")
                for note in notes:
                    print(f"  - {note}")
            if not pending:
                print("\nNada que aplicar.")
                return 0
            if not args.yes and not _confirm(f"\n¿Aplicar ahora estas {pending} acciones?"):
                return 0

            run_id = store.start_run(applied=True, folders=[s.folder for s in scans])
            for s in scans:
                sweeper.apply(s)
                sweeper.record(run_id, s)
            store.copy_as_kept(n, run_id)  # lo revisado y sin acción no se vuelve a proponer
            store.finish_run(run_id)

            print()
            print(report.render(scans, applied=True, actions=cfg.actions))
            done = sum(1 for s in scans for d in s.decisions if d.status == "done")
            failed = sum(1 for s in scans for d in s.decisions if d.status == "error")
            print(f"\nHecho: {done} correos movidos{f', {failed} con error' if failed else ''}. "
                  f"Ejecución #{run_id}. Para deshacer: mailsweeper restore --run {run_id}")
            return 1 if failed else 0
    finally:
        store.close()


def cmd_scan(args, cfg) -> int:
    if args.from_run is not None:
        if not args.apply:
            print("Error: --from-run solo se usa junto con --apply.", file=sys.stderr)
            return 2
        return cmd_apply_reviewed(args, cfg)
    if args.since is not None:
        cfg.scan.since_days = args.since
    if args.unread:
        cfg.scan.unread_only = True
    folders = args.folder or cfg.imap.folders
    limit = args.limit or cfg.scan.limit

    store = Store(args.db)
    try:
        classifier = make_classifier(cfg.classifier)
    except FatalClassifierError as exc:
        store.close()
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    mode = "tu plan (Claude Code)" if classifier.backend == "max" else "API key"
    print(f"Clasificando con {mode}, modelo {getattr(classifier.settings, 'model', '?')}.")
    try:
        with open_mailbox(cfg) as mb:
            sweeper = Sweeper(cfg, mb, classifier, store)
            scans = [sweeper.scan_folder(f, limit, reclassify=args.reclassify) for f in folders]
            print()
            print(report.render(scans, applied=False, actions=cfg.actions, usage=classifier.usage))
            if sweeper.fatal_error:
                print(f"\n!! Clasificación detenida: {sweeper.fatal_error}", file=sys.stderr)

            pending = sum(1 for s in scans for d in s.decisions if d.action != "none" and not d.error)
            do_apply = args.apply and pending > 0
            if do_apply and not args.yes:
                do_apply = _confirm(f"\n¿Aplicar ahora estas {pending} acciones?")

            run_id = store.start_run(applied=do_apply, folders=folders)
            if do_apply:
                for s in scans:
                    sweeper.apply(s)
            for s in scans:
                sweeper.record(run_id, s)
            store.finish_run(run_id)

            if do_apply:
                done = sum(1 for s in scans for d in s.decisions if d.status == "done")
                failed = sum(1 for s in scans for d in s.decisions if d.status == "error" and d.action != "none")
                print(f"\nHecho: {done} correos movidos{f', {failed} con error' if failed else ''}. "
                      f"Ejecución #{run_id}. Para deshacer: mailsweeper restore --run {run_id}")
            elif pending:
                print(f"\nSimulación guardada como ejecución #{run_id}. "
                      f"Para aplicar exactamente esto: mailsweeper scan --apply --from-run {run_id}")
    finally:
        classifier.close()
        store.close()
    return 2 if sweeper.fatal_error else 0


def cmd_restore(args, cfg) -> int:
    store = Store(args.db)
    try:
        run_id = args.run or store.last_applied_run()
        if not run_id:
            print("No hay ejecuciones aplicadas que deshacer.")
            return 0
        n = len(store.run_messages(run_id, status="done"))
        if not n:
            print(f"La ejecución #{run_id} no tiene correos movidos pendientes de restaurar.")
            return 0
        if not args.yes and not _confirm(f"¿Devolver {n} correos de la ejecución #{run_id} a su carpeta original?"):
            return 0
        with open_mailbox(cfg) as mb:
            restored, problems = Sweeper(cfg, mb, None, store).restore(run_id)  # type: ignore[arg-type]
        print(f"Restaurados: {restored} de {n}.")
        for p in problems:
            print(f"  - {p}")
    finally:
        store.close()
    return 0


def cmd_history(args, cfg) -> int:
    store = Store(args.db)
    try:
        if args.run:
            for r in store.run_messages(args.run):
                tag = f"{r['category'] or '?'} {r['confidence'] or 0:.2f}"
                print(f"{r['status']:<9} {tag:<18} {(r['action'] or ''):<28} {(r['from_addr'] or '')[:30]:<30} {(r['subject'] or '')[:50]}")
            return 0
        print(f"{'#':>4}  {'fecha':<19}  {'modo':<10} {'correos':>7} {'movidos':>7} {'phishing':>8}")
        for r in store.runs():
            mode = "aplicado" if r["applied"] else "simulación"
            print(f"{r['id']:>4}  {r['started_at']:<19}  {mode:<10} {r['total']:>7} {r['moved'] or 0:>7} {r['phishing'] or 0:>8}")
    finally:
        store.close()
    return 0


def cmd_folders(args, cfg) -> int:
    with open_mailbox(cfg) as mb:
        for name, flags in mb.list_folders():
            print(f"{name:<40} {' '.join(flags)}")
        try:
            print(f"\nPapelera detectada: {mb.trash_folder()}")
        except MailboxError as exc:
            print(f"\n{exc}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="mailsweeper", description="Limpia tu correo: publicidad, spam y phishing.")
    p.add_argument("--config", help="ruta a config.toml (por defecto ./config.toml)")
    p.add_argument("--env", help="ruta al archivo .env (por defecto ./.env)")
    p.add_argument("--db", default="mailsweeper.db", help="historial SQLite (por defecto ./mailsweeper.db)")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="analiza correos nuevos (simulación salvo --apply)")
    s.add_argument("--apply", action="store_true", help="ejecuta las acciones (pide confirmación)")
    s.add_argument("--yes", "-y", action="store_true", help="no pedir confirmación (para tareas programadas)")
    s.add_argument("--limit", type=int, help="máximo de correos por carpeta")
    s.add_argument("--since", type=int, help="solo correos de los últimos N días")
    s.add_argument("--unread", action="store_true", help="solo correos no leídos")
    s.add_argument("--folder", action="append", help="carpeta a revisar (repetible); por defecto las de config")
    s.add_argument("--reclassify", action="store_true", help="ignora clasificaciones previas y vuelve a preguntar a Claude")
    s.add_argument("--from-run", type=int, metavar="N",
                   help="con --apply: aplica solo lo revisado en la simulación N (no clasifica correos nuevos)")
    s.set_defaults(func=cmd_scan)

    r = sub.add_parser("restore", help="deshace los movimientos de una ejecución")
    r.add_argument("--run", type=int, help="número de ejecución (por defecto la última aplicada)")
    r.add_argument("--yes", "-y", action="store_true")
    r.set_defaults(func=cmd_restore)

    h = sub.add_parser("history", help="lista ejecuciones anteriores")
    h.add_argument("--run", type=int, help="muestra el detalle de una ejecución")
    h.set_defaults(func=cmd_history)

    f = sub.add_parser("folders", help="lista las carpetas IMAP y la papelera detectada")
    f.set_defaults(func=cmd_folders)
    return p


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
        except (AttributeError, ValueError):
            pass
    args = build_parser().parse_args(argv)
    try:
        cfg = load_config(args.config, args.env)
        return args.func(args, cfg)
    except ConfigError as exc:
        print(f"Error de configuración: {exc}", file=sys.stderr)
        return 2
    except MailboxError as exc:
        print(f"Error de correo: {exc}", file=sys.stderr)
        return 3
    except KeyboardInterrupt:
        print("\nCancelado.", file=sys.stderr)
        return 130
