"""Informe en consola de lo analizado / hecho."""

from __future__ import annotations

from collections import Counter

from mailsweeper.config import CATEGORIES, parse_action
from mailsweeper.sweeper import Decision, FolderScan

ACTION_LABEL = {"none": "dejar", "trash": "papelera"}


def _short(text: str, n: int = 70) -> str:
    text = " ".join((text or "").split())
    return text if len(text) <= n else text[: n - 1] + "…"


def _line(d: Decision) -> str:
    c = d.classification
    tag = f"[{c.category} {c.confidence:.2f}]" if c else "[?]"
    return f"  {tag:<20} {_short(d.email.from_addr, 34):<34}  {_short(d.email.subject, 60)}"


def render(scans: list[FolderScan], applied: bool, actions: dict[str, str], usage: dict | None = None) -> str:
    decisions = [d for s in scans for d in s.decisions]
    out: list[str] = []
    w = out.append
    if not decisions:
        return "No hay correos nuevos que analizar."

    title = "RESULTADO" if applied else "SIMULACIÓN (no se ha tocado nada)"
    w("=" * 78)
    w(f" MailSweeper - {title}")
    w("=" * 78)

    sources = Counter(d.classification.source for d in decisions if d.classification)
    errors = [d for d in decisions if d.error]
    w(f"Correos analizados: {len(decisions)}  (Claude: {sources['claude']}, reutilizados: {sources['cache']}, "
      f"listas/restaurados: {sources['allowlist'] + sources['blocklist'] + sources['restored']}, "
      f"errores: {len(errors)})")
    w("")

    by_cat = Counter(d.classification.category for d in decisions if d.classification and d.classification.source not in ("allowlist", "restored"))
    w(f"{'Categoría':<14}{'Correos':>8}   Acción configurada")
    for cat in CATEGORIES:
        if by_cat[cat]:
            kind, folder = parse_action(actions.get(cat, "none"))
            act = f"mover a {folder}" if kind == "move" else ACTION_LABEL[kind]
            w(f"{cat:<14}{by_cat[cat]:>8}   {act}")
    if sources["allowlist"] or sources["restored"]:
        w(f"{'(confianza)':<14}{sources['allowlist'] + sources['restored']:>8}   dejar")
    w("")

    phishing = [d for d in decisions if d.classification and d.classification.category == "phishing"]
    if phishing:
        w(f"!! PHISHING DETECTADO ({len(phishing)}) - no abras sus enlaces ni adjuntos")
        for d in phishing:
            w(_line(d))
            for ind in (d.classification.phishing_indicators or d.classification.reasons)[:3]:
                w(f"      - {_short(ind, 90)}")
            if d.note:
                w(f"      > {d.note}")
        w("")

    verb = "Movidos" if applied else "Se moverían"
    to_trash = [d for d in decisions if d.action == "trash" and not d.error]
    if to_trash:
        w(f"{verb} a la papelera ({len(to_trash)}):")
        for d in to_trash:
            w(_line(d) + ("  [ERROR]" if d.status == "error" else ""))
        w("")
    moved = [d for d in decisions if d.action == "move" and not d.error and d.classification.category != "phishing"]
    if moved:
        w(f"{verb} a otras carpetas ({len(moved)}):")
        for d in moved:
            w(_line(d) + f"  -> {d.dest}")
        w("")

    review = [d for d in decisions if d.note.startswith("confianza baja")]
    if review:
        w(f"Para revisar a mano - confianza baja, no se tocan ({len(review)}):")
        for d in review:
            w(_line(d))
            if d.classification.reasons:
                w(f"      - {_short(d.classification.reasons[0], 90)}")
        w("")

    ads = [d for d in decisions if d.classification and d.classification.category in ("publicidad", "newsletter")]
    senders = Counter(d.email.from_addr for d in ads)
    unsub = {d.email.from_addr for d in ads if d.email.list_unsubscribe}
    if senders:
        w("Remitentes de publicidad/newsletters más frecuentes (candidatos a darte de baja o a [lists] block):")
        for addr, n in senders.most_common(10):
            w(f"  {n:>3} x {addr}{'   (tiene enlace de baja)' if addr in unsub else ''}")
        w("")

    if errors:
        w(f"Errores ({len(errors)}) - estos correos no se tocaron y se reintentarán en la próxima ejecución:")
        by_error: dict[str, list[Decision]] = {}
        for d in errors:
            by_error.setdefault(d.error or "", []).append(d)
        for err, items in sorted(by_error.items(), key=lambda kv: -len(kv[1])):
            if len(items) > 3:  # mismo error repetido: una línea con el recuento
                w(f"  {len(items)} correos: {_short(err, 100)}")
            else:
                for d in items:
                    w(f"  {_short(d.email.subject or str(d.email.uid), 50):<50}  {_short(err, 60)}")
        w("")

    if usage and usage.get("backend") == "max" and usage.get("calls"):
        w(f"Uso de tu plan: {usage['calls']} llamadas a Claude Code, sin coste en dinero "
          f"(equivaldría a ~{usage['equiv_cost_usd']:.2f} USD por API).")
    elif usage and usage.get("input"):
        w(f"Tokens: entrada {usage['input']:,}, salida {usage['output']:,}, "
          f"caché leída {usage['cache_read']:,}, caché escrita {usage['cache_write']:,}")
    return "\n".join(out)

