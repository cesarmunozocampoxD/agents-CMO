"""Señales técnicas deterministas (sin IA) que ayudan a detectar phishing y correo masivo.

Se pasan a Claude como pistas y aparecen en el informe; no deciden por sí solas.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field

from mailsweeper.parser import ParsedEmail, domain_of

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly",
    "cutt.ly", "shorturl.at", "rb.gy", "t.ly", "tiny.cc", "s.id", "lnkd.in",
}
DANGEROUS_EXT = {
    ".exe", ".scr", ".bat", ".cmd", ".com", ".pif", ".js", ".jse", ".vbs", ".vbe", ".wsf",
    ".hta", ".msi", ".jar", ".ps1", ".lnk", ".iso", ".img", ".vhd", ".html", ".htm",
    ".shtml", ".docm", ".xlsm", ".pptm", ".one",
}
FREEMAIL = {
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "yahoo.com",
    "icloud.com", "aol.com", "proton.me", "protonmail.com", "gmx.com", "yandex.com", "mail.com",
}
BRAND_WORDS = (
    "banco", "bank", "soporte", "support", "seguridad", "security", "paypal", "netflix",
    "amazon", "apple", "microsoft", "google", "facebook", "instagram", "whatsapp", "sat",
    "hacienda", "dhl", "fedex", "correos", "mercado libre", "mercadolibre", "visa", "mastercard",
)
SECOND_LEVEL = {"com", "co", "org", "net", "gob", "gov", "edu", "ac", "nom"}
DOMAIN_IN_TEXT_RE = re.compile(r"\b((?:[a-z0-9-]+\.)+[a-z]{2,})\b", re.IGNORECASE)
# Texto visible de un enlace que "parece" una URL: "https://banco.com/login", "www.banco.com".
URL_LIKE_TEXT_RE = re.compile(
    r"^(?:https?://)?(?:www\.)?((?:[a-z0-9-]+\.)+(?:com|net|org|mx|es|ar|co|cl|pe|io|me|app|gob|gov|edu|info|biz|us|uk|de|fr|br)(?:\.[a-z]{2})?)(?:[/:?#]\S*)?$",
    re.IGNORECASE,
)
AUTH_BAD = {"fail", "softfail", "permerror"}


@dataclass
class Signals:
    items: list[str] = field(default_factory=list)
    risk: int = 0
    bulk: bool = False
    auth_failed: bool = False

    def add(self, text: str, risk: int = 0) -> None:
        self.items.append(text)
        self.risk += risk


def base_domain(host: str) -> str:
    """Aproxima el dominio registrable: mail.banco.com.mx -> banco.com.mx."""
    labels = [p for p in host.lower().strip(".").split(".") if p]
    if len(labels) >= 3 and labels[-2] in SECOND_LEVEL and len(labels[-1]) == 2:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def same_org(a: str, b: str) -> bool:
    return bool(a) and bool(b) and base_domain(a) == base_domain(b)


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def matches_list(addr: str, entries: list[str]) -> bool:
    addr = addr.lower()
    dom = domain_of(addr)
    for entry in entries:
        if entry.startswith("@"):
            d = entry[1:]
            if dom == d or dom.endswith("." + d):
                return True
        elif addr == entry:
            return True
    return False


def analyze(email: ParsedEmail) -> Signals:
    s = Signals()
    from_dom = email.from_domain

    # Autenticación del remitente
    for mech in ("spf", "dkim", "dmarc"):
        verdict = email.auth.get(mech)
        if verdict in AUTH_BAD:
            s.auth_failed = True
            s.add(f"{mech.upper()}={verdict}: el remitente no pudo verificarse", 3 if mech == "dmarc" else 2)
    if email.auth and all(email.auth.get(m) in (None, "none", "neutral") for m in ("spf", "dkim", "dmarc")):
        s.add("sin autenticación SPF/DKIM/DMARC válida", 1)

    # Remitente
    if not email.from_addr:
        s.add("sin dirección de remitente", 2)
    for reply in [r.strip() for r in email.reply_to.split(",") if r.strip()]:
        if not same_org(domain_of(reply), from_dom):
            s.add(f"Reply-To ({reply}) es de otro dominio que el remitente ({from_dom})", 2)
            break
    name = email.from_name.lower()
    if "@" in name:
        shown = DOMAIN_IN_TEXT_RE.search(name.split("@", 1)[1])
        if shown and not same_org(shown.group(1), from_dom):
            s.add(f"el nombre visible muestra otra dirección ({email.from_name}) que la real ({email.from_addr})", 3)
    if from_dom in FREEMAIL and any(w in name for w in BRAND_WORDS):
        s.add(f"nombre de empresa/servicio ('{email.from_name}') enviado desde correo gratuito ({from_dom})", 2)
    if from_dom.startswith("xn--") or ".xn--" in from_dom:
        s.add(f"dominio del remitente con caracteres camuflados (punycode): {from_dom}", 3)

    # Enlaces
    deceptive = ip_links = puny = short = 0
    for link in email.links:
        host = link.domain
        if not host:
            continue
        shown = URL_LIKE_TEXT_RE.match((link.text or "").strip())
        if shown and not same_org(shown.group(1), host):
            deceptive += 1
            if deceptive == 1:
                s.add(f"enlace engañoso: muestra '{shown.group(1)}' pero lleva a '{host}'", 3)
        if _is_ip(host):
            ip_links += 1
        if host.startswith("xn--") or ".xn--" in host:
            puny += 1
        if host in SHORTENERS:
            short += 1
    if deceptive > 1:
        s.add(f"{deceptive} enlaces engañosos en total", 1)
    if ip_links:
        s.add(f"{ip_links} enlace(s) a direcciones IP en vez de dominios", 3)
    if puny:
        s.add(f"{puny} enlace(s) a dominios punycode (posible suplantación visual)", 2)
    if short:
        s.add(f"{short} enlace(s) acortados (ocultan el destino)", 1)
    link_domains = {base_domain(l.domain) for l in email.links if l.domain}
    if from_dom and link_domains and base_domain(from_dom) not in link_domains and len(link_domains) <= 2:
        s.add(f"los enlaces no apuntan al dominio del remitente ({', '.join(sorted(link_domains))})", 0)

    # Adjuntos
    for fname, _ctype in email.attachments:
        lower = fname.lower()
        ext = "." + lower.rsplit(".", 1)[1] if "." in lower else ""
        if ext in DANGEROUS_EXT:
            s.add(f"adjunto peligroso: {fname}", 4)
        elif re.search(r"\.(pdf|docx?|xlsx?|jpe?g|png)\.[a-z0-9]{2,4}$", lower):
            s.add(f"adjunto con doble extensión: {fname}", 4)

    # Correo masivo
    if email.list_unsubscribe or email.list_id or email.precedence in ("bulk", "list", "junk"):
        s.bulk = True
        s.add("envío masivo (tiene List-Unsubscribe / List-Id / Precedence: bulk)", 0)

    if email.headers_only:
        s.add(f"mensaje grande ({email.size // 1024} KB): solo se analizaron las cabeceras", 0)
    return s
