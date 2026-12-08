"""Convierte un mensaje RFC 822 en una estructura fácil de analizar."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import getaddresses, parseaddr
from html import unescape
from html.parser import HTMLParser
from urllib.parse import urlsplit

URL_RE = re.compile(r"https?://[^\s<>\"')\]]+", re.IGNORECASE)
AUTH_RE = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)", re.IGNORECASE)


@dataclass
class Link:
    href: str
    text: str
    domain: str


@dataclass
class ParsedEmail:
    uid: int | str
    folder: str
    message_id: str = ""
    from_name: str = ""
    from_addr: str = ""
    reply_to: str = ""
    return_path: str = ""
    to: str = ""
    subject: str = ""
    date: str = ""
    list_unsubscribe: str = ""
    list_id: str = ""
    precedence: str = ""
    auth: dict[str, str] = field(default_factory=dict)  # {'spf': 'pass', 'dkim': 'fail', 'dmarc': 'none'}
    body_text: str = ""
    links: list[Link] = field(default_factory=list)
    attachments: list[tuple[str, str]] = field(default_factory=list)  # (nombre, content-type)
    size: int = 0
    headers_only: bool = False

    @property
    def from_domain(self) -> str:
        return domain_of(self.from_addr)


def clean_text(text: str) -> str:
    """Repara texto con bytes no decodificables (surrogates) que romperían SQLite o la API."""
    return text.encode("utf-8", "surrogateescape").decode("utf-8", "replace")


def domain_of(addr: str) -> str:
    addr = (addr or "").strip().lower()
    return addr.rsplit("@", 1)[1].strip(">") if "@" in addr else ""


def url_domain(url: str) -> str:
    try:
        return (urlsplit(url.strip()).hostname or "").lower()
    except ValueError:
        return ""


class _HTMLToText(HTMLParser):
    BLOCK = {"p", "div", "br", "tr", "li", "h1", "h2", "h3", "h4", "h5", "h6", "table", "section"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.links: list[Link] = []
        self._skip = 0
        self._href: str | None = None
        self._link_text: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style", "head"):
            self._skip += 1
        elif tag == "a":
            href = dict(attrs).get("href") or ""
            self._href = href.strip()
            self._link_text = []
        elif tag in self.BLOCK:
            self.parts.append("\n")

    def handle_endtag(self, tag):
        if tag in ("script", "style", "head"):
            self._skip = max(0, self._skip - 1)
        elif tag == "a" and self._href is not None:
            if self._href.lower().startswith(("http://", "https://")):
                text = " ".join("".join(self._link_text).split())
                self.links.append(Link(self._href, text[:200], url_domain(self._href)))
            self._href = None
        elif tag in self.BLOCK:
            self.parts.append("\n")

    def handle_data(self, data):
        if self._skip:
            return
        self.parts.append(data)
        if self._href is not None:
            self._link_text.append(data)

    def text(self) -> str:
        raw = "".join(self.parts)
        lines = [" ".join(line.split()) for line in raw.splitlines()]
        return "\n".join(line for line in lines if line)


def html_to_text(html: str) -> tuple[str, list[Link]]:
    p = _HTMLToText()
    try:
        p.feed(html)
        p.close()
    except Exception:
        return unescape(re.sub(r"<[^>]+>", " ", html)), []
    return p.text(), p.links


def _part_text(part: EmailMessage) -> str:
    try:
        return part.get_content()
    except (LookupError, UnicodeError, AssertionError, ValueError):
        payload = part.get_payload(decode=True) or b""
        return payload.decode(part.get_content_charset() or "utf-8", errors="replace")


def _header(msg: EmailMessage, name: str) -> str:
    try:
        value = msg.get(name)
    except Exception:  # cabecera malformada: usar el valor crudo
        value = next((v for k, v in msg.raw_items() if k.lower() == name.lower()), None)
    return clean_text(" ".join(str(value).split())) if value is not None else ""


def parse_auth_results(msg: EmailMessage) -> dict[str, str]:
    """Lee la cabecera Authentication-Results MÁS ALTA (la añade tu servidor; las de abajo
    las puede falsificar el remitente)."""
    result: dict[str, str] = {}
    try:
        values = msg.get_all("Authentication-Results") or []
    except Exception:
        values = [v for k, v in msg.raw_items() if k.lower() == "authentication-results"]
    if values:
        for mech, verdict in AUTH_RE.findall(str(values[0])):
            mech, verdict = mech.lower(), verdict.lower()
            # DKIM puede tener varias firmas: basta con que una pase.
            if mech not in result or verdict == "pass":
                result[mech] = verdict
    if "spf" not in result:
        received_spf = _header(msg, "Received-SPF")
        if received_spf:
            result["spf"] = received_spf.split()[0].lower()
    return result


def parse_email(raw: bytes, uid: int | str, folder: str, size: int = 0, headers_only: bool = False) -> ParsedEmail:
    msg: EmailMessage = BytesParser(policy=policy.default).parsebytes(raw)  # type: ignore[assignment]

    from_hdr = _header(msg, "From")
    name, addr = parseaddr(from_hdr)
    reply_to = ", ".join(a for _, a in getaddresses([_header(msg, "Reply-To")]) if a)

    pe = ParsedEmail(
        uid=uid,
        folder=folder,
        message_id=_header(msg, "Message-ID"),
        from_name=name,
        from_addr=addr.lower(),
        reply_to=reply_to.lower(),
        return_path=_header(msg, "Return-Path").strip("<>").lower(),
        to=_header(msg, "To"),
        subject=_header(msg, "Subject"),
        date=_header(msg, "Date"),
        list_unsubscribe=_header(msg, "List-Unsubscribe"),
        list_id=_header(msg, "List-Id"),
        precedence=_header(msg, "Precedence").lower(),
        auth=parse_auth_results(msg),
        size=size or len(raw),
        headers_only=headers_only,
    )
    if headers_only:
        return pe

    plain: list[str] = []
    html_text: list[str] = []
    links: list[Link] = []
    for part in msg.walk():
        if part.is_multipart():
            continue
        ctype = part.get_content_type()
        disposition = part.get_content_disposition()
        filename = clean_text(part.get_filename() or "") or None
        if disposition == "attachment" or (filename and disposition != "inline"):
            pe.attachments.append((filename or "(sin nombre)", ctype))
            continue
        if ctype == "text/plain":
            plain.append(_part_text(part))
        elif ctype == "text/html":
            text, found = html_to_text(_part_text(part))
            html_text.append(text)
            links.extend(found)
        elif filename:
            pe.attachments.append((filename, ctype))

    body = "\n".join(plain).strip() or "\n".join(html_text).strip()
    pe.body_text = clean_text(body)
    if not links:  # correos solo-texto: extraer URLs sueltas
        links = [Link(u, "", url_domain(u)) for u in URL_RE.findall(body)]
    # Deduplicar conservando orden.
    seen: set[tuple[str, str]] = set()
    for link in links:
        key = (link.href, link.text)
        if key not in seen:
            seen.add(key)
            pe.links.append(link)
    return pe
