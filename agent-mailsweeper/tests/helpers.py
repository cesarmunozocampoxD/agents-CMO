from __future__ import annotations

from email.message import EmailMessage

from mailsweeper.config import DEFAULT_ACTIONS, ClassifierSettings, Config, ImapSettings, ScanSettings
from mailsweeper.mailbox import RawMessage


def make_email(
    from_="Tienda <ofertas@tienda.com>",
    subject="Rebajas",
    text="Hola",
    html=None,
    auth="mx.example.com; spf=pass smtp.mailfrom=tienda.com; dkim=pass header.d=tienda.com; dmarc=pass",
    extra_headers=None,
    attachments=(),
    message_id=None,
) -> bytes:
    m = EmailMessage()
    m["From"] = from_
    m["To"] = "yo@ejemplo.com"
    m["Subject"] = subject
    m["Date"] = "Mon, 07 Dec 2026 10:00:00 +0000"
    m["Message-ID"] = message_id or f"<{abs(hash((from_, subject)))}@test>"
    if auth:
        m["Authentication-Results"] = auth
    for k, v in (extra_headers or {}).items():
        m[k] = v
    m.set_content(text)
    if html:
        m.add_alternative(html, subtype="html")
    for name, data in attachments:
        m.add_attachment(data, maintype="application", subtype="octet-stream", filename=name)
    return m.as_bytes()


def make_config(**actions) -> Config:
    acts = dict(DEFAULT_ACTIONS)
    acts.update(actions)
    return Config(
        imap=ImapSettings(host="h", port=993, user="u", password="p"),
        scan=ScanSettings(limit=50, since_days=30),
        classifier=ClassifierSettings(workers=2, min_confidence=0.8),
        actions=acts,
        allow=[],
        block=[],
    )


class FakeMailbox:
    """Simula un servidor IMAP en memoria."""

    def __init__(self, folders: dict[str, dict[int, bytes]], trash="Trash"):
        self.folders = {k: dict(v) for k, v in folders.items()}
        self.folders.setdefault(trash, {})
        self.trash = trash
        self.selected = None
        self.readonly = None
        self.uidvalidity = 1
        self.next_uid = 1000
        self.moves: list[tuple[str, list[int], str]] = []

    def select(self, folder, readonly):
        self.selected, self.readonly = folder, readonly
        self.folders.setdefault(folder, {})
        return self.uidvalidity

    def search(self, since_days, unread_only, skip_flagged):
        return sorted(self.folders[self.selected], reverse=True)

    def fetch(self, uids):
        return [RawMessage(u, self.folders[self.selected][u], (), len(self.folders[self.selected][u]), False)
                for u in uids if u in self.folders[self.selected]]

    def trash_folder(self):
        return self.trash

    def ensure_folder(self, name):
        self.folders.setdefault(name, {})
        return name

    def move(self, uids, dest):
        assert self.readonly is False, "move() en carpeta abierta en solo lectura"
        self.moves.append((self.selected, list(uids), dest))
        for u in uids:
            raw = self.folders[self.selected].pop(u)
            self.next_uid += 1
            self.folders[dest][self.next_uid] = raw

    def find_by_message_id(self, message_id):
        return [u for u, raw in self.folders[self.selected].items() if message_id.encode() in raw]
