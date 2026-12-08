"""Conector de Outlook probado contra un modelo de objetos COM simulado."""

from __future__ import annotations

from datetime import datetime, timedelta

import pytest
from helpers import make_config

from mailsweeper.classifier import Classification
from mailsweeper.config import ImapSettings
from mailsweeper.heuristics import analyze
from mailsweeper.mailbox import MailboxError
from mailsweeper.outlook import (
    OL_FLAG_MARKED,
    PR_INTERNET_MESSAGE_ID,
    PR_TRANSPORT_HEADERS,
    OutlookMailbox,
    strip_mime_headers,
)
from mailsweeper.parser import parse_email
from mailsweeper.store import Store as HistoryStore
from mailsweeper.sweeper import Sweeper


# -- modelo COM simulado ------------------------------------------------------------
class Coll:
    def __init__(self, items=None):
        self.items = list(items or [])

    @property
    def Count(self):
        return len(self.items)

    def Item(self, i):  # COM es 1-based
        return self.items[i - 1]


class Attachment:
    def __init__(self, name):
        self.FileName = name


class PropertyAccessor:
    def __init__(self, props):
        self.props = props

    def GetProperty(self, name):
        if name not in self.props:
            raise Exception("property not found")
        return self.props[name]


class Items:
    def __init__(self, folder):
        self.folder = folder
        self._sorted: list = []
        self._pos = 0

    def Sort(self, key, descending):
        self._sorted = sorted(self.folder.mail, key=lambda m: m.ReceivedTime, reverse=descending)

    def GetFirst(self):
        self._pos = 0
        return self.GetNext()

    def GetNext(self):
        if self._pos >= len(self._sorted):
            return None
        self._pos += 1
        return self._sorted[self._pos - 1]

    def Restrict(self, filt):
        assert PR_INTERNET_MESSAGE_ID in filt
        mid = filt.split("= '", 1)[1].rstrip("'").replace("''", "'")
        return Coll([m for m in self.folder.mail if m.message_id == mid])


class Folder:
    def __init__(self, name, parent=None, store_name="yo@outlook.com"):
        self.Name = name
        self.parent = parent
        self.store_name = store_name
        self.mail: list[Mail] = []
        self.Folders = FolderColl(self)
        self.EntryID = f"F-{name}"

    @property
    def FolderPath(self):
        if self.parent is None:
            return f"\\\\{self.store_name}"
        escaped = self.Name.replace("%", "%25").replace("/", "%2F").replace("\\", "%5C")
        return f"{self.parent.FolderPath}\\{escaped}"

    @property
    def Items(self):
        return Items(self)


class FolderColl(Coll):
    def __init__(self, owner):
        super().__init__()
        self.owner = owner

    def Add(self, name):
        f = Folder(name, self.owner, self.owner.store_name)
        self.items.append(f)
        return f


class Mail:
    Class = 43
    _n = 0

    def __init__(self, ns, subject, sender, received, headers=None, body="hola", html="", attachments=(),
                 unread=True, flagged=False, message_id=None):
        Mail._n += 1
        self.ns = ns
        self.EntryID = f"EID{Mail._n:04d}AB"
        self.Subject = subject
        self.SenderName, self.SenderEmailAddress = sender
        self.SenderEmailType = "SMTP"
        self.To = "yo@outlook.com"
        self.ReceivedTime = received
        self.Body, self.HTMLBody = body, html
        self.Size = 1234
        self.UnRead = unread
        self.FlagStatus = OL_FLAG_MARKED if flagged else 0
        self.Attachments = Coll([Attachment(a) for a in attachments])
        self.message_id = message_id or f"<m{Mail._n}@test>"
        props = {PR_INTERNET_MESSAGE_ID: self.message_id}
        if headers is not None:
            props[PR_TRANSPORT_HEADERS] = headers
        self.PropertyAccessor = PropertyAccessor(props)
        self.folder = None

    def Move(self, target):
        self.folder.mail.remove(self)
        target.mail.append(self)
        self.folder = target
        # En Exchange/Outlook.com el EntryID cambia al mover.
        self.ns.ids.pop(self.EntryID)
        self.EntryID += "-mv"
        self.ns.ids[self.EntryID] = self
        return self


class OutlookStore:
    def __init__(self, ns, name="yo@outlook.com"):
        self.DisplayName = name
        self.StoreID = "S1"
        self.root = Folder(name, store_name=name)
        self.inbox = self.root.Folders.Add("Bandeja de entrada")
        self.deleted = self.root.Folders.Add("Elementos eliminados")
        self.junk = self.root.Folders.Add("Correo no deseado")

    def GetRootFolder(self):
        return self.root

    def GetDefaultFolder(self, kind):
        return {6: self.inbox, 3: self.deleted, 23: self.junk}[kind]


class Namespace:
    def __init__(self):
        self.ids: dict[str, Mail] = {}
        self.DefaultStore = OutlookStore(self)
        self.Stores = Coll([self.DefaultStore])
        self.Folders = Coll([self.DefaultStore.root])

    def add(self, folder, mail):
        folder.mail.append(mail)
        mail.folder = folder
        self.ids[mail.EntryID] = mail
        return mail

    def GetItemFromID(self, eid, store_id=None):
        if eid not in self.ids:
            raise Exception("not found")
        return self.ids[eid]


PHISH_HEADERS = (
    "Received: from mx.raro.xyz\r\n"
    "Authentication-Results: spf=fail smtp.mailfrom=raro.xyz; dkim=none; dmarc=fail header.from=banco.com\r\n"
    "From: \"Banco\" <alertas@banco.com>\r\n"
    "Subject: =?utf-8?q?Verificaci=C3=B3n_urgente?=\r\n"
    "Message-ID: <phish@raro.xyz>\r\n"
    "MIME-Version: 1.0\r\n"
    "Content-Type: multipart/alternative;\r\n\tboundary=\"XYZ\"\r\n"
    "\r\n"
)


@pytest.fixture
def ns():
    n = Namespace()
    now = datetime.now()
    inbox = n.DefaultStore.inbox
    n.add(inbox, Mail(n, "Verificación urgente", ("Banco", "alertas@banco.com"), now - timedelta(hours=1),
                      headers=PHISH_HEADERS, html='<a href="http://1.2.3.4/login">https://banco.com</a>',
                      attachments=["factura.pdf.exe"], message_id="<phish@raro.xyz>"))
    n.add(inbox, Mail(n, "Ofertas", ("Tienda", "promo@tienda.com"), now - timedelta(days=2), headers=None))
    n.add(inbox, Mail(n, "Importante", ("Jefa", "jefa@empresa.com"), now - timedelta(days=1), flagged=True))
    n.add(inbox, Mail(n, "Viejo", ("X", "x@x.com"), now - timedelta(days=90)))
    return n


def _mb(ns):
    return OutlookMailbox(ImapSettings(host="", port=0, user="", password=""), namespace=ns)


def test_strip_mime_headers_keeps_transport_headers():
    out = strip_mime_headers(PHISH_HEADERS)
    assert "Authentication-Results" in out and "From:" in out
    assert "Content-Type" not in out and "boundary" not in out and "MIME-Version" not in out


def test_search_sorts_filters_and_stops_at_cutoff(ns):
    with _mb(ns) as mb:
        mb.select("INBOX", readonly=True)
        uids = mb.search(since_days=30, unread_only=False, skip_flagged=True)
    subjects = [ns.ids[u].Subject for u in uids]
    assert subjects == ["Verificación urgente", "Ofertas"]  # sin la destacada ni la antigua


def test_fetch_rebuilds_parseable_message(ns):
    with _mb(ns) as mb:
        mb.select("INBOX", readonly=True)
        uids = mb.search(30, False, False)
        raws = {ns.ids[r.uid].Subject: r for r in mb.fetch(uids)}

    phish = parse_email(raws["Verificación urgente"].raw, "x", "INBOX")
    assert phish.subject == "Verificación urgente"
    assert phish.auth["dmarc"] == "fail" and phish.message_id == "<phish@raro.xyz>"
    assert phish.links and phish.links[0].domain == "1.2.3.4"
    assert ("factura.pdf.exe", "application/octet-stream") in phish.attachments
    signals = " ".join(analyze(phish).items)
    assert "DMARC=fail" in signals and "adjunto" in signals and "IP" in signals

    # Sin cabeceras de transporte: se sintetizan desde las propiedades del elemento.
    ad = parse_email(raws["Ofertas"].raw, "y", "INBOX")
    assert ad.from_addr == "promo@tienda.com" and ad.subject == "Ofertas" and ad.message_id


def test_folders_trash_and_ensure(ns):
    with _mb(ns) as mb:
        assert mb.trash_folder() == "\\\\yo@outlook.com\\Elementos eliminados"
        path = mb.ensure_folder("MailSweeper/Phishing")
        assert path == "\\\\yo@outlook.com\\MailSweeper\\Phishing"
        assert mb.ensure_folder("MailSweeper/Phishing") == path  # idempotente
        flags = dict(mb.list_folders())
        assert flags["\\\\yo@outlook.com\\Elementos eliminados"] == ["\\Trash"]
        with pytest.raises(MailboxError):
            mb.select("NoExiste", readonly=True)
        # Nombres con "/" aparecen escapados en FolderPath y deben resolverse igual.
        odd = ns.DefaultStore.deleted.Folders.Add("15/12/2021-15/01/2022")
        assert "%2F" in odd.FolderPath
        for path, _flags in mb.list_folders():
            mb.select(path, readonly=True)


def test_unknown_account_lists_available(ns):
    mb = OutlookMailbox(ImapSettings(host="", port=0, user="", password=""), account="otra@x.com", namespace=ns)
    with pytest.raises(MailboxError, match="yo@outlook.com"):
        mb.__enter__()


class FakeClassifier:
    usage: dict = {}

    def classify(self, email, signals):
        if "Verificación" in email.subject:
            return Classification("phishing", 0.97, ["suplanta al banco"], ["DMARC fail"])
        return Classification("publicidad", 0.95, ["promo"])


def test_end_to_end_apply_and_restore(ns, tmp_path):
    store = Store_(tmp_path)
    with _mb(ns) as mb:
        sw = Sweeper(make_config(), mb, FakeClassifier(), store, log=lambda *_: None)
        scan = sw.scan_folder("INBOX", 50)
        sw.apply(scan)
        run = store.start_run(True, ["INBOX"])
        sw.record(run, scan)

        st = ns.DefaultStore
        assert [m.Subject for m in st.deleted.mail] == ["Ofertas"]
        phishing = _find(st.root, "MailSweeper", "Phishing")
        assert [m.Subject for m in phishing.mail] == ["Verificación urgente"]
        assert {m.Subject for m in st.inbox.mail} == {"Importante", "Viejo"}

        restored, problems = sw.restore(run)
        assert restored == 2 and problems == []
        assert {m.Subject for m in st.inbox.mail} == {"Importante", "Viejo", "Ofertas", "Verificación urgente"}

        # Lo restaurado no se vuelve a mover.
        again = sw.scan_folder("INBOX", 50)
        assert all(d.action == "none" for d in again.decisions)
    store.close()


def Store_(tmp_path):
    return HistoryStore(tmp_path / "t.db")


def _find(root, *names):
    f = root
    for n in names:
        f = next(x for x in f.Folders.items if x.Name == n)
    return f
