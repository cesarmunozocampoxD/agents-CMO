"""Conector para Outlook clásico de escritorio (Windows) vía COM.

No usa IMAP ni OAuth: Outlook ya tiene la sesión iniciada con tu cuenta y este módulo
le pide los correos y le ordena moverlos. Implementa la misma interfaz que `Mailbox`.
Los identificadores de mensaje son EntryID de Outlook (str).
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta
from email.header import Header
from email.message import EmailMessage
from email.utils import format_datetime, formataddr
from urllib.parse import unquote

from mailsweeper.config import ImapSettings
from mailsweeper.mailbox import MailboxError, PartialMoveError, RawMessage

OL_FOLDER_DELETED = 3
OL_FOLDER_INBOX = 6
OL_FOLDER_JUNK = 23
OL_MAIL_ITEM = 43
OL_FLAG_MARKED = 2
PR_TRANSPORT_HEADERS = "http://schemas.microsoft.com/mapi/proptag/0x007D001F"
PR_INTERNET_MESSAGE_ID = "http://schemas.microsoft.com/mapi/proptag/0x1035001F"
# Cabeceras MIME del original: las sustituimos por la estructura que reconstruimos.
MIME_HEADERS = {"content-type", "content-transfer-encoding", "mime-version", "content-disposition"}


# -- reconstrucción del mensaje ------------------------------------------------------
def strip_mime_headers(headers: str) -> str:
    out: list[str] = []
    skip = False
    for line in headers.replace("\r\n", "\n").split("\n"):
        if not line.strip():
            continue
        if line[0] in " \t":  # continuación de la cabecera anterior
            if not skip and out:
                out.append(line)
            continue
        if ":" not in line:
            skip = True
            continue
        skip = line.split(":", 1)[0].strip().lower() in MIME_HEADERS
        if not skip:
            out.append(line)
    return "\n".join(out) + "\n" if out else ""


def synth_headers(sender_name: str, sender_addr: str, to: str, subject: str,
                  received: datetime | None, message_id: str) -> str:
    """Cabeceras mínimas para mensajes sin cabeceras de transporte (p. ej. creados en local)."""
    lines = [f"From: {formataddr((sender_name, sender_addr), charset='utf-8')}"]
    if to:
        lines.append(f"To: {Header(to, 'utf-8').encode()}")
    if subject:
        lines.append(f"Subject: {Header(subject, 'utf-8').encode()}")
    if received:
        lines.append(f"Date: {format_datetime(received)}")
    if message_id:
        lines.append(f"Message-ID: {message_id}")
    return "\n".join(lines) + "\n"


def build_raw(headers: str, plain: str, html: str, attachment_names: list[str]) -> bytes:
    """Cabeceras originales + cuerpo MIME reconstruido -> bytes RFC 822 para `parse_email`.

    Los adjuntos se incluyen solo por su nombre (vacíos): el análisis no necesita su contenido.
    """
    body = EmailMessage()
    body.set_content(plain or "")
    if html:
        body.add_alternative(html, subtype="html")
    for name in attachment_names:
        body.add_attachment(b"", maintype="application", subtype="octet-stream", filename=name)
    return headers.encode("utf-8", "replace") + body.as_bytes()


def _naive(dt) -> datetime:
    """pywintypes.datetime -> datetime sin zona (Outlook ya lo da en hora local)."""
    return datetime(dt.year, dt.month, dt.day, dt.hour, dt.minute, dt.second)


def _children(folder):
    coll = folder.Folders
    for i in range(1, coll.Count + 1):
        yield coll.Item(i)


def _child(folder, name: str):
    for sub in _children(folder):
        if str(sub.Name).lower() == name.lower():
            return sub
    return None


# -- conector -------------------------------------------------------------------------
class OutlookMailbox:
    def __init__(self, settings: ImapSettings, account: str = "", namespace=None):
        self.settings = settings
        self.account = account
        self._ns = namespace  # inyectable en tests
        self._store = None
        self._folder = None
        self.selected: str | None = None

    def __enter__(self) -> "OutlookMailbox":
        if self._ns is None:
            try:
                import win32com.client  # type: ignore[import-not-found]
            except ImportError as exc:
                raise MailboxError("Falta pywin32. Instálalo con: pip install pywin32") from exc
            try:
                app = win32com.client.Dispatch("Outlook.Application")
                self._ns = app.GetNamespace("MAPI")
            except Exception as exc:
                if _new_outlook_enabled():
                    raise MailboxError(
                        "Tienes activado el 'Nuevo Outlook', que no permite que otros programas lo controlen. "
                        "Abre Outlook, desactiva el interruptor 'Nuevo Outlook' (arriba a la derecha) para "
                        "volver a Outlook clásico, comprueba que tu cuenta aparece y vuelve a intentarlo."
                    ) from exc
                raise MailboxError(
                    "No pude abrir Outlook clásico. Ábrelo (no el 'nuevo Outlook'), "
                    f"comprueba que tu cuenta está añadida y vuelve a intentarlo. Detalle: {exc}"
                ) from exc
        self._store = self._find_store()
        return self

    def __exit__(self, *exc) -> None:
        # No cerramos Outlook: puede que lo estés usando.
        self._folder = self._store = None

    def _find_store(self):
        try:
            if not self.account:
                return self._ns.DefaultStore
            stores = self._ns.Stores
            for i in range(1, stores.Count + 1):
                st = stores.Item(i)
                if self.account.lower() in str(st.DisplayName).lower():
                    return st
        except Exception as exc:
            raise MailboxError(f"No pude leer las cuentas de Outlook: {exc}") from exc
        names = [str(self._ns.Stores.Item(i).DisplayName) for i in range(1, self._ns.Stores.Count + 1)]
        raise MailboxError(f"No encontré la cuenta {self.account!r} en Outlook. Disponibles: {', '.join(names)}")

    # -- carpetas -----------------------------------------------------------------
    def _resolve(self, name: str, create: bool = False):
        if name.strip().upper() == "INBOX":
            return self._store.GetDefaultFolder(OL_FOLDER_INBOX)
        if name.startswith("\\\\"):  # ruta completa de Outlook: \\cuenta\Carpeta\Sub
            # FolderPath escapa caracteres especiales de cada nombre ("/" -> "%2F").
            parts = [unquote(p) for p in name.lstrip("\\").split("\\") if p]
            folder = _child_store_root(self._ns, parts[0])
            rest = parts[1:]
        else:  # relativa a la raíz de la cuenta: "MailSweeper/Phishing"
            folder = self._store.GetRootFolder()
            rest = [p for p in re.split(r"[\\/]", name) if p]
        if folder is None:
            raise MailboxError(f"No existe la carpeta {name!r}")
        for part in rest:
            sub = _child(folder, part)
            if sub is None:
                if not create:
                    raise MailboxError(f"No existe la carpeta {name!r}")
                sub = folder.Folders.Add(part)
            folder = sub
        return folder

    def list_folders(self) -> list[tuple[str, list[str]]]:
        special = {}
        for flag, kind in (("\\Inbox", OL_FOLDER_INBOX), ("\\Trash", OL_FOLDER_DELETED), ("\\Junk", OL_FOLDER_JUNK)):
            try:
                special[self._store.GetDefaultFolder(kind).EntryID] = flag
            except Exception:
                pass
        out: list[tuple[str, list[str]]] = []

        def walk(folder):
            for sub in _children(folder):
                flag = special.get(sub.EntryID)
                out.append((str(sub.FolderPath), [flag] if flag else []))
                walk(sub)

        walk(self._store.GetRootFolder())
        return out

    def trash_folder(self) -> str:
        if self.settings.trash_folder:
            return str(self._resolve(self.settings.trash_folder).FolderPath)
        return str(self._store.GetDefaultFolder(OL_FOLDER_DELETED).FolderPath)

    def ensure_folder(self, name: str) -> str:
        return str(self._resolve(name, create=True).FolderPath)

    def select(self, folder: str, readonly: bool) -> int:
        self._folder = self._resolve(folder)
        self.selected = folder
        return 1  # Outlook no tiene UIDVALIDITY; los EntryID son estables dentro de la carpeta

    # -- mensajes -----------------------------------------------------------------
    def search(self, since_days: int, unread_only: bool, skip_flagged: bool) -> list[str]:
        items = self._folder.Items
        items.Sort("[ReceivedTime]", True)  # más recientes primero
        cutoff = datetime.now() - timedelta(days=since_days) if since_days > 0 else None
        out: list[str] = []
        item = items.GetFirst()
        while item is not None:
            try:
                if cutoff is not None and _naive(item.ReceivedTime) < cutoff:
                    break
                if (
                    item.Class == OL_MAIL_ITEM
                    and (not unread_only or item.UnRead)
                    and (not skip_flagged or item.FlagStatus != OL_FLAG_MARKED)
                ):
                    out.append(str(item.EntryID))
            except Exception:
                pass  # elementos raros (borradores corruptos, etc.): se ignoran
            item = items.GetNext()
        return out

    def fetch(self, uids: list[str]) -> list[RawMessage]:
        out: list[RawMessage] = []
        store_id = self._store.StoreID
        for eid in uids:
            try:
                item = self._ns.GetItemFromID(eid, store_id)
                out.append(RawMessage(uid=eid, raw=self._raw(item), flags=(), size=int(item.Size or 0),
                                      headers_only=False))
            except Exception:
                continue  # el mensaje desapareció o no se pudo leer
        return out

    def _raw(self, item) -> bytes:
        pa = item.PropertyAccessor
        try:
            headers = str(pa.GetProperty(PR_TRANSPORT_HEADERS) or "")
        except Exception:
            headers = ""
        headers = strip_mime_headers(headers)
        if "from:" not in headers.lower():
            try:
                message_id = str(pa.GetProperty(PR_INTERNET_MESSAGE_ID) or "")
            except Exception:
                message_id = ""
            headers = synth_headers(
                str(item.SenderName or ""), self._sender_smtp(item), str(item.To or ""),
                str(item.Subject or ""), _naive(item.ReceivedTime), message_id,
            )
        try:
            html = str(item.HTMLBody or "")
        except Exception:
            html = ""
        atts = item.Attachments
        names = [str(atts.Item(i).FileName) for i in range(1, atts.Count + 1)]
        return build_raw(headers, str(item.Body or ""), html, names)

    @staticmethod
    def _sender_smtp(item) -> str:
        try:
            if item.SenderEmailType == "EX":
                user = item.Sender.GetExchangeUser()
                if user is not None:
                    return str(user.PrimarySmtpAddress)
            return str(item.SenderEmailAddress or "")
        except Exception:
            return ""

    def move(self, uids: list[str], dest: str) -> None:
        if not uids:
            return
        target = self._resolve(dest)
        store_id = self._store.StoreID
        failed: set[str] = set()
        last_error: Exception | None = None
        for eid in uids:
            try:
                self._ns.GetItemFromID(eid, store_id).Move(target)
            except Exception as exc:
                failed.add(eid)
                last_error = exc
        if failed:
            raise PartialMoveError(f"{len(failed)} de {len(uids)} no se pudieron mover: {last_error}", failed)

    def find_by_message_id(self, message_id: str) -> list[str]:
        mid = message_id.replace("'", "''")
        found = self._folder.Items.Restrict(f"@SQL=\"{PR_INTERNET_MESSAGE_ID}\" = '{mid}'")
        return [str(found.Item(i).EntryID) for i in range(1, found.Count + 1)]


def _new_outlook_enabled() -> bool:
    """¿Está activado el interruptor 'Nuevo Outlook'? (redirige Outlook clásico a olk.exe)."""
    try:
        import winreg

        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Office\16.0\Outlook\Preferences") as key:
            return int(winreg.QueryValueEx(key, "UseNewOutlook")[0]) == 1
    except (ImportError, OSError, ValueError):
        return False


def _child_store_root(ns, store_name: str):
    folders = ns.Folders
    for i in range(1, folders.Count + 1):
        root = folders.Item(i)
        if str(root.Name).lower() == store_name.lower():
            return root
    return None
