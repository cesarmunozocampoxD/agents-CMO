"""Acceso IMAP: buscar, descargar (sin marcar como leído) y mover mensajes."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date, timedelta

from imapclient import IMAPClient
from imapclient.imapclient import TRASH

from mailsweeper.config import Config, ImapSettings

FETCH_CHUNK = 50


class MailboxError(Exception):
    pass


class PartialMoveError(MailboxError):
    """Algunos mensajes se movieron y otros no (`failed` = ids que fallaron)."""

    def __init__(self, message: str, failed: set):
        super().__init__(message)
        self.failed = failed


@dataclass
class RawMessage:
    uid: int | str  # UID IMAP (int) o EntryID de Outlook (str)
    raw: bytes
    flags: tuple[bytes, ...]
    size: int
    headers_only: bool  # True si el mensaje superaba el tamaño máximo y solo se bajaron cabeceras


class Mailbox:
    def __init__(self, settings: ImapSettings):
        self.settings = settings
        self.client: IMAPClient | None = None
        self._delimiter: str | None = None
        self.selected: str | None = None

    # -- conexión -----------------------------------------------------------------
    def __enter__(self) -> "Mailbox":
        try:
            self.client = IMAPClient(self.settings.host, port=self.settings.port, ssl=True, timeout=60)
            self.client.login(self.settings.user, self.settings.password)
        except IMAPClient.Error as exc:
            raise MailboxError(f"No se pudo iniciar sesión en {self.settings.host}: {exc}") from exc
        return self

    def __exit__(self, *exc) -> None:
        if self.client is not None:
            try:
                self.client.logout()
            except Exception:
                pass
            self.client = None

    @property
    def c(self) -> IMAPClient:
        if self.client is None:
            raise MailboxError("Mailbox no conectado (usa 'with Mailbox(...)')")
        return self.client

    # -- carpetas -----------------------------------------------------------------
    @property
    def delimiter(self) -> str:
        if self._delimiter is None:
            delim = "/"
            for _flags, d, _name in self.c.list_folders(directory="", pattern="%"):
                if d:
                    delim = d.decode() if isinstance(d, bytes) else d
                    break
            self._delimiter = delim
        return self._delimiter

    def server_path(self, name: str) -> str:
        """Convierte 'A/B' de la config al separador real del servidor ('A.B' en algunos)."""
        return name.replace("/", self.delimiter) if self.delimiter != "/" else name

    def list_folders(self) -> list[tuple[str, list[str]]]:
        out = []
        for flags, _d, name in self.c.list_folders():
            out.append((name, [f.decode() if isinstance(f, bytes) else str(f) for f in flags]))
        return out

    def trash_folder(self) -> str:
        if self.settings.trash_folder:
            return self.settings.trash_folder
        found = self.c.find_special_folder(TRASH)
        if not found:
            for candidate in ("[Gmail]/Trash", "[Gmail]/Papelera", "Trash", "Papelera", "INBOX.Trash", "Deleted Items"):
                if self.c.folder_exists(candidate):
                    found = candidate
                    break
        if not found:
            raise MailboxError(
                "No encontré la papelera. Indica su nombre en config.toml ([imap] trash_folder); "
                "usa `mailsweeper folders` para ver las carpetas."
            )
        return found

    def ensure_folder(self, name: str) -> str:
        path = self.server_path(name)
        if not self.c.folder_exists(path):
            # Crear también las carpetas padre (algunos servidores no lo hacen solos).
            parts = path.split(self.delimiter)
            for i in range(1, len(parts) + 1):
                sub = self.delimiter.join(parts[:i])
                if not self.c.folder_exists(sub):
                    self.c.create_folder(sub)
                    try:
                        self.c.subscribe_folder(sub)
                    except IMAPClient.Error:
                        pass
        return path

    def select(self, folder: str, readonly: bool) -> int:
        """Selecciona carpeta y devuelve su UIDVALIDITY."""
        info = self.c.select_folder(folder, readonly=readonly)
        self.selected = folder
        return int(info.get(b"UIDVALIDITY", 0))

    # -- mensajes -----------------------------------------------------------------
    def search(self, since_days: int, unread_only: bool, skip_flagged: bool) -> list[int]:
        criteria: list = ["UNDELETED"]
        if since_days > 0:
            criteria += ["SINCE", date.today() - timedelta(days=since_days)]
        if unread_only:
            criteria.append("UNSEEN")
        if skip_flagged:
            criteria.append("UNFLAGGED")
        return sorted(self.c.search(criteria), reverse=True)  # más recientes primero

    def fetch(self, uids: list[int]) -> list[RawMessage]:
        """Descarga mensajes con BODY.PEEK para no marcarlos como leídos."""
        out: list[RawMessage] = []
        max_bytes = self.settings.max_message_bytes
        for i in range(0, len(uids), FETCH_CHUNK):
            chunk = uids[i : i + FETCH_CHUNK]
            meta = self.c.fetch(chunk, ["RFC822.SIZE", "FLAGS"])
            small = [u for u in chunk if u in meta and meta[u].get(b"RFC822.SIZE", 0) <= max_bytes]
            big = [u for u in chunk if u in meta and u not in small]
            bodies = self.c.fetch(small, ["BODY.PEEK[]"]) if small else {}
            heads = self.c.fetch(big, ["BODY.PEEK[HEADER]"]) if big else {}
            for u in chunk:
                if u not in meta:
                    continue
                if u in bodies:
                    raw, headers_only = bodies[u].get(b"BODY[]", b""), False
                elif u in heads:
                    raw, headers_only = heads[u].get(b"BODY[HEADER]", b""), True
                else:
                    continue
                out.append(
                    RawMessage(
                        uid=u,
                        raw=raw or b"",
                        flags=tuple(meta[u].get(b"FLAGS", ())),
                        size=int(meta[u].get(b"RFC822.SIZE", 0)),
                        headers_only=headers_only,
                    )
                )
        return out

    def move(self, uids: list[int], dest: str) -> None:
        """Mueve mensajes de la carpeta seleccionada a `dest`."""
        if not uids:
            return
        if self.c.has_capability("MOVE"):
            self.c.move(uids, dest)
            return
        # Sin MOVE: copiar, marcar como borrado y expurgar SOLO esos UIDs.
        self.c.copy(uids, dest)
        self.c.delete_messages(uids)
        if self.c.has_capability("UIDPLUS"):
            self.c.uid_expunge(uids)
        # Si no hay UIDPLUS no expurgamos: un EXPUNGE general borraría también
        # otros mensajes que el usuario hubiese marcado como eliminados.

    def find_by_message_id(self, message_id: str) -> list[int]:
        return list(self.c.search(["HEADER", "Message-ID", message_id]))


def open_mailbox(cfg: Config):
    """Devuelve el conector de correo configurado (usar con `with`)."""
    if cfg.backend == "outlook":
        from mailsweeper.outlook import OutlookMailbox

        return OutlookMailbox(cfg.imap, cfg.outlook_account)
    return Mailbox(cfg.imap)
