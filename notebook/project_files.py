"""File operations limited to the Windows Desktop/Projetos workspace.

This module deliberately contains no shell, delete, rename or directory creation
tools for remote callers. Every write is optimistic, atomic and backed up.
"""
from __future__ import annotations

import ctypes
from ctypes import wintypes
import hashlib
import hmac
import os
from pathlib import Path, PurePosixPath
import re
import stat
import time
import uuid

MAX_FILE_BYTES = 1024 * 1024
MAX_WRITE_BYTES = 64 * 1024
READ_BYTES = 14 * 1024
MAX_PATCH_BYTES = 12 * 1024
MAX_LIST = 100
# NVMe limits: private non-OneDrive backups, 2 per file, 72 hours, 20 MiB total.
BACKUP_MAX_VERSIONS = 2
BACKUP_TTL_SECONDS = 72 * 3600
BACKUP_MAX_BYTES = 20 * 1024 * 1024
BACKUP_ROOT = Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "NEXO" / "backups"
BACKUP_FILE_RE = re.compile(r"^(?P<key>[0-9a-f]{64})_(?P<stamp>[0-9]{13})_(?P<uid>[0-9a-f]{32})\.bak$")
EXTENSIONS = frozenset({
    ".py", ".md", ".txt", ".json", ".yaml", ".yml", ".toml", ".ini",
    ".csv", ".sql", ".js", ".jsx", ".ts", ".tsx", ".php", ".css",
    ".html", ".sh", ".ps1", ".xml", ".java", ".c", ".h", ".cpp",
    ".hpp", ".cs", ".go", ".rs", ".rb", ".vue", ".gradle", ".kt",
    ".dart", ".tsx", ".scss", ".properties", ".cfg", ".dockerfile"
})
SENSITIVE = ("secret", "password", "passwd", "credential", "token",
             "private_key", "api_key", "apikey", "id_rsa",
             "id_ed25519", ".env", "keyfile", "credentials")
RESERVED = frozenset(("con", "prn", "aux", "nul", *(f"com{i}" for i in range(1,10)),
                      *(f"lpt{i}" for i in range(1,10))))
HEX_DIGEST = re.compile(r"^[0-9a-f]{64}$")


class Refused(Exception):
    pass


def windows_desktop() -> Path:
    """Resolve redirected Windows Desktop (including OneDrive) via Known Folders."""
    if os.name != "nt":
        return Path.home() / "Desktop"
    class GUID(ctypes.Structure):
        _fields_ = [("Data1", wintypes.DWORD), ("Data2", wintypes.WORD),
                    ("Data3", wintypes.WORD), ("Data4", ctypes.c_ubyte * 8)]
    guid = GUID.from_buffer_copy(uuid.UUID("b4bfcc3a-db2c-424c-b029-7fe99a87c641").bytes_le)
    result = ctypes.c_wchar_p()
    shell = ctypes.windll.shell32
    shell.SHGetKnownFolderPath.argtypes = [
        ctypes.POINTER(GUID), wintypes.DWORD, wintypes.HANDLE,
        ctypes.POINTER(ctypes.c_wchar_p)
    ]
    shell.SHGetKnownFolderPath.restype = ctypes.c_long
    code = shell.SHGetKnownFolderPath(ctypes.byref(guid), 0, None, ctypes.byref(result))
    if code != 0:
        raise Refused("Nao foi possivel localizar a pasta Desktop do Windows")
    try:
        return Path(result.value)
    finally:
        # Explicit pointer-sized argument prevents truncation on Windows x64.
        free = ctypes.windll.ole32.CoTaskMemFree
        free.argtypes = [ctypes.c_void_p]
        free.restype = None
        free(ctypes.cast(result, ctypes.c_void_p))


ROOT = windows_desktop() / "Projetos"


def hidden(name: str) -> bool:
    lower = name.casefold()
    return (name.startswith(".") or name.casefold().startswith("_nexo_")
            or any(marker in lower for marker in SENSITIVE))


def unsafe_segment(segment: str) -> bool:
    return (not segment or segment in (".", "..") or hidden(segment)
            or segment.endswith((" ", "."))
            or any(ord(c) < 32 or c in '<>:"\\|?*' for c in segment)
            or segment.split(".")[0].casefold() in RESERVED)


def junction(path: Path) -> bool:
    return path.is_symlink() or bool(getattr(path, "is_junction", lambda: False)())


def ensure_workspace() -> Path:
    desktop = ROOT.parent
    if not desktop.is_dir() or junction(desktop):
        raise Refused("Desktop indisponivel ou redirecionamento nao autorizado")
    if ROOT.exists() and (not ROOT.is_dir() or junction(ROOT)):
        raise Refused("Desktop/Projetos precisa ser uma pasta comum")
    ROOT.mkdir(exist_ok=True)
    return ROOT.resolve(strict=True)


def resolve(relative: str, *, must_exist: bool = True) -> Path:
    if not isinstance(relative, str) or len(relative) > 240 or "\x00" in relative:
        raise Refused("Caminho invalido")
    if relative.startswith(("/", "\\")) or ":" in relative or "\\" in relative:
        raise Refused("Use somente caminho relativo com /")
    segments = PurePosixPath(relative).parts
    if len(segments) > 15 or any(unsafe_segment(x) for x in segments):
        raise Refused("Caminho nao autorizado")
    root = ensure_workspace()
    cursor = ROOT
    for part in segments:
        cursor = cursor / part
        if junction(cursor):
            raise Refused("Links simbolicos e juncoes nao sao permitidos")
    target = cursor.resolve(strict=must_exist)
    if not target.is_relative_to(root):
        raise Refused("Acesso fora de Desktop/Projetos")
    return target


def check_extension(target: Path):
    if target.suffix.casefold() not in EXTENSIONS:
        raise Refused("Extensao de arquivo nao autorizada")


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def list_dir(path: str = "") -> dict:
    try:
        folder = resolve(path)
        if not folder.is_dir():
            raise Refused("Nao e uma pasta")
        items = []
        for child in sorted(folder.iterdir(), key=lambda x:x.name.casefold()):
            if hidden(child.name) or junction(child):
                continue
            try:
                if child.is_dir():
                    kind="dir"
                elif child.is_file() and child.suffix.casefold() in EXTENSIONS:
                    kind="file"
                else:
                    continue
                items.append({"name":child.name,"type":kind})
                if len(items) >= MAX_LIST:
                    break
            except OSError:
                continue
        return {"root":"Desktop/Projetos", "path":path, "items":items,
                "limited":len(items)>=MAX_LIST}
    except (Refused, OSError, ValueError) as e:
        return {"error":str(e)[:180]}


def read_text(path: str, start_line: int = 1) -> dict:
    try:
        if not isinstance(start_line,int) or isinstance(start_line,bool) or start_line<1:
            raise Refused("Linha inicial invalida")
        target = resolve(path)
        if not target.is_file():
            raise Refused("Nao e um arquivo")
        check_extension(target)
        if target.stat().st_size > MAX_FILE_BYTES:
            raise Refused("Arquivo acima de 1 MB; reduza o tamanho antes de abrir")
        raw = target.read_bytes()
        if b"\x00" in raw:
            raise Refused("Arquivo binario nao autorizado")
        text = raw.decode("utf-8-sig",errors="strict")
        lines = text.splitlines(keepends=True)
        if start_line > max(1, len(lines)):
            raise Refused("Linha inicial fora do arquivo")
        chunks = []
        size = 0
        index = start_line-1
        while index < len(lines):
            line = lines[index]
            encoded = line.encode("utf-8")
            if size+len(encoded)>READ_BYTES:
                if not chunks:
                    raise Refused("Linha muito grande para uma leitura")
                break
            chunks.append(line)
            size += len(encoded)
            index += 1
        return {"root":"Desktop/Projetos","path":path,"sha256":sha(raw),
                "start_line":start_line,"next_line":index+1 if index<len(lines) else None,
                "total_lines":len(lines),"bytes":len(raw),"content":"".join(chunks)}
    except (Refused, OSError, UnicodeError, ValueError) as e:
        return {"error":str(e)[:180]}


def _check_expected(target: Path, expected: str) -> bytes | None:
    if not isinstance(expected,str):
        raise Refused("Informe expected_sha256 de read_file, ou NEW para criar")
    if target.exists():
        if not target.is_file() or junction(target):
            raise Refused("Destino nao e um arquivo comum")
        if target.stat().st_size > MAX_FILE_BYTES:
            raise Refused("Arquivo acima do limite de 1 MB")
        before = target.read_bytes()
        current = sha(before)
        if not HEX_DIGEST.fullmatch(expected) or not hmac.compare_digest(expected,current):
            raise Refused("Arquivo mudou: leia novamente antes de gravar")
        return before
    if expected != "NEW":
        raise Refused("Arquivo inexistente: use expected_sha256=NEW para criar")
    return None


def _project_relative(target: Path) -> str:
    # Windows may resolve an ancestor to its 8.3 alias (BOANER~3) while ROOT
    # retains its long spelling (Boanerges). Compare canonical paths on both
    # sides, never the original path string from the desktop configuration.
    root = ensure_workspace()
    if not target.is_relative_to(root):
        raise Refused("Acesso fora de Desktop/Projetos")
    return target.relative_to(root).as_posix()


def _backup_key(target: Path) -> str:
    relative = _project_relative(target).casefold()
    return hashlib.sha256(relative.encode("utf-8")).hexdigest()


def cleanup_backups(*, new_key: str = "", incoming_bytes: int = 0) -> dict:
    """Only delete NEXO-generated backups, max 2/path, 72h, 20MiB total.

    Before backup creation reserve a file slot and disk space, so the cap
    also applies in the middle of a write.
    """
    history = BACKUP_ROOT
    if not history.exists():
        return {"count": 0, "bytes": 0}
    if not history.is_dir() or junction(history):
        raise Refused("Diretorio de backup NEXO nao e seguro")
    if incoming_bytes < 0 or incoming_bytes > BACKUP_MAX_BYTES:
        raise Refused("Backup maior que limite permitido")
    entries = []
    for path in history.iterdir():
        match = BACKUP_FILE_RE.fullmatch(path.name)
        if not match or not path.is_file() or junction(path):
            continue
        entries.append((path, match.group("key"), int(match.group("stamp")), path.stat().st_size))
    entries.sort(key=lambda item: (item[2], item[0].name), reverse=True)
    now_ms = int(time.time() * 1000)
    kept = []
    versions = {}
    for entry in entries:
        path, key, stamp, size = entry
        allowed = BACKUP_MAX_VERSIONS - (1 if key == new_key else 0)
        if (stamp > now_ms + 60_000 or now_ms - stamp > BACKUP_TTL_SECONDS * 1000
                or versions.get(key, 0) >= allowed):
            path.unlink()
            continue
        versions[key] = versions.get(key, 0) + 1
        kept.append(entry)
    used = sum(entry[3] for entry in kept)
    while used + incoming_bytes > BACKUP_MAX_BYTES and kept:
        oldest = kept.pop()
        oldest[0].unlink()
        used -= oldest[3]
    if used + incoming_bytes > BACKUP_MAX_BYTES:
        raise Refused("Limite global de backups NEXO excedido")
    return {"count": len(kept), "bytes": used}


def _atomic_save(target: Path, before: bytes | None, payload: bytes) -> dict:
    if len(payload)>MAX_FILE_BYTES or b"\x00" in payload:
        raise Refused("Conteudo maior que 1 MB ou binario")
    backup = None
    temp = target.parent / ("_nexo_tmp_" + uuid.uuid4().hex + ".tmp")
    try:
        # Keep backups outside Desktop: no OneDrive sync or clutter in projects.
        if before is not None:
            history = BACKUP_ROOT
            if junction(history):
                raise Refused("Pasta de backups nao pode ser um link")
            history.mkdir(parents=True, exist_ok=True)
            key = _backup_key(target)
            cleanup_backups(new_key=key, incoming_bytes=len(before))
            backup = history / (f"{key}_{int(time.time()*1000):013d}_{uuid.uuid4().hex}.bak")
            with open(backup, "xb") as h:
                h.write(before)
                h.flush()
                os.fsync(h.fileno())
            cleanup_backups()
        with open(temp,"xb") as h:
            h.write(payload)
            h.flush()
            os.fsync(h.fileno())
        if before is not None:
            os.chmod(temp, stat.S_IMODE(target.stat().st_mode))
        # Do not follow a newly introduced symlink at the destination.
        if junction(target):
            raise Refused("Destino alterado para link; gravacao cancelada")
        current = target.read_bytes() if target.exists() else None
        if current != before:
            raise Refused("Arquivo alterado durante gravacao; operacao cancelada")
        os.replace(temp,target)
        return {"ok":True,"path":_project_relative(target),
                "sha256":sha(payload),"bytes":len(payload),"backup":backup is not None}
    finally:
        if temp.exists():
            temp.unlink()


def write_text(path: str, content: str, expected_sha256: str) -> dict:
    try:
        if not isinstance(content,str):
            raise Refused("Conteudo precisa ser texto UTF-8")
        payload=content.encode("utf-8")
        if len(payload)>MAX_WRITE_BYTES:
            raise Refused("Gravacao completa limitada a 64 KB; use patch_file")
        target=resolve(path,must_exist=False)
        check_extension(target)
        if not target.parent.is_dir():
            raise Refused("Pasta pai nao existe")
        before=_check_expected(target,expected_sha256)
        return _atomic_save(target,before,payload)
    except (Refused,OSError,UnicodeError,ValueError) as e:
        return {"error":str(e)[:180]}


def patch_text(path: str, find: str, replace: str, expected_sha256: str) -> dict:
    try:
        if not isinstance(find,str) or not isinstance(replace,str) or not find:
            raise Refused("Trecho original obrigatorio")
        if len(find.encode("utf-8"))+len(replace.encode("utf-8"))>MAX_PATCH_BYTES:
            raise Refused("Trecho de alteracao acima de 12 KB")
        target=resolve(path,must_exist=True)
        check_extension(target)
        before=_check_expected(target,expected_sha256)
        assert before is not None
        bom=b"\xef\xbb\xbf" if before.startswith(b"\xef\xbb\xbf") else b""
        old=before.decode("utf-8-sig",errors="strict")
        occurrences=old.count(find)
        if occurrences!=1:
            raise Refused("Trecho deve ocorrer exatamente uma vez; encontrado: "+str(occurrences))
        new=bom+old.replace(find,replace,1).encode("utf-8")
        return _atomic_save(target,before,new)
    except (Refused,OSError,UnicodeError,ValueError) as e:
        return {"error":str(e)[:180]}


def perform(operation: str,path: str, **args) -> dict:
    if operation=="list_dir":
        return list_dir(path)
    if operation=="read_text":
        return read_text(path,args.get("start_line",1))
    if operation=="write_text":
        return write_text(path,args.get("content"),args.get("expected_sha256"))
    if operation=="patch_text":
        return patch_text(path,args.get("find"),args.get("replace"),args.get("expected_sha256"))
    return {"error":"Operacao nao autorizada"}
