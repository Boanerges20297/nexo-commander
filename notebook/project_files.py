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
import shutil
import stat
import time
import uuid

MAX_FILE_BYTES = 1024 * 1024
MAX_WRITE_BYTES = 64 * 1024
READ_BYTES = 14 * 1024
MAX_PATCH_BYTES = 12 * 1024
MAX_LIST = 100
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
        ctypes.windll.ole32.CoTaskMemFree(ctypes.cast(result, ctypes.c_void_p))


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


def _atomic_save(target: Path, before: bytes | None, payload: bytes) -> dict:
    if len(payload)>MAX_FILE_BYTES or b"\x00" in payload:
        raise Refused("Conteudo maior que 1 MB ou binario")
    backup = None
    temp = target.parent / ("_nexo_tmp_" + uuid.uuid4().hex + ".tmp")
    try:
        # The repository / Desktop/Projetos can never contain an agent credential.
        if before is not None:
            history = ROOT / "_nexo_backups"
            if junction(history):
                raise Refused("Pasta de backups nao pode ser um link")
            history.mkdir(exist_ok=True)
            backup = history / (time.strftime("%Y%m%d_%H%M%S") + "_" + uuid.uuid4().hex + ".bak")
            with open(backup,"xb") as h:
                h.write(before)
                h.flush()
                os.fsync(h.fileno())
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
        return {"ok":True,"path":str(target.relative_to(ROOT)),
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
