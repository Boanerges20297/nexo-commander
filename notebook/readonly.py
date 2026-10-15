"""Notebook read-only filesystem operations confined to the NEXO source folder.

No shell execution, no file writes and no access outside the explicitly scoped
NEXO source clone. This is intentionally narrower than Desktop Commander.
"""
import os
from pathlib import Path, PurePosixPath

HOME = Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "NEXO"
ROOT = HOME / "source"
FILE_LIMIT = 16000
LIST_LIMIT = 80
EXTENSIONS = {
    ".py", ".md", ".txt", ".json", ".yaml", ".yml", ".toml",
    ".ini", ".csv", ".sql", ".js", ".jsx", ".ts", ".tsx", ".php",
    ".css", ".html", ".sh", ".ps1", ".xml", ".java", ".c", ".h"
}
SENSITIVE = (
    "secret", "password", "passwd", "credential", "private",
    "token", ".env", "id_rsa", "id_ed25519", "api_key", "apikey"
)

class Refused(Exception):
    pass

def _hidden(name):
    low=name.casefold()
    return (name.startswith(".") or
            any(marker in low for marker in SENSITIVE))

def _reparse(path):
    return path.is_symlink() or bool(getattr(path,"is_junction",lambda:False)())

def resolve(path):
    if not isinstance(path,str) or len(path)>240 or "\x00" in path:
        raise Refused("Caminho invalido")
    # POSIX-relative paths only, even though this agent is on Windows.
    if path.startswith("/") or "\\" in path or ":" in path:
        raise Refused("Use caminho relativo com /")
    parts=PurePosixPath(path).parts
    if len(parts)>12 or any(p in (".","..") or _hidden(p) for p in parts):
        raise Refused("Caminho nao autorizado")
    root=ROOT.resolve(strict=True)
    if _reparse(ROOT):
        raise Refused("Raiz nao pode ser link")
    target=ROOT.joinpath(*parts)
    cursor=ROOT
    for part in parts:
        cursor=cursor/part
        if _reparse(cursor):
            raise Refused("Links e atalhos de diretorio nao sao permitidos")
    result=target.resolve(strict=True)
    if not result.is_relative_to(root):
        raise Refused("Fora da pasta autorizada")
    return result

def list_dir(path=""):
    try:
        target=resolve(path)
        if not target.is_dir():
            raise Refused("Nao e uma pasta")
        result=[]
        names=sorted(target.iterdir(),key=lambda p:p.name.casefold())
        for item in names:
            if _hidden(item.name) or _reparse(item):
                continue
            try:
                kind="dir" if item.is_dir() else "file" if item.is_file() else None
                if kind:
                    result.append({"name":item.name,"type":kind})
                if len(result)>=LIST_LIMIT:
                    break
            except (PermissionError,OSError):
                continue
        return {"path":path,"root":"NEXO/source","items":result,
                "limited":len(result)>=LIST_LIMIT}
    except (Refused,FileNotFoundError,PermissionError,OSError,ValueError) as exc:
        return {"error":str(exc)[:120]}

def read_text(path):
    try:
        target=resolve(path)
        if not target.is_file():
            raise Refused("Nao e arquivo")
        if target.suffix.casefold() not in EXTENSIONS:
            raise Refused("Extensao de arquivo nao permitida")
        if target.stat().st_size>FILE_LIMIT:
            raise Refused("Arquivo maior que 16 KB")
        content=target.read_text(encoding="utf-8-sig",errors="strict")
        if "\x00" in content:
            raise Refused("Arquivo binario nao permitido")
        return {"path":path,"root":"NEXO/source",
                "content":content,"bytes":target.stat().st_size}
    except (Refused,FileNotFoundError,PermissionError,OSError,ValueError,UnicodeError) as exc:
        return {"error":str(exc)[:120]}

def perform(operation,path):
    if operation=="list_dir":
        return list_dir(path)
    if operation=="read_text":
        return read_text(path)
    return {"error":"Operacao nao autorizada"}
