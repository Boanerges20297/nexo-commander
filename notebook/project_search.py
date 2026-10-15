"""Bounded filename search inside Windows Desktop/Projetos.

No file content read, no following junctions/symlinks or hidden credentials.
"""
import os
from pathlib import Path
import project_files as files

MAX_DIRS = 300
MAX_ENTRIES = 12_000
MAX_RESULTS = 50

def search_names(query: str, path: str = "", limit: int = 30) -> dict:
    if (not isinstance(query, str) or not 2 <= len(query) <= 80
            or "\x00" in query or "/" in query or "\\" in query):
        return {"error": "Pesquisa deve ter 2 a 80 caracteres sem barras"}
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= MAX_RESULTS:
        return {"error": "Limite deve ser de 1 a 50"}
    if not isinstance(path, str):
        return {"error": "Caminho invalido"}
    try:
        base = files.resolve(path)
        root = files.ensure_workspace()
        if not base.is_dir():
            return {"error": "Diretorio de pesquisa invalido"}
        stack = [base]
        scanned_dirs = 0
        scanned_entries = 0
        results = []
        needle = query.casefold()
        while stack and scanned_dirs < MAX_DIRS and scanned_entries < MAX_ENTRIES:
            folder = stack.pop()
            scanned_dirs += 1
            try:
                children = sorted(folder.iterdir(), key=lambda p: p.name.casefold())
            except (PermissionError, OSError):
                continue
            for child in children:
                scanned_entries += 1
                if scanned_entries > MAX_ENTRIES:
                    break
                if files.hidden(child.name) or files.junction(child):
                    continue
                relative = child.relative_to(root).as_posix()
                if len(relative) > 240 or any(files.unsafe_segment(x) for x in Path(relative).parts):
                    continue
                try:
                    is_dir = child.is_dir()
                    is_file = child.is_file() and child.suffix.casefold() in files.EXTENSIONS
                except OSError:
                    continue
                if not is_dir and not is_file:
                    continue
                if needle in child.name.casefold():
                    results.append({"path": relative, "type": "dir" if is_dir else "file"})
                    if len(results) >= limit:
                        return {"root": "Desktop/Projetos", "query": query,
                                "items": results, "limited": True}
                if is_dir:
                    stack.append(child)
        return {"root": "Desktop/Projetos", "query": query, "items": results,
                "limited": bool(stack or scanned_entries >= MAX_ENTRIES)}
    except (files.Refused, OSError, ValueError) as exc:
        return {"error": str(exc)[:180]}
