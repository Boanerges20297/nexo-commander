"""NEXO Gateway: explicit local-only or GitHub OAuth mode."""
import os
import asyncio
from datetime import datetime, timezone
from fastmcp import FastMCP
from starlette.requests import Request
from starlette.responses import JSONResponse

VERSION = "0.4.0"
MODE = os.environ.get("NEXO_MODE", "")
if MODE not in ("local-only", "oauth"):
    raise RuntimeError("NEXO_MODE must be explicitly local-only or oauth")
if MODE == "oauth":
    from auth import build_auth
    mcp = FastMCP(name="NEXO Commander", auth=build_auth())
else:
    mcp = FastMCP(name="NEXO Commander")

@mcp.custom_route("/health", methods=["GET"])
async def health(_request: Request) -> JSONResponse:
    return JSONResponse({"status": "ok", "service": "nexo-gateway", "version": VERSION, "mode": MODE})

@mcp.tool()
def ping() -> dict[str, str]:
    """Verifica a conectividade com o Gateway NEXO."""
    return {"status": "pong", "service": "nexo-gateway", "version": VERSION,
            "utc": datetime.now(timezone.utc).isoformat()}

@mcp.tool()
def list_devices() -> dict[str, object]:
    """Lista apenas identificacao/presenca das maquinas do proprietario."""
    from device_registry import list_devices as inventory
    return {"devices": inventory()}

@mcp.tool()
async def list_files(path: str = "", device_id: str = "") -> dict[str, object]:
    """Lista pastas/arquivos SOMENTE no diretorio autorizado NEXO/source do notebook.
    
    Use caminhos relativos, como '' ou 'notebook'. Nao acessa outros discos nem
    arquivos ocultos/credenciais. device_id e opcional se houver so um online.
    """
    from readonly_jobs import queue_and_wait
    return await asyncio.to_thread(queue_and_wait,"list_dir",path,device_id)

@mcp.tool()
async def read_file(path: str, device_id: str = "") -> dict[str, object]:
    """Le arquivo UTF-8 pequeno e permitido em NEXO/source, somente leitura.
    
    Caminho relativo obtido em list_files. Maximo 16KB, sem chaves/segredos.
    Nunca escreve, edita, remove ou executa comandos.
    """
    from readonly_jobs import queue_and_wait
    return await asyncio.to_thread(queue_and_wait,"read_text",path,device_id)

if __name__ == "__main__":
    mcp.run(transport="http", host="0.0.0.0", port=8000,
            stateless_http=True, json_response=True)
