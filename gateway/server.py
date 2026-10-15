"""NEXO Gateway: explicit local-only or GitHub OAuth mode."""
import os
from datetime import datetime, timezone
from fastmcp import FastMCP
from starlette.requests import Request
from starlette.responses import JSONResponse

VERSION = "0.3.0"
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

if __name__ == "__main__":
    mcp.run(transport="http", host="0.0.0.0", port=8000,
            stateless_http=True, json_response=True)
