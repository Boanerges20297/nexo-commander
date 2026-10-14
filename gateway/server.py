"""NEXO Gateway: MCP minimo e isolado (etapa 0).

ATENCAO: nao possui autenticacao. Bind externo proibido pela configuracao Compose.
"""
from datetime import datetime, timezone

from mcp.server import MCPServer
from starlette.requests import Request
from starlette.responses import JSONResponse

VERSION = "0.1.0"
mcp = MCPServer(
    "NEXO Commander",
    description="Gateway privado para maquinas autorizadas: etapa 0 de integracao.",
    version=VERSION,
)


@mcp.custom_route("/health", methods=["GET"])
async def health(_request: Request) -> JSONResponse:
    """Liveness sem dados sensiveis."""
    return JSONResponse({"status": "ok", "service": "nexo-gateway", "version": VERSION})


@mcp.tool()
def ping() -> dict[str, str]:
    """Verifica se o gateway MCP esta atendendo."""
    return {
        "status": "pong",
        "service": "nexo-gateway",
        "version": VERSION,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    }


@mcp.tool()
def list_devices() -> dict[str, object]:
    """Lista agentes NEXO cadastrados. Nenhum agente e suportado na etapa 0."""
    return {
        "devices": [],
        "message": "Nenhum agente NEXO cadastrado; suporte a agentes sera adicionado apos autenticacao.",
    }


if __name__ == "__main__":
    mcp.run(
        transport="streamable-http",
        host="0.0.0.0",
        port=8000,
        json_response=True,
        stateless_http=True,
    )
