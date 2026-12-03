"""NEXO Gateway: explicit local-only or GitHub OAuth mode."""
import os
import asyncio
from datetime import datetime, timezone
from fastmcp import FastMCP
from starlette.requests import Request
from starlette.responses import JSONResponse

VERSION = "0.8.1"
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
    """Lista pastas/arquivos SOMENTE em Desktop/Projetos do notebook.
    
    Use caminhos relativos, como '' ou 'meu-projeto/src'. Nao acessa outros discos nem
    arquivos ocultos/credenciais. device_id e opcional se houver so um online.
    """
    from file_jobs import queue_and_wait
    return await asyncio.to_thread(queue_and_wait,"list_dir",path,device_id)

@mcp.tool()
async def read_file(path: str, device_id: str = "", start_line: int = 1) -> dict[str, object]:
    """Le trecho UTF-8 de arquivo em Desktop/Projetos e retorna SHA-256.
    
    Caminho relativo obtido em list_files. Ate 14KB por trecho. start_line inicia em 1.
    Nunca escreve, edita, remove ou executa comandos.
    """
    from file_jobs import queue_and_wait
    return await asyncio.to_thread(queue_and_wait,"read_text",path,device_id,start_line=start_line)

@mcp.tool()
async def write_file(path: str, content: str, expected_sha256: str,
                     device_id: str = "", task_id: str = "", approval_token: str = "") -> dict[str, object]:
    """Cria ou substitui arquivo UTF-8 SOMENTE em Desktop/Projetos (ate 64 KB).

    Para criar, use expected_sha256='NEW'. Para substituir, informe o hash
    sha256 obtido via read_file. Backup automatico e gravacao atomica.
    Nao apaga, move ou executa arquivos. Nao inclui diretorios externos.
    """
    from file_jobs import queue_and_wait
    return await asyncio.to_thread(queue_and_wait,"write_text",path,device_id,
                                   content=content,expected_sha256=expected_sha256,task_id=task_id,approval_token=approval_token)

@mcp.tool()
async def patch_file(path: str, find: str, replace: str, expected_sha256: str,
                     device_id: str = "", task_id: str = "", approval_token: str = "") -> dict[str, object]:
    """Substitui trecho exato uma unica vez em Desktop/Projetos, com backup.

    Confere SHA-256 antes de gravar. Use para arquivos ate 1 MB; nao executa
    comandos nem altera outros arquivos. Para edicao, chame read_file primeiro.
    """
    from file_jobs import queue_and_wait
    return await asyncio.to_thread(queue_and_wait,"patch_text",path,device_id,
                                   find=find,replace=replace,expected_sha256=expected_sha256,task_id=task_id,approval_token=approval_token)

@mcp.tool()
async def search_files(query: str, path: str = "", limit: int = 30,
                       device_id: str = "") -> dict[str, object]:
    """Search visible filenames inside Desktop/Projetos on one Windows device.

    Does not read file contents or hidden credentials. Maximum 50 results,
    capped directory traversal, no symlink/junction following.
    Requires NEXO agent 0.4.1.
    """
    from file_jobs import queue_and_wait
    return await asyncio.to_thread(
        queue_and_wait,"search_files",path,device_id,
        query=query,limit=limit
    )


@mcp.tool()
async def run_process(argv: list[str], workdir: str = "", timeout_seconds: int = 10,
                      device_id: str = "", task_id: str = "", approval_token: str = "") -> dict[str, object]:
    """Run a short process on an authenticated Windows agent.

    Requires NEXO 0.4 and a temporary local 'nexo control on' grant.
    Arguments are a list (no implicit shell). Working directory starts
    inside Desktop/Projetos but is NOT a filesystem sandbox: processes run
    with the Windows user's privileges. Output is capped at 14 KB.

    STI/Windows allows one Django test module with argv:
    ['python','manage.py','test','tests.test_example',
     '--settings=config.settings.test','--noinput']
    and workdir='somos-o-enigma-web'. Test timeout max 12s.
    These tests execute Python code and are not an OS sandbox.
    An active 'nexo control on' on STI is still required; the Linux
    GitHub approval panel is not used for Windows.
    """
    from file_jobs import queue_and_wait
    return await asyncio.to_thread(
        queue_and_wait,"run_process","",device_id,
        argv=argv,workdir=workdir,timeout_seconds=timeout_seconds,task_id=task_id,approval_token=approval_token
    )


@mcp.tool()
def remote_terminal_status() -> dict[str, object]:
    """List resident NEXO Remote agents currently connected.

    The reported OS user is the identity inherited by the resident agent.
    No online Remote agent means no remote shell access.
    """
    from terminal_jobs import agents
    return agents()


@mcp.tool()
async def start_terminal(device_id: str = "") -> dict[str, object]:
    """Start one persistent shell inside an already-running NEXO Remote agent.

    NEXO does not elevate privileges. The shell inherits the OS identity of
    the resident agent process on that machine.
    """
    from terminal_jobs import queue_and_wait
    return await asyncio.to_thread(queue_and_wait, "start", device_id)


@mcp.tool()
async def read_terminal(session_id: str, device_id: str = "") -> dict[str, object]:
    """Read new stdout/stderr from one persistent remote terminal session."""
    from terminal_jobs import queue_and_wait
    return await asyncio.to_thread(
        queue_and_wait, "read", device_id, session_id=session_id)


@mcp.tool()
async def send_terminal_input(session_id: str, data: str,
                              device_id: str = "") -> dict[str, object]:
    """Write raw input to a persistent remote terminal session."""
    from terminal_jobs import queue_and_wait
    return await asyncio.to_thread(
        queue_and_wait, "input", device_id, session_id=session_id, data=data)


@mcp.tool()
async def get_terminal_result(device_id: str, job_id: str) -> dict[str, object]:
    """Recover a pending ordinary terminal result without executing input again.
    Requires the original device and job identifiers. Never exposes privileged
    results; transient results expire after five minutes.
    """
    from terminal_jobs import get_terminal_result as lookup
    return await asyncio.to_thread(lookup, device_id, job_id)
@mcp.tool()
async def resize_terminal(session_id: str, rows: int, cols: int,
                          device_id: str = "") -> dict[str, object]:
    """Resize a persistent terminal when the local platform supports PTY resize."""
    from terminal_jobs import queue_and_wait
    return await asyncio.to_thread(
        queue_and_wait, "resize", device_id, session_id=session_id,
        rows=rows, cols=cols)


@mcp.tool()
async def interrupt_terminal(session_id: str,
                             device_id: str = "") -> dict[str, object]:
    """Send an interrupt to one persistent remote terminal."""
    from terminal_jobs import queue_and_wait
    return await asyncio.to_thread(
        queue_and_wait, "interrupt", device_id, session_id=session_id)


@mcp.tool()
async def close_terminal(session_id: str,
                         device_id: str = "") -> dict[str, object]:
    """Close one persistent remote terminal session."""
    from terminal_jobs import queue_and_wait
    return await asyncio.to_thread(
        queue_and_wait, "close", device_id, session_id=session_id)


@mcp.tool()
def request_task_approval(device_id: str, task_id: str, description: str,
                          operations: list[str], valid_minutes: int = 15) -> dict[str, object]:
    """Request a human decision at the owner-only approval website.

    This does NOT authorize any operation. Only the authenticated owner can
    approve a pending task in a separate browser session.
    Allowed operations for now: write_text, patch_text, run_process.
    Destructive operations are deliberately unavailable via this route.
    """
    from approval_portal import queue_request
    if MODE != "oauth":
        return {"error":"Owner portal requires OAuth mode"}
    return queue_request(device_id=device_id,task_id=task_id,
                         description=description,operations=operations,
                         valid_minutes=valid_minutes)



@mcp.tool()
def request_command_execution(device_id: str, task_id: str, description: str,
                              argv: list[str], workdir: str = "",
                              timeout_seconds: int = 10) -> dict[str, object]:
    """Ask the owner to authorize one allowlisted diagnostic command."""
    if MODE != "oauth":
        return {"error": "Owner authentication required"}
    from command_requests import request_command
    return request_command(device_id=device_id, task_id=task_id,
                           description=description, argv=argv,
                           workdir=workdir, timeout_seconds=timeout_seconds)

@mcp.tool()
def get_command_execution(request_id: str) -> dict[str, object]:
    """Read status or result for a requested diagnostic process."""
    if MODE != "oauth":
        return {"error": "Owner authentication required"}
    from contextlib import closing
    from device_registry import connection
    from command_requests import result
    with closing(connection()) as db:
        return result(db, request_id)



@mcp.tool()
def get_command_audit(limit: int = 20) -> dict[str, object]:
    """Read command audit metadata and verify the SHA-256 event chain.

    Contains no command stdout/stderr, raw arguments or credentials.
    Available only via the owner-authenticated MCP connection.
    """
    if MODE != "oauth":
        return {"error": "Owner authentication required"}
    from contextlib import closing
    from device_registry import connection
    from command_audit import recent, verify
    with closing(connection()) as db:
        return {"integrity":verify(db), "events":recent(db,limit=limit)}


@mcp.tool()
def get_terminal_audit(limit: int = 30) -> dict[str, object]:
    """Read the redacted, hash-linked NEXO Remote terminal audit trail."""
    if MODE != "oauth":
        return {"error":"Owner authentication required"}
    from contextlib import closing
    from device_registry import connection
    from terminal_audit import recent, verify
    try:
        with closing(connection()) as db:
            return {"integrity":verify(db),"events":recent(db,limit=limit)}
    except ValueError as exc:
        return {"error":str(exc)}


@mcp.tool()
async def docker_diagnostics(kind: str = "containers", target: str = "") -> dict[str, object]:
    """Read-only Docker inventory, container health, network members or bounded redacted logs.

    Uses a constrained root-agent broker; never opens a privileged terminal.
    kind: containers | container | network | logs | sti-vpn (peer/ACL check)
    """
    if MODE != "oauth":
        return {"error": "Owner authentication required"}
    from docker_tasks import query
    return await asyncio.to_thread(query, kind, target)


@mcp.tool()
async def request_docker_operation(kind: str, target: str,
                                   network: str = "") -> dict[str, object]:
    """Request an exact one-use OWNER decision for Docker start, restart or network connect.

    sti-vpn.reconcile repairs only the enrolled STI peer's mirrored ACL/NAT.\n    The first call NEVER executes. Approve at the owner website, then call again
    with the identical kind, target and network. No delete/stop/compose or shell.
    """
    if MODE != "oauth":
        return {"error": "Owner authentication required"}
    from docker_tasks import operation
    return await asyncio.to_thread(operation, kind, target, network)


@mcp.tool()
def root_authorization_status() -> dict[str, object]:
    """Read root passkey status without opening a root shell or creating a request."""
    if MODE != "oauth":
        return {"error": "Owner authentication required"}
    from docker_tasks import root_authorization_status as status
    return status()


@mcp.tool()
def prepare_admin_plan(device_id: str, task_id: str, operation: str,
                       target: str, description: str) -> dict[str, object]:
    """Preview a narrowly-scoped Linux Docker/service/Git operation.

    This is NOT a request to run or approve it. No privileged command
    can be queued from this preview. An independent privileged broker and
    fresh owner confirmation are required before enabling execution.
    """
    if MODE != "oauth":
        return {"error": "Owner authentication required"}
    from admin_plans import request_plan
    return request_plan(device_id=device_id, task_id=task_id,
                        operation=operation, target=target,
                        description=description)


if MODE == "oauth":
    from approval_portal import attach
    attach(mcp)


if __name__ == "__main__":
    mcp.run(transport="http", host="0.0.0.0", port=8000,
            stateless_http=True, json_response=True)
