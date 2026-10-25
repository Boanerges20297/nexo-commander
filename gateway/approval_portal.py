"""Owner-only NEXO approval portal.

The public FastMCP custom routes do NOT inherit MCP authentication: every
approval route below authenticates its own browser session. No MCP tool can
approve or authenticate a task.
"""
from contextlib import closing
import hashlib
import hmac
import html
import json
import os
import re
import secrets
import time
import urllib.parse
import urllib.request
import uuid

from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse
from device_registry import connection
from task_approvals import MUTATING, issue, revoke_task

BASE = os.environ.get("NEXO_PUBLIC_BASE_URL", "").rstrip("/")
GITHUB_ID = os.environ.get("NEXO_ALLOWED_GITHUB_ID", "")
CLIENT_ID = os.environ.get("NEXO_GITHUB_CLIENT_ID", "")
CALLBACK = BASE + "/approve/oauth/callback"
LOGIN_COOKIE = "__Host-nexo-oauth-state"
# Rotate the cookie name to revoke ALL previously issued six-hour sessions.
SESSION_COOKIE = "__Host-nexo-owner-session-v2"
PENDING_SECONDS = 1200
SESSION_SECONDS = 15 * 60  # absolute, never sliding
HEADERS = {
    "Cache-Control": "no-store, private",
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
}
VALID_TASK = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{2,63}$")
ENABLED = os.environ.get("NEXO_APPROVAL_WEB_ENABLED", "no").lower() == "yes"


def _hash(value):
    if not isinstance(value, str) or not value.isascii() or len(value) > 128:
        raise ValueError("Invalid secret token")
    return hashlib.sha256(value.encode("ascii")).hexdigest()


def _db():
    return connection()


def init(db):
    db.execute("""CREATE TABLE IF NOT EXISTS nexo_portal_login (
        state_hash TEXT PRIMARY KEY, expires INTEGER NOT NULL, used INTEGER NOT NULL DEFAULT 0
    )""")
    # Separate table prevents legacy six-hour cookies from gaining any access.
    db.execute("""CREATE TABLE IF NOT EXISTS nexo_portal_sessions_v2 (
        session_hash TEXT PRIMARY KEY,
        csrf TEXT NOT NULL,
        issued_at INTEGER NOT NULL,
        expires INTEGER NOT NULL
    )""")
    db.execute("""CREATE TABLE IF NOT EXISTS nexo_portal_requests (
        request_id TEXT PRIMARY KEY,
        device_id TEXT NOT NULL,
        task_id TEXT NOT NULL,
        description TEXT NOT NULL,
        operations TEXT NOT NULL,
        valid_minutes INTEGER NOT NULL,
        created INTEGER NOT NULL,
        expires INTEGER NOT NULL,
        status TEXT NOT NULL DEFAULT 'pending'
    )""")


def queue_request(*, device_id, task_id, description, operations, valid_minutes=15):
    """Non-privileged request ONLY; does not grant or approve any operation."""
    if (not isinstance(task_id, str) or not VALID_TASK.fullmatch(task_id)
        or not isinstance(description, str) or not 1 <= len(description.strip()) <= 300
        or not isinstance(operations, list) or not operations
        or any(not isinstance(op, str) for op in operations)
        or len(set(operations)) != len(operations)
        or not set(operations) <= (MUTATING - {"run_process"})
        or type(valid_minutes) is not int or not 1 <= valid_minutes <= 60):
        return {"error": "Invalid request scope"}
    try:
        device_id = str(uuid.UUID(device_id))
    except (ValueError, TypeError):
        return {"error": "Invalid device"}
    terminal_request=set(operations) in ({"terminal_critical"}, {"terminal_capacity"})
    with closing(_db()) as db:
        init(db)
        db.execute("BEGIN IMMEDIATE")
        exists = db.execute("SELECT revoked,platform FROM devices WHERE device_id=?", (device_id,)).fetchone()
        now = int(time.time())
        duplicate=db.execute("""SELECT request_id,status FROM nexo_portal_requests
            WHERE device_id=? AND task_id=? AND expires>? AND status IN ('pending','approved')
            ORDER BY created DESC LIMIT 1""",(device_id,task_id,now)).fetchone()
        if duplicate and duplicate[1] == "approved" and set(operations) in ({"docker_critical"}, {"terminal_capacity"}):
            # A consumed/expired one-use Docker approval MUST allow a new
            # explicit owner request for the very same target and operation.
            from task_approvals import exact_task_approved
            if not exact_task_approved(db, device_id=device_id,
                                       task_id=task_id, operation=("terminal_capacity" if set(operations) == {"terminal_capacity"}
                                                  else "docker_critical")):
                duplicate = None
        if duplicate:
            db.execute("ROLLBACK")
            return {"request_id":duplicate[0],"status":duplicate[1],
                    "owner_url":BASE+"/approve"}
        outstanding = db.execute("""SELECT COUNT(*) FROM nexo_portal_requests
            WHERE device_id=? AND status='pending' AND expires>?""",
            (device_id, now)).fetchone()[0]
        platform=str(exists[1]).casefold() if exists else ""
        if (not exists or exists[0] or outstanding >= 6
                or (not terminal_request and platform!="linux")
                or (terminal_request and platform not in ("linux","windows"))):
            db.execute("ROLLBACK")
            return {"error": "Owner web approval unavailable for this device or scope"}
        request_id = str(uuid.uuid4())
        db.execute("""INSERT INTO nexo_portal_requests
            (request_id,device_id,task_id,description,operations,valid_minutes,created,expires)
            VALUES (?,?,?,?,?,?,?,?)""",
            (request_id,device_id,task_id,description.strip(),
             ",".join(operations),valid_minutes,now,now+PENDING_SECONDS))
        db.execute("COMMIT")
    return {"request_id": request_id, "status": "pending", "owner_url": BASE + "/approve"}


def begin_login(db):
    init(db)
    now = int(time.time())
    db.execute("DELETE FROM nexo_portal_login WHERE expires<?", (now,))
    if db.execute("SELECT COUNT(*) FROM nexo_portal_login").fetchone()[0] >= 200:
        raise ValueError("Too many login attempts")
    state = secrets.token_urlsafe(32)
    db.execute("INSERT INTO nexo_portal_login(state_hash,expires) VALUES (?,?)",
               (_hash(state),now+300))
    return state


def consume_login(db, state, cookie):
    if not (isinstance(state, str) and isinstance(cookie, str)
            and 35 <= len(state) <= 100
            and re.fullmatch(r"[A-Za-z0-9_-]+", state)
            and hmac.compare_digest(state,cookie)):
        return False
    init(db)
    cursor = db.execute("""UPDATE nexo_portal_login SET used=1
        WHERE state_hash=? AND expires>? AND used=0""", (_hash(state),int(time.time())))
    return cursor.rowcount == 1


def begin_session(db):
    init(db)
    now = int(time.time())
    db.execute("DELETE FROM nexo_portal_sessions_v2 WHERE expires<=?", (now,))
    session = secrets.token_urlsafe(32)
    csrf = secrets.token_urlsafe(32)
    db.execute("INSERT INTO nexo_portal_sessions_v2 VALUES (?,?,?,?)",
               (_hash(session), csrf, now, now + SESSION_SECONDS))
    return session


def get_session(db, request):
    value = request.cookies.get(SESSION_COOKIE)
    if (not isinstance(value, str) or not 35 <= len(value) <= 100
            or not re.fullmatch(r"[A-Za-z0-9_-]+", value)):
        return None
    init(db)
    now = int(time.time())
    # Absolute 15-minute lifetime is checked server-side on every GET and
    # every POST, even when a browser retains a cookie or a tab stays open.
    return db.execute("""SELECT csrf FROM nexo_portal_sessions_v2
           WHERE session_hash=? AND expires>? AND issued_at<=?
             AND issued_at>?""",
            (_hash(value), now, now, now - SESSION_SECONDS)).fetchone()


def _github_exchange(code):
    if not isinstance(code,str) or len(code)>256 or not code:
        return False
    secret_path = os.environ.get("NEXO_GITHUB_CLIENT_SECRET_FILE", "/run/secrets/github_oauth")
    with open(secret_path, encoding="utf-8") as handle:
        secret = handle.read().strip()
    data = urllib.parse.urlencode({
        "client_id":CLIENT_ID,"client_secret":secret,"code":code,
        "redirect_uri": CALLBACK,
    }).encode()
    req = urllib.request.Request("https://github.com/login/oauth/access_token",
                                 data=data,headers={"Accept":"application/json",
                                                    "Content-Type":"application/x-www-form-urlencoded"})
    with urllib.request.urlopen(req,timeout=8) as response:
        auth = json.load(response)
    token = auth.get("access_token","")
    if not isinstance(token,str) or not token or len(token)>500:
        return False
    req = urllib.request.Request("https://api.github.com/user",headers={
        "Authorization":"Bearer "+token,"Accept":"application/vnd.github+json",
        "User-Agent":"NEXO-owner-approval/1.0",
    })
    with urllib.request.urlopen(req,timeout=8) as response:
        user=json.load(response)
    uid=str(user.get("id",""))
    return bool(GITHUB_ID.isdecimal() and hmac.compare_digest(uid,GITHUB_ID))


def page(body,status=200):
    return HTMLResponse(body,status_code=status,headers=HEADERS)


def disabled():
    return page("Not found",404)


def _layout(content):
    return """<!doctype html><html lang="pt-BR"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>NEXO · Autorizações</title><style>
:root{color-scheme:dark}body{font:16px system-ui,Arial;background:#0e1423;color:#eaf0ff;max-width:640px;margin:auto;padding:22px}
article{border:1px solid #3b4962;border-radius:15px;padding:18px;margin:17px 0;background:#162035}
button,.button{display:inline-block;background:#4876ea;color:white;border:0;padding:13px 17px;border-radius:9px;font-weight:650;cursor:pointer;text-decoration:none;font-size:15px}
.danger{background:#8a3442}.muted{color:#b6c0d4}.row{display:flex;gap:8px;flex-wrap:wrap}h1{font-size:27px}small{color:#b6c0d4}pre{white-space:pre-wrap;overflow-wrap:anywhere;padding:10px;background:#0e1423;border-radius:8px}
</style></head><body><h1>🔐 Autorizações NEXO</h1>""" + content + "</body></html>"


def _short(value):
    return html.escape(str(value),quote=True)


def owner_login_page(logged_out=False):
    """Manual sign-in entry: never silently reauthorize through GitHub."""
    title = ("Sessão encerrada com segurança." if logged_out
             else "Acesso restrito ao proprietário.")
    detail = ("O acesso ao NEXO foi encerrado neste navegador. "
              "Isso não desconecta sua conta GitHub." if logged_out
              else "Para entrar, confirme sua identidade com GitHub. "
                   "A sessão do NEXO dura apenas 15 minutos.")
    return _layout("<article><h2>" + _short(title) + "</h2>"
                   "<p>" + _short(detail) + "</p>"
                   "<a class='button' href='/approve/login'>Entrar com GitHub</a>"
                   "</article>")


def _form(request_id,action,csrf,title,cls=""):
    return ('<form method="post" action="/approve/action">'
            '<input type="hidden" name="csrf" value="'+_short(csrf)+'">'
            '<input type="hidden" name="request_id" value="'+_short(request_id)+'">'
            '<input type="hidden" name="action" value="'+_short(action)+'">'
            '<button class="'+cls+'" type="submit">'+_short(title)+'</button></form>')


def owner_dashboard(db,csrf):
    init(db)
    from task_approvals import init as init_grants
    init_grants(db)
    now=int(time.time())
    pending=db.execute("""SELECT r.request_id,r.task_id,r.description,r.operations,
        r.valid_minutes,d.hostname FROM nexo_portal_requests r
        JOIN devices d ON d.device_id=r.device_id
        WHERE r.status='pending' AND r.expires>? ORDER BY r.created DESC LIMIT 20""",(now,)).fetchall()
    active=db.execute("""SELECT DISTINCT r.request_id,r.task_id,d.hostname,a.expires_at
        FROM nexo_portal_requests r JOIN devices d ON d.device_id=r.device_id
        JOIN nexo_approvals a ON a.device_id=r.device_id AND a.task_id=r.task_id
        WHERE r.status='approved' AND a.revoked=0 AND a.expires_at>? ORDER BY a.expires_at DESC LIMIT 20""",(now,)).fetchall()
    sections=["<p class='muted'>Você decide. Solicitar não é autorizar.</p>"]
    sections.append("<h2>Pendentes</h2>")
    if not pending:sections.append("<p>Nenhuma tarefa aguardando.</p>")
    for req_id,task,description,operations,minutes,device in pending:
        sections.append("<article><h3>"+_short(task)+"</h3><p>"+_short(description)+"</p>"
                        "<p>Máquina: <strong>"+_short(device)+"</strong></p>"
                        "<p>Permissões: "+_short(operations.replace(",",", "))+"</p>"
                        "<p>Validade após aprovação: "+str(minutes)+" min</p><div class='row'>"
                        +_form(req_id,"approve",csrf,"Autorizar")
                        +_form(req_id,"reject",csrf,"Recusar","danger")+"</div></article>")
    # One-time commands are never converted into a reusable process grant.
    from command_requests import pending_for_owner, recent_for_owner, result as command_result
    sections.append("<h2>Comandos aguardando autorização (execução única)</h2>")
    command_pending = pending_for_owner(db)
    if not command_pending:
        sections.append("<p>Nenhum comando aguardando.</p>")
    for rid, task, description, argv_raw, workdir, timeout, device in command_pending:
        # Every argument is rendered in order and escaped before display.
        visible = json.dumps(json.loads(argv_raw),ensure_ascii=False)
        sections.append("<article><h3>"+_short(task)+"</h3><p>"+_short(description)+"</p>"
                        "<p>Máquina: <strong>"+_short(device)+"</strong></p>"
                        "<p>Argumentos exatos:</p><pre>"+_short(visible)+"</pre>"
                        "<p>Diretório: <code>"+_short(workdir or "(padrão)")+"</code></p>"
                        "<p>Timeout: "+str(timeout)+" segundos · apenas uma execução</p>"
                        "<div class='row'>"
                        +_form(rid,"approve",csrf,"Executar este comando (uma vez)")
                        +_form(rid,"reject",csrf,"Recusar","danger")
                        +"</div></article>")
    sections.append("<h2>Comandos recentes</h2>")
    recent = recent_for_owner(db)
    if not recent:
        sections.append("<p>Nenhuma execução recente.</p>")
    for rid, task, argv_raw, status, job, device in recent:
        info = command_result(db, rid)
        state = info.get("status",status)
        sections.append("<article><strong>"+_short(task)+"</strong><p>Máquina: "
                        +_short(device)+"</p><pre>"+_short(argv_raw)+"</pre>"
                        "<p>Estado: "+_short(state)+"</p>")
        if state == "queued":
            sections.append(_form(rid,"revoke",csrf,"Cancelar comando pendente","danger"))
        if state == "done":
            outcome = info.get("result",{})
            preview = json.dumps(outcome,ensure_ascii=False)[:8000]
            sections.append("<pre>"+_short(preview)+"</pre>")
        sections.append("</article>")
    from admin_plans import recent as recent_admin_plans
    plans=recent_admin_plans(db,limit=10)
    sections.append("<h2>Planos administrativos (somente prévia)</h2>")
    sections.append("<p class='muted'>Nenhum plano desta seção executa comandos. "
                    "Operações privilegiadas continuam desabilitadas até existir "
                    "um executor isolado e nova confirmação do proprietário.</p>")
    if not plans:
        sections.append("<p>Nenhum plano administrativo preparado.</p>")
    for plan_id,task,operation,target,description,risk,impact,validation,manifest_sha,created,expires,state,device in plans:
        sections.append("<article><strong>"+_short(task)+"</strong>"
                        "<p>Máquina: "+_short(device)+"</p>"
                        "<p>Operação: <code>"+_short(operation)+"</code></p>"
                        "<p>Recurso exato: <strong>"+_short(target)+"</strong></p>"
                        "<p>Descrição: "+_short(description)+"</p>"
                        "<p>Risco: "+_short(risk)+"</p>"
                        "<p>Impacto: "+_short(impact)+"</p>"
                        "<p>Verificação: "+_short(validation)+"</p>"
                        "<p>Estado: <strong>Prévia sem execução</strong></p>"
                        "<small>Manifesto SHA-256: "+_short(manifest_sha)+"</small>"
                        "</article>")
    sections.append("<h2>Autorizações ativas</h2>")
    if not active:sections.append("<p>Nenhuma autorização ativa.</p>")
    for req_id,task,device,expiry in active:
        sections.append("<article><strong>"+_short(task)+"</strong>"
                        "<p>Máquina: "+_short(device)+"</p>"
                        "<p>Expira em "+str(max(0,(expiry-now)//60))+" min</p>"
                        +_form(req_id,"revoke",csrf,"Revogar","danger")+"</article>")
    if os.environ.get("NEXO_PASSKEY_ENABLED","no").lower()=="yes":
        sections.append("<p><a class='button' href='/approve/passkeys'>Passkeys · confirmação crítica</a></p>")
    sections.append("<p><a class='button' href='/approve/audit'>Auditoria de comandos</a></p>")
    sections.append(_form("","logout",csrf,"Sair da conta"))
    return _layout("".join(sections))


def owner_audit_page(db):
    from command_audit import recent, verify
    from terminal_audit import recent as terminal_recent, verify as terminal_verify
    status=verify(db)
    remote_status=terminal_verify(db)
    pieces=["<p><a class='button' href='/approve'>Voltar ao painel</a></p>",
            "<h2>Auditoria de comandos · NEXO</h2>",
            "<h3>Comandos legados / jobs</h3>",
            "<p>Eventos registrados: "+str(status["events"])+"</p>"]
    if status["ok"]:
        pieces.append("<p>Integridade da cadeia SHA-256: verificada.</p>")
    else:
        pieces.append("<p><strong>ALERTA: histórico inconsistente no evento "
                      +_short(status["bad_event_id"])+"</strong></p>")
    pieces.append("<p class='muted'>Registros sem argumentos nem saída. "
                  "Esta cadeia detecta alterações acidentais, mas não substitui "
                  "uma cópia externa auditável.</p>")
    for event in recent(db,limit=20):
        pieces.append("<article><strong>"+_short(event["event"])+"</strong>"
                      "<p>Tarefa: "+_short(event["task_id"])+"</p>"
                      "<p>Máquina: "+_short(event["device_id"])+"</p>"
                      "<p>Data UTC (Unix): "+_short(event["occurred_at"])+"</p>"
                      "<p>Requisição: "+_short(event["request_id"])+"</p>"
                      "<small>SHA-256 do evento: "+_short(event["event_hash"])+"</small>"
                      "</article>")

    pieces.append("<h3>NEXO Remote · terminal</h3>"
                  "<p>Eventos registrados: "+str(remote_status["events"])+"</p>")
    if remote_status["ok"]:
        pieces.append("<p>Integridade da cadeia do terminal: verificada.</p>")
    else:
        pieces.append("<p><strong>ALERTA: auditoria do terminal inconsistente no evento "
                      +_short(remote_status["bad_event_id"])+"</strong></p>")
    pieces.append("<p class='muted'>O comando exato e representado por SHA-256. "
                  "A pre-visualizacao abaixo e limitada e mascara padroes comuns "
                  "de credenciais.</p>")
    for event in terminal_recent(db,limit=30):
        pieces.append("<article><strong>"+_short(event["event"])+"</strong>"
                      "<p>Risco: "+_short(event["risk"])+"</p>"
                      "<p>Comando: <code>"+_short(event["command"])+"</code></p>"
                      "<p>Máquina: "+_short(event["device_id"])+"</p>"
                      "<p>Data UTC (Unix): "+_short(event["occurred_at"])+"</p>"
                      "<small>SHA-256 do comando: "+_short(event["command_sha256"])+"</small><br>"
                      "<small>SHA-256 do evento: "+_short(event["event_hash"])+"</small>"
                      "</article>")
    return _layout("".join(pieces))


def _same_origin(request):
    """Reject positive cross-origin signals; permit header-stripping browsers.

    An authenticated owner session and an unguessable CSRF form token are
    *always* mandatory, including when browser privacy settings strip
    Origin, Referer and Sec-Fetch-* entirely. A conflicting explicit Origin,
    Referer or Fetch Metadata is refused instead of bypassed.
    """
    from urllib.parse import urlsplit

    def same_site(url):
        try:
            actual, expected = urlsplit(url), urlsplit(BASE)
            if actual.scheme != "https" or expected.scheme != "https":
                return False
            if actual.username or actual.password:
                return False
            return (actual.hostname or "").casefold() == (expected.hostname or "").casefold() and (actual.port or 443) == (expected.port or 443)
        except ValueError:
            return False

    origin = request.headers.get("origin", "").strip()
    if origin and origin != "null":
        if not same_site(origin):
            return False
    referer = request.headers.get("referer", "").strip()
    if referer and not same_site(referer):
        return False
    site = request.headers.get("sec-fetch-site", "").strip().lower()
    if site in ("cross-site", "same-site"):
        return False
    if site not in ("", "none", "same-origin"):
        return False
    # Origin: null or missing metadata is not proof of origin; the
    # session-bound CSRF token validated later remains the security gate.
    return True


def _parse_form(data):
    if len(data)>4096:
        raise ValueError("Form too large")
    fields=urllib.parse.parse_qs(data.decode("utf-8"),keep_blank_values=False,strict_parsing=True)
    if any(len(v)!=1 for v in fields.values()):
        raise ValueError("Repeated form input")
    return {k:v[0] for k,v in fields.items()}


def apply_action(db, *, action, request_id):
    if action not in ("approve","reject","revoke"):
        return False
    try:
        request_id=str(uuid.UUID(request_id))
    except (TypeError,ValueError):
        return False
    from command_requests import owner_action
    command_action=owner_action(db,action=action,request_id=request_id)
    if command_action is not None:
        return command_action
    init(db)
    db.execute("BEGIN IMMEDIATE")
    row=db.execute("""SELECT device_id,task_id,operations,valid_minutes,status,expires
       FROM nexo_portal_requests WHERE request_id=?""",(request_id,)).fetchone()
    if not row:
        db.execute("ROLLBACK")
        return False
    device,task,ops,minutes,status,expires=row
    if action in ("approve","reject"):
        if status!="pending" or expires<=int(time.time()):
            db.execute("ROLLBACK")
            return False
        if action=="approve":
            issue(db,owner_verified=True,device_id=device,task_id=task,
                  operations=ops.split(","),ttl_seconds=minutes*60)
        db.execute("UPDATE nexo_portal_requests SET status=? WHERE request_id=?",
                   ("approved" if action=="approve" else "rejected",request_id))
    else:
        if status!="approved":
            db.execute("ROLLBACK")
            return False
        revoke_task(db,device_id=device,task_id=task)
        db.execute("UPDATE nexo_portal_requests SET status='revoked' WHERE request_id=?",(request_id,))
    db.execute("COMMIT")
    return True


def attach(mcp):
    # Opt-in staged ceremony; does NOT change the ordinary owner approvals.
    if os.environ.get("NEXO_PASSKEY_ENABLED","no").lower()=="yes":
        from passkey_routes import attach as attach_passkeys
        attach_passkeys(mcp)

    @mcp.custom_route("/approve",methods=["GET"])
    async def home(request):
        if not ENABLED:
            return disabled()
        with closing(_db()) as db:
            session=get_session(db,request)
            if session is None:
                return page(owner_login_page())
            return page(owner_dashboard(db,session[0]))

    @mcp.custom_route("/approve/audit",methods=["GET"])
    async def audit_view(request):
        if not ENABLED:
            return disabled()
        with closing(_db()) as db:
            session=get_session(db,request)
            if session is None:
                return page(owner_login_page())
            return page(owner_audit_page(db))

    @mcp.custom_route("/approve/signed-out",methods=["GET"])
    async def signed_out(request):
        if not ENABLED:
            return disabled()
        return page(owner_login_page(logged_out=True))

    @mcp.custom_route("/approve/login",methods=["GET"])
    async def login(request):
        if not ENABLED:
            return disabled()
        with closing(_db()) as db:
            state=begin_login(db)
        url="https://github.com/login/oauth/authorize?"+urllib.parse.urlencode({
            "client_id":CLIENT_ID,"redirect_uri":CALLBACK,
            "scope":"read:user","state":state,
        })
        response=RedirectResponse(url,status_code=302,headers=HEADERS)
        response.set_cookie(LOGIN_COOKIE,state,max_age=300,secure=True,
                            httponly=True,samesite="lax",path="/")
        return response

    @mcp.custom_route("/approve/oauth/callback",methods=["GET"])
    async def callback(request):
        if not ENABLED:
            return disabled()
        state=request.query_params.get("state","")
        code=request.query_params.get("code","")
        with closing(_db()) as db:
            db.execute("BEGIN IMMEDIATE")
            valid=consume_login(db,state,request.cookies.get(LOGIN_COOKIE,""))
            db.execute("COMMIT")
        if not valid:
            return page(_layout("<p>Login expirado. Abra a página de autorização novamente.</p>"),403)
        try:
            import asyncio
            verified=await asyncio.to_thread(_github_exchange,code)
        except Exception:
            verified=False
        if not verified:
            return page(_layout("<p>Identidade não autorizada.</p>"),403)
        with closing(_db()) as db:
            session=begin_session(db)
        response=RedirectResponse("/approve",status_code=303,headers=HEADERS)
        response.delete_cookie(LOGIN_COOKIE,path="/")
        response.set_cookie(SESSION_COOKIE,session,max_age=SESSION_SECONDS,
                            secure=True,httponly=True,samesite="lax",path="/")
        return response

    @mcp.custom_route("/approve/action",methods=["POST"])
    async def action(request):
        if not ENABLED:
            return disabled()
        if not _same_origin(request):
            return page(_layout("<p>Origem da solicitação não confirmada. Atualize o painel e tente novamente.</p>"),403)
        if request.headers.get("content-type","").split(";")[0].strip().lower() != "application/x-www-form-urlencoded":
            return page(_layout("<p>Formato de formulário inválido.</p>"),415)
        try:
            fields=_parse_form(await request.body())
        except (UnicodeError,ValueError):
            return page("Bad form",400)
        with closing(_db()) as db:
            session=get_session(db,request)
            if session is None:
                return RedirectResponse("/approve",status_code=303,headers=HEADERS)
            if not hmac.compare_digest(fields.get("csrf",""),session[0]):
                return page(_layout("<p>Validação da sessão expirou. Atualize a página de autorizações e tente novamente.</p>"),403)
            what=fields.get("action","")
            if what=="logout":
                db.execute("DELETE FROM nexo_portal_sessions_v2 WHERE session_hash=?",
                           (_hash(request.cookies[SESSION_COOKIE]),))
                # Do NOT start GitHub OAuth here: an active GitHub session
                # would otherwise immediately sign the owner into NEXO again.
                response=RedirectResponse("/approve/signed-out",status_code=303,headers=HEADERS)
                response.delete_cookie(SESSION_COOKIE,path="/",secure=True,httponly=True,samesite="lax")
                response.delete_cookie(LOGIN_COOKIE,path="/",secure=True,httponly=True,samesite="lax")
                return response
            if not apply_action(db,action=what,request_id=fields.get("request_id","")):
                return page("Request expired or unavailable",409)
        return RedirectResponse("/approve",status_code=303,headers=HEADERS)
