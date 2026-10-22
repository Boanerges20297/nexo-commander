"""Opt-in, owner-session-bound WebAuthn UI and API (staging only).

Server session+CSRF is mandatory on every POST; bootstrap is external; no
root operation, broker access or implicit admin approval can occur here.
"""
import hmac
import html
import json
import os
from contextlib import closing

from starlette.responses import HTMLResponse, JSONResponse, Response

import approval_portal as portal
import passkey_stepup as security
import broker_passkey_bridge as broker_bridge
import root_sessions

ENABLED = os.environ.get("NEXO_PASSKEY_ENABLED","no").lower()=="yes"
MAX_BODY = 16500
PASSKEY_CSP = ("default-src 'none'; style-src 'unsafe-inline'; "
               "script-src 'self'; connect-src 'self'; form-action 'self'; "
               "base-uri 'none'; frame-ancestors 'none'")
from pathlib import Path
JS_SOURCE = Path(__file__).with_name("passkey_browser.js").read_text(encoding="utf-8")


def _json(payload,status=200):
    headers=dict(portal.HEADERS)
    headers["Content-Security-Policy"]=PASSKEY_CSP
    return JSONResponse(payload,status_code=status,headers=headers)


def page(db,csrf):
    from admin_plans import recent as recent_plans
    import time
    rows=recent_plans(db,limit=10)
    now=time.time()
    status=security.owner_status(db)
    pieces=[
        '<meta name="nexo-csrf" content="'+html.escape(csrf,quote=True)+'">',
        '<a class="button" href="/approve">← Voltar ao painel</a>',
        '<h2>Passkey — confirmação independente</h2>',
        '<p>O NEXO só considera o cadastro concluído após validar a chave '
        'e gravá-la no servidor. A confirmação do Android, sozinha, não basta.</p>',
        '<article id="passkey-registration" aria-labelledby="enroll-title">',
        '<h3 id="enroll-title">Estado da passkey</h3>',
    ]
    if status["enrolled"]:
        pieces.append(
            '<p id="enrollment-state" role="status" '
            'style="font-weight:700;color:#b1f2cd">'
            '✓ Passkey cadastrada e confirmada no servidor.</p>'
            '<p id="enrollment-feedback" tabindex="-1" role="status">'
            'Não é necessário cadastrar outra. Operações administrativas '
            'continuam bloqueadas.</p>')
    else:
        enabled=status["can_enroll"]
        pieces.append(
            '<p id="enrollment-state" role="status" '
            'style="font-weight:700;color:#eaf0ff">'
            'Passkey ainda NÃO cadastrada no servidor.</p>')
        if enabled:
            pieces.append(
                '<div id="enrollment-form">'
                '<p class="muted">Use o segredo inicial gerado na VPS. '
                'Não é o código do GitHub. Não envie o segredo por mensagens.</p>'
                '<label for="bootstrap-token">Segredo inicial de cadastro</label>'
                '<input id="bootstrap-token" autocomplete="off" '
                'autocapitalize="off" spellcheck="false" '
                'type="password" style="width:100%;padding:12px;'
                'box-sizing:border-box;margin:10px 0;font-size:16px">'
                '<button id="register-passkey" type="button">'
                'Cadastrar passkey</button></div>'
                '<p id="enrollment-feedback" role="status" tabindex="-1" '
                'style="font-weight:650;margin-top:16px">'
                'Aguardando confirmação do servidor.</p>')
        else:
            pieces.append(
                '<p id="enrollment-feedback" role="alert" tabindex="-1" '
                'style="font-weight:700;color:#ffc8c8">'
                'Nenhum cadastro confirmado; novas tentativas indisponíveis. '
                'É necessária recuperação supervisionada na VPS.</p>')
    pieces.append('</article>')
    pieces.extend([
        '<h2>Teste de assinatura no celular</h2>',
        '<p class="muted">Uma confirmação biométrica por tarefa. '
        'O broker verifica a assinatura e NÃO reinicia nenhum serviço '
        'nem concede acesso administrativo.</p>',
    ])
    if broker_bridge.ENABLED:
        broker_bridge.init(db)
        confirmed={r[0] for r in db.execute(
            "SELECT DISTINCT plan_id FROM nexo_broker_web_ceremonies "
            "WHERE verified_at IS NOT NULL")}
    else:
        confirmed=set()
    active=[r for r in rows if r[10]>now and r[11]=="preview_only"]
    for index,row in enumerate(active):
        plan_id,task,op,target,description,risk,impact,validation,mhash,created,expires,state,device=row
        if index==1:
            pieces.append('<details style="margin-top:14px">'
                          '<summary>Outros testes ativos ('+str(len(active)-1)+')</summary>')
        done=plan_id in confirmed
        pieces.append('<article><strong>'+html.escape(task)+'</strong>'
                      '<p>Máquina: '+html.escape(device)+'</p>'
                      '<p>Operação de referência: <code>'+html.escape(op)
                      +' → '+html.escape(target)+'</code></p>'
                      '<p class="muted">Somente validação de identidade. '
                      'Nenhuma operação será executada.</p>')
        if done:
            pieces.append('<p data-plan-feedback role="status" tabindex="-1" '
                          'aria-live="polite" style="color:#b1f2cd;font-weight:700">'
                          '✓ Assinatura confirmada pelo broker. '
                          'Teste concluído; nenhuma operação executada.</p>')
        else:
            attr='data-broker-plan' if broker_bridge.ENABLED else 'data-passkey-plan'
            label='Validar biometria no broker (teste)' if broker_bridge.ENABLED else 'Confirmar identidade (somente prévia)'
            pieces.append('<button type="button" '+attr+'="'
                          +html.escape(plan_id,quote=True)+'">'
                          +label+'</button>'
                          '<p data-plan-feedback role="status" tabindex="-1" '
                          'aria-live="polite" style="font-weight:650;margin-top:12px">'
                          'Aguardando validação. Nenhuma operação foi executada.'
                          '</p>')
        pieces.append('</article>')
    if len(active)>1:
        pieces.append('</details>')
    if not active:
        pieces.append('<p>Nenhum teste ativo. Solicite uma nova tarefa de '
                      'validação para testar a biometria.</p>')
    requests=root_sessions.pending(db)
    pieces.append('<h3 id="root-sessions">Sessões administrativas NEXO</h3>')
    if not requests:
        pieces.append('<p>Não há sessões root aguardando autorização biométrica.</p>')
    for req in requests:
        registered=db.execute(
            "SELECT hostname FROM devices WHERE device_id=? AND revoked=0",
            (req["device_id"],)).fetchone()
        hostname=html.escape(registered[0] if registered else req["device_id"])
        pieces.append('<article><strong>Solicitação de terminal root</strong>'
                      '<p>Máquina: '+hostname+' · identidade: root (UID 0)</p>'
                      '<p>Acesso por 15 minutos, revogável, com auditoria. '
                      'Operações críticas continuam exigindo confirmação individual.</p>'
                      '<button type="button" data-root-request="'
                      +html.escape(req["request_id"],quote=True)
                      +'">Autorizar sessão root com passkey</button>'
                      '<p data-plan-feedback role="status" tabindex="-1"></p>'
                      '</article>')
    for device_id in root_sessions.configured_devices():
        registered=db.execute(
            "SELECT hostname FROM devices WHERE device_id=? AND revoked=0",
            (device_id,)).fetchone()
        if not registered:
            continue
        name=html.escape(registered[0])
        attribute=' id="revoke-root"' if device_id==root_sessions.ROOT_DEVICE else ''
        pieces.append('<button type="button"'+attribute+' data-root-revoke="'
                      +html.escape(device_id,quote=True)+'">Revogar root: '
                      +name+'</button>')
    pieces.append('<p id="root-result" role="status" tabindex="-1"></p>')
    pieces.append('<p id="passkey-result" role="status" tabindex="-1" '
                  'aria-live="polite" hidden></p>')
    pieces.append('<script src="/approve/passkeys/app.js" defer></script>')
    pieces.append('<noscript>Ative o JavaScript para cadastrar a passkey.</noscript>')
    return portal._layout("".join(pieces))


def attach(mcp):
    @mcp.custom_route("/approve/passkeys",methods=["GET"])
    async def view(request):
        if not ENABLED or not portal.ENABLED:
            return portal.disabled()
        with closing(portal._db()) as db:
            session=portal.get_session(db,request)
            if session is None:
                return portal.page(portal.owner_login_page())
            return HTMLResponse(page(db,session[0]),headers={
                **portal.HEADERS,"Content-Security-Policy":PASSKEY_CSP})

    @mcp.custom_route("/approve/passkeys/app.js",methods=["GET"])
    async def browser_script(request):
        if not ENABLED or not portal.ENABLED:
            return portal.disabled()
        return Response(JS_SOURCE,media_type="application/javascript",
                        headers={**portal.HEADERS,"Content-Security-Policy":"default-src 'none'"})

    @mcp.custom_route("/approve/passkeys/api",methods=["POST"])
    async def api(request):
        if not ENABLED or not portal.ENABLED:
            return portal.disabled()
        if not portal._same_origin(request):
            return _json({"error":"Cross-origin request denied"},403)
        if request.headers.get("content-type","").split(";")[0].lower()!="application/json":
            return _json({"error":"JSON content required"},415)
        with closing(portal._db()) as db:
            session=portal.get_session(db,request)
            if session is None:
                return _json({"error":"Owner session expired"},401)
            csrf=request.headers.get("x-nexo-csrf","")
            if not hmac.compare_digest(csrf,session[0]):
                return _json({"error":"Session CSRF validation failed"},403)
            body=await request.body()
            if len(body)>MAX_BODY:
                return _json({"error":"Request too large"},413)
            try:
                obj=json.loads(body.decode("utf-8"))
            except (ValueError,UnicodeError):
                return _json({"error":"Invalid JSON"},400)
            if not isinstance(obj,dict):
                return _json({"error":"Invalid request"},400)
            session_hash=portal._hash(request.cookies[portal.SESSION_COOKIE])
            action=obj.get("action")
            try:
                if action=="status" and set(obj)=={"action"}:
                    result=security.owner_status(db)
                elif action=="begin_enrollment" and set(obj)=={
                        "action","bootstrap_token"}:
                    result=security.begin_enrollment(
                        db,session_hash,obj["bootstrap_token"])
                elif action=="complete_enrollment" and set(obj)=={
                        "action","ceremony_id","response"}:
                    result=security.complete_enrollment(
                        db,session_hash,obj["ceremony_id"],obj["response"])
                elif action=="begin_stepup" and set(obj)=={"action","plan_id"}:
                    result=security.begin_stepup(
                        db,session_hash,obj["plan_id"])
                elif action=="complete_stepup" and set(obj)=={
                        "action","ceremony_id","response"}:
                    result=security.complete_stepup(
                        db,session_hash,obj["ceremony_id"],obj["response"])
                elif action=="begin_root_session" and set(obj)=={
                        "action","request_id"}:
                    result=root_sessions.begin(
                        db,session_hash,obj["request_id"])
                elif action=="complete_root_session" and set(obj)=={
                        "action","challenge_id","response"}:
                    result=root_sessions.complete(
                        db,session_hash,obj["challenge_id"],obj["response"])
                elif action=="revoke_root" and set(obj) in (
                        {"action"},{"action","device_id"}):
                    # A one-device revocation cannot affect a different VPS.
                    result=root_sessions.revoke(
                        db,obj.get("device_id",root_sessions.ROOT_DEVICE))
                elif action=="begin_broker_proof" and set(obj)=={"action","plan_id"}:
                    result=await broker_bridge.begin(session_hash,obj["plan_id"])
                elif action=="complete_broker_proof" and set(obj)=={
                        "action","challenge_id","response"}:
                    result=await broker_bridge.complete(
                        session_hash,obj["challenge_id"],obj["response"])
                else:
                    return _json({"error":"Unsupported action"},400)
            except (ValueError,ImportError):
                return _json({"error":"Passkey service not configured"},503)
        return _json(result,status=400 if "error" in result else 200)
