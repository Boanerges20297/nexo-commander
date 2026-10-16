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
import readonly_exec_bridge as readonly_bridge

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


def page(db,csrf,session_hash=None):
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
    readonly_done=readonly_bridge.completed(db) if readonly_bridge.ENABLED else {}
    readonly_pending={}
    if readonly_bridge.ENABLED and session_hash:
        readonly_bridge.init(db)
        readonly_pending={p:c for p,c in db.execute(
            """SELECT plan_id,challenge_id FROM nexo_readonly_web_ceremonies
            WHERE session_hash=? AND consumed=1 AND completed_at IS NULL
            AND pending_job_id IS NOT NULL""",(session_hash,))}
    active=[r for r in rows if r[10]>now and r[11]=="preview_only"]
    for index,row in enumerate(active):
        plan_id,task,op,target,description,risk,impact,validation,mhash,created,expires,state,device=row
        if index==1:
            pieces.append('<details style="margin-top:14px">'
                          '<summary>Outros testes ativos ('+str(len(active)-1)+')</summary>')
        is_readonly=(op,target)==readonly_bridge.SCOPE and readonly_bridge.ENABLED
        done=plan_id in confirmed
        pieces.append('<article><strong>'+html.escape(task)+'</strong>'
                      '<p>Máquina: '+html.escape(device)+'</p>'
                      '<p>Operação: <code>'+html.escape(op)
                      +' → '+html.escape(target)+'</code></p>')
        if is_readonly:
            pieces.append('<p class="muted">Com sua confirmação biométrica, '
                          'executará somente <code>git status</code> (leitura). '
                          'Nenhum arquivo será alterado e nenhum serviço será reiniciado.</p>')
            if plan_id in readonly_done:
                pieces.append('<p data-plan-feedback role="status" tabindex="-1" '
                              'style="color:#b1f2cd;font-weight:700">'
                              '✓ Consulta somente leitura concluída após validação biométrica.'
                              '</p>')
            elif plan_id in readonly_pending:
                pieces.append('<p data-readonly-pending="'
                              +html.escape(readonly_pending[plan_id],quote=True)
                              +'" data-plan-feedback role="status" tabindex="-1">'
                              'Aguardando confirmação do broker. '
                              'Nenhuma nova autorização será enviada.</p>')
            else:
                pieces.append('<button type="button" data-readonly-plan="'
                              +html.escape(plan_id,quote=True)+'">'
                              'Autorizar consulta Git (biometria)</button>'
                              '<p data-plan-feedback role="status" tabindex="-1" '
                              'aria-live="polite">Aguardando sua confirmação. '
                              'Nenhum comando foi executado.</p>')
        else:
            pieces.append('<p class="muted">Somente validação de identidade. '
                          'Nenhuma operação será executada.</p>')
        if not is_readonly and done:
            pieces.append('<p data-plan-feedback role="status" tabindex="-1" '
                          'aria-live="polite" style="color:#b1f2cd;font-weight:700">'
                          '✓ Assinatura confirmada pelo broker. '
                          'Teste concluído; nenhuma operação executada.</p>')
        elif not is_readonly:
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
            return HTMLResponse(page(db,session[0],
                portal._hash(request.cookies[portal.SESSION_COOKIE])),headers={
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
                elif action=="begin_broker_proof" and set(obj)=={"action","plan_id"}:
                    result=await broker_bridge.begin(session_hash,obj["plan_id"])
                elif action=="complete_broker_proof" and set(obj)=={
                        "action","challenge_id","response"}:
                    result=await broker_bridge.complete(
                        session_hash,obj["challenge_id"],obj["response"])
                elif action=="begin_readonly" and set(obj)=={"action","plan_id"}:
                    result=await readonly_bridge.begin(session_hash,obj["plan_id"])
                elif action=="complete_readonly" and set(obj)=={
                        "action","challenge_id","response"}:
                    result=await readonly_bridge.finish(
                        session_hash,obj["challenge_id"],obj["response"])
                elif action=="readonly_status" and set(obj)=={
                        "action","challenge_id"}:
                    result=readonly_bridge.status(
                        session_hash,obj["challenge_id"])
                else:
                    return _json({"error":"Unsupported action"},400)
            except (ValueError,ImportError):
                return _json({"error":"Passkey service not configured"},503)
        return _json(result,status=400 if "error" in result else 200)
