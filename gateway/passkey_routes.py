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

ENABLED = os.environ.get("NEXO_PASSKEY_ENABLED","no").lower()=="yes"
MAX_BODY = 16500
PASSKEY_CSP = ("default-src 'none'; style-src 'unsafe-inline'; "
               "script-src 'self'; connect-src 'self'; form-action 'self'; "
               "base-uri 'none'; frame-ancestors 'none'")
JS_SOURCE = "const utf8 = new TextEncoder();\nconst decode = str => {\n  const s = str.replace(/-/g, \"+\").replace(/_/g, \"/\");\n  const binary = atob(s.padEnd(Math.ceil(s.length / 4) * 4, \"=\"));\n  return Uint8Array.from(binary, c => c.charCodeAt(0));\n};\nconst encode = raw => {\n  if (raw == null) return null;\n  let output = \"\";\n  for (const byte of new Uint8Array(raw)) output += String.fromCharCode(byte);\n  return btoa(output).replace(/\\+/g, \"-\").replace(/\\//g, \"_\").replace(/=+$/, \"\");\n};\nconst csrf = document.querySelector('meta[name=\"nexo-csrf\"]')?.content ?? \"\";\nconst info = document.getElementById(\"passkey-result\");\nconst setInfo = msg => { if (info) info.textContent = msg; };\nasync function action(payload) {\n  const res = await fetch(\"/approve/passkeys/api\", {\n    method: \"POST\", credentials: \"same-origin\",\n    headers: { \"Content-Type\": \"application/json\", \"X-NEXO-CSRF\": csrf },\n    body: JSON.stringify(payload),\n  });\n  if (!res.ok) throw Error(\"Sessão ou confirmação indisponível (\" + res.status + \")\");\n  const data = await res.json();\n  if (data.error) throw Error(data.error);\n  return data;\n}\nfunction creationOptions(opts) {\n  opts.challenge = decode(opts.challenge);\n  opts.user.id = decode(opts.user.id);\n  if (opts.excludeCredentials)\n    opts.excludeCredentials.forEach(item => { item.id = decode(item.id); });\n  return opts;\n}\nfunction assertionOptions(opts) {\n  opts.challenge = decode(opts.challenge);\n  if (opts.allowCredentials)\n    opts.allowCredentials.forEach(item => { item.id = decode(item.id); });\n  return opts;\n}\nconst register = document.getElementById(\"register-passkey\");\nif (register) register.addEventListener(\"click\", async () => {\n  register.disabled = true;\n  try {\n    const secret = document.getElementById(\"bootstrap-token\");\n    const value = secret.value;\n    secret.value = \"\";\n    const started = await action({ action:\"begin_enrollment\", bootstrap_token:value });\n    const credential = await navigator.credentials.create({\n      publicKey:creationOptions(started.options),\n    });\n    if (!credential) throw Error(\"Cadastro cancelado pelo autenticador\");\n    const response = {\n      id:credential.id, rawId:encode(credential.rawId), type:credential.type,\n      response: {\n        attestationObject:encode(credential.response.attestationObject),\n        clientDataJSON:encode(credential.response.clientDataJSON),\n        transports:credential.response.getTransports?.() ?? [],\n      },\n      clientExtensionResults:credential.getClientExtensionResults?.() ?? {},\n      authenticatorAttachment:credential.authenticatorAttachment ?? null,\n    };\n    const completed = await action({\n      action:\"complete_enrollment\", ceremony_id:started.ceremony_id, response,\n    });\n    setInfo(completed.enrolled ? \"Passkey cadastrada para validação de identidade. Execução administrativa continua desabilitada.\" : \"Cadastro indisponível\");\n  } catch (error) { setInfo(error.message || \"Falha no cadastro\"); }\n  finally { register.disabled = false; }\n});\ndocument.querySelectorAll(\"[data-passkey-plan]\").forEach(button => {\n  button.addEventListener(\"click\", async () => {\n    button.disabled = true;\n    try {\n      const started = await action({\n        action:\"begin_stepup\", plan_id:button.dataset.passkeyPlan,\n      });\n      const credential = await navigator.credentials.get({\n        publicKey:assertionOptions(started.options),\n      });\n      if (!credential) throw Error(\"Confirmação cancelada pelo autenticador\");\n      const response = {\n        id:credential.id, rawId:encode(credential.rawId), type:credential.type,\n        response: {\n          authenticatorData:encode(credential.response.authenticatorData),\n          clientDataJSON:encode(credential.response.clientDataJSON),\n          signature:encode(credential.response.signature),\n          userHandle:encode(credential.response.userHandle),\n        },\n        clientExtensionResults:credential.getClientExtensionResults?.() ?? {},\n      };\n      const completed = await action({\n        action:\"complete_stepup\", ceremony_id:started.ceremony_id, response,\n      });\n      setInfo(completed.verified\n        ? \"Identidade confirmada para esta prévia. Nenhuma operação foi executada.\"\n        : \"Não foi possível confirmar\");\n    } catch (error) { setInfo(error.message || \"Confirmação falhou\"); }\n    finally { button.disabled = false; }\n  });\n});\n"


def _json(payload,status=200):
    headers=dict(portal.HEADERS)
    headers["Content-Security-Policy"]=PASSKEY_CSP
    return JSONResponse(payload,status_code=status,headers=headers)


def page(db,csrf):
    from admin_plans import recent as recent_plans
    rows=recent_plans(db,limit=10)
    now=__import__("time").time()
    pieces=[
        '<meta name="nexo-csrf" content="'+html.escape(csrf,quote=True)+'">',
        '<a class="button" href="/approve">Voltar ao painel</a>',
        '<h2>Passkey — confirmação independente</h2>',
        '<p>O cadastro inicial exige o segredo gerado no terminal da VPS. '
        'Um login GitHub, sozinho, não permite cadastrar uma passkey.</p>',
        '<article><label for="bootstrap-token">Segredo inicial de cadastro</label>'
        '<input id="bootstrap-token" autocomplete="off" type="password" '
        'style="width:100%;padding:12px;box-sizing:border-box;margin:10px 0">'
        '<button id="register-passkey" type="button">Cadastrar passkey</button>'
        '</article>',
        '<h2>Confirmação para planos administrativos</h2>',
        '<p class="muted">A confirmação nesta tela NÃO executa reinícios, '
        'atualizações nem outras ações privilegiadas. '
        'O broker independente ainda não foi habilitado.</p>',
    ]
    count=0
    for plan_id,task,op,target,description,risk,impact,validation,mhash,created,expires,state,device in rows:
        if expires<=now or state!="preview_only":
            continue
        count+=1
        pieces.append('<article><strong>'+html.escape(task)+'</strong>'
                      '<p>Máquina: '+html.escape(device)+'</p>'
                      '<p>Operação: '+html.escape(op)+'</p>'
                      '<p>Recurso: '+html.escape(target)+'</p>'
                      '<p>Impacto: '+html.escape(impact)+'</p>'
                      '<button type="button" data-passkey-plan="'+html.escape(plan_id,quote=True)
                      +'">Confirmar identidade (somente prévia)</button></article>')
    if not count:
        pieces.append('<p>Nenhum plano vigente aguardando confirmação.</p>')
    pieces.append('<p id="passkey-result" role="status" aria-live="polite"></p>')
    pieces.append('<script src="/approve/passkeys/app.js" defer></script>')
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
                if action=="begin_enrollment" and set(obj)=={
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
                else:
                    return _json({"error":"Unsupported action"},400)
            except (ValueError,ImportError):
                return _json({"error":"Passkey service not configured"},503)
        return _json(result,status=400 if "error" in result else 200)
