"use strict";
/* NEXO owner passkeys — same-origin only. No localStorage and no admin execution. */
const csrf = document.querySelector('meta[name="nexo-csrf"]')?.content ?? "";
const feedback = document.getElementById("enrollment-feedback");
const state = document.getElementById("enrollment-state");
const register = document.getElementById("register-passkey");
const form = document.getElementById("enrollment-form");
const secretInput = document.getElementById("bootstrap-token");
const confirmation = document.getElementById("passkey-result");

function report(element, message, type = "info") {
  if (!element) return;
  element.textContent = message;
  element.hidden = false;
  element.setAttribute("role", type === "error" ? "alert" : "status");
  element.style.color = type === "error" ? "#ffc8c8" :
    type === "success" ? "#b1f2cd" : "#eaf0ff";
  element.style.fontWeight = type === "error" || type === "success" ? "700" : "400";
}
function explain(error) {
  const value = String(error?.message || error || "Falha desconhecida");
  if (value.includes("Bootstrap verification refused"))
    return "O segredo não conferiu. Copie exatamente o código gerado no terminal da VPS, sem espaços extras. O cadastro não foi concluído.";
  if (value.includes("Passkey enrollment unavailable"))
    return "Cadastro indisponível. Já existe uma passkey ou o limite de tentativas foi atingido. Consulte o estado abaixo; não gere novo segredo.";
  if (value.includes("WebAuthn registration verification failed"))
    return "O NEXO recusou a validação da passkey. Mesmo que o Android tenha mostrado sucesso, ela NÃO foi cadastrada no servidor.";
  if (value.includes("Enrollment ceremony expired"))
    return "O cadastro expirou ou a sessão mudou. Entre novamente e confira o estado antes de tentar.";
  if (value.includes("Owner session expired"))
    return "Sessão do GitHub no NEXO expirou. Entre novamente pelo painel.";
  if (value.includes("Too many active ceremonies"))
    return "Há muitos cadastros pendentes. Aguarde alguns minutos e atualize a página.";
  if (value.includes("Plan already challenged"))
    return "Este teste já recebeu um desafio de segurança e não pode ser repetido. Solicite uma nova tarefa; sua passkey continua válida.";
  if (value.includes("Expired or unavailable VPS maintenance plan") ||
      value.includes("Plan changed or expired"))
    return "Este teste expirou. Solicite uma nova tarefa de validação.";
  if (value.includes("Owner proof expired or already submitted"))
    return "O desafio expirou ou já foi utilizado. Solicite uma nova tarefa para tentar novamente.";
  if (value.includes("Independent broker WebAuthn verification refused"))
    return "O broker não validou a assinatura. Nenhuma operação foi executada; solicite uma nova tarefa.";
  if (value.includes("Broker unavailable") || value.includes("Broker verification unavailable"))
    return "Não foi possível falar com o broker. Nada foi executado. Tente mais tarde com uma nova tarefa.";
  if (error?.name === "NotAllowedError")
    return "Confirmação cancelada ou expirada no Android. Nenhuma passkey foi cadastrada.";
  if (error?.name === "SecurityError")
    return "Este navegador não permite WebAuthn neste contexto. Abra o NEXO diretamente no Chrome, por HTTPS.";
  return value;
}
async function api(payload) {
  const response = await fetch("/approve/passkeys/api", {
    method: "POST",
    credentials: "same-origin",
    cache: "no-store",
    headers: { "Content-Type": "application/json", "X-NEXO-CSRF": csrf },
    body: JSON.stringify(payload),
  });
  let body;
  try { body = await response.json(); }
  catch { throw new Error("O NEXO não retornou uma resposta válida."); }
  if (!response.ok || body.error)
    throw new Error(body.error || "O NEXO recusou o pedido (HTTP " + response.status + ").");
  return body;
}
function decode(value) {
  if (typeof value !== "string") throw new Error("Desafio WebAuthn inválido.");
  const b64 = value.replace(/-/g, "+").replace(/_/g, "/");
  return Uint8Array.from(atob(b64.padEnd(Math.ceil(b64.length / 4) * 4, "=")),
                         c => c.charCodeAt(0));
}
function encode(raw) {
  if (raw == null) return null;
  let bytes = "";
  for (const b of new Uint8Array(raw)) bytes += String.fromCharCode(b);
  return btoa(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function creationOptions(options) {
  options.challenge = decode(options.challenge);
  options.user.id = decode(options.user.id);
  for (const item of options.excludeCredentials || []) item.id = decode(item.id);
  return options;
}
function assertionOptions(options) {
  options.challenge = decode(options.challenge);
  for (const item of options.allowCredentials || []) item.id = decode(item.id);
  return options;
}
function showServerState(status, successMessage = "") {
  if (!state) return;
  if (status.enrolled) {
    state.textContent = "✓ Passkey cadastrada e confirmada no servidor.";
    state.style.color = "#b1f2cd";
    if (form) form.hidden = true;
    report(feedback, successMessage ||
      "A chave pública foi registrada com sucesso. Operações administrativas continuam desabilitadas.", "success");
  } else if (!status.can_enroll) {
    state.textContent = "Passkey NÃO cadastrada.";
    state.style.color = "#ffc8c8";
    if (form) form.hidden = true;
    report(feedback, "O cadastro não foi concluído e novas tentativas estão indisponíveis. Não gere outro segredo: é necessária recuperação supervisionada na VPS.", "error");
  } else {
    state.textContent = "Passkey ainda NÃO cadastrada no servidor.";
    state.style.color = "#eaf0ff";
    if (form) form.hidden = false;
  }
}
async function refreshStatus() {
  const status = await api({ action: "status" });
  showServerState(status);
  return status;
}
if (state) {
  refreshStatus().catch(error => report(feedback,
    "Não foi possível consultar o estado do NEXO: " + explain(error), "error"));
}
if (register) register.addEventListener("click", async () => {
  if (!navigator.credentials?.create || !window.PublicKeyCredential) {
    report(feedback, "Este navegador não oferece WebAuthn. Abra a página no Chrome atualizado do Android.", "error");
    return;
  }
  const token = secretInput?.value?.trim() || "";
  if (token.length < 40 || token.length > 100) {
    report(feedback, "Informe o segredo completo gerado no terminal da VPS (não é o código do GitHub).", "error");
    return;
  }
  register.disabled = true;
  register.setAttribute("aria-busy", "true");
  const old = register.textContent;
  register.textContent = "Validando segredo...";
  if (secretInput) secretInput.value = "";
  report(feedback, "Verificando o segredo com o servidor...");
  try {
    const existing = await api({ action: "status" });
    if (existing.enrolled) { showServerState(existing); return; }
    if (!existing.can_enroll) throw new Error("Passkey enrollment unavailable");
    const started = await api({ action: "begin_enrollment", bootstrap_token: token });
    register.textContent = "Aguardando biometria...";
    report(feedback, "Segredo aceito. Confirme a criação da passkey no Android. Depois o NEXO ainda precisa validar o cadastro.");
    const credential = await navigator.credentials.create({
      publicKey: creationOptions(started.options),
    });
    if (!credential) throw new Error("Cadastro cancelado pelo Android.");
    register.textContent = "Confirmando no servidor...";
    report(feedback, "Android confirmado. Verificando a assinatura e gravando a chave pública no NEXO...");
    const response = {
      id: credential.id, rawId: encode(credential.rawId), type: credential.type,
      response: {
        attestationObject: encode(credential.response.attestationObject),
        clientDataJSON: encode(credential.response.clientDataJSON),
        transports: credential.response.getTransports?.() ?? [],
      },
      clientExtensionResults: credential.getClientExtensionResults?.() ?? {},
      authenticatorAttachment: credential.authenticatorAttachment ?? null,
    };
    const result = await api({
      action: "complete_enrollment", ceremony_id: started.ceremony_id, response,
    });
    if (!result.enrolled) throw new Error("O NEXO não confirmou o cadastro.");
    const verified = await api({ action: "status" });
    if (!verified.enrolled) throw new Error("O servidor ainda não registrou a passkey.");
    showServerState(verified, "Passkey cadastrada com sucesso! O NEXO confirmou o registro no banco de dados. Não é necessário cadastrar outra.");
    feedback?.focus();
  } catch (error) {
    report(feedback, explain(error), "error");
    try {
      const actual = await api({ action: "status" });
      if (actual.enrolled) showServerState(actual);
      else if (!actual.can_enroll) showServerState(actual);
    } catch {}
    feedback?.focus();
  } finally {
    register.disabled = false;
    register.removeAttribute("aria-busy");
    register.textContent = old;
  }
});
function feedbackFor(button) {
  return button.closest("article")?.querySelector("[data-plan-feedback]") || confirmation;
}
document.querySelectorAll("[data-passkey-plan]").forEach(button => {
  button.addEventListener("click", async () => {
    const confirmation = feedbackFor(button);
    if (!navigator.credentials?.get) {
      report(confirmation, "O navegador não suporta autenticação WebAuthn.", "error");
      return;
    }
    button.disabled = true;
    let verified = false;
    const old = button.textContent;
    button.textContent = "Aguardando biometria...";
    try {
      const started = await api({
        action: "begin_stepup", plan_id: button.dataset.passkeyPlan,
      });
      report(confirmation, "Confirme sua identidade no Android. Nenhum serviço será reiniciado.");
      const credential = await navigator.credentials.get({
        publicKey: assertionOptions(started.options),
      });
      if (!credential) throw new Error("Confirmação cancelada pelo Android.");
      button.textContent = "Validando assinatura...";
      const response = {
        id: credential.id, rawId: encode(credential.rawId), type: credential.type,
        response: {
          authenticatorData: encode(credential.response.authenticatorData),
          clientDataJSON: encode(credential.response.clientDataJSON),
          signature: encode(credential.response.signature),
          userHandle: encode(credential.response.userHandle),
        },
        clientExtensionResults: credential.getClientExtensionResults?.() ?? {},
      };
      const completed = await api({
        action: "complete_stepup", ceremony_id: started.ceremony_id, response,
      });
      if (!completed.verified) throw new Error("A confirmação não foi validada.");
      report(confirmation, "✓ Identidade confirmada por passkey. Este é apenas um teste: nenhuma operação administrativa foi executada.", "success");
      verified = true;
      button.textContent = "Identidade validada ✓";
      confirmation?.focus();
    } catch (error) {
      report(confirmation, explain(error), "error");
      confirmation?.focus();
    } finally {
      if (!verified) {
        button.disabled = false;
        button.textContent = old;
      }
    }
  });
});

/* Independent broker proof: a second WebAuthn signature, not a maintenance grant.
   This button exists only when the owner explicitly enabled the proof-only
   broker bridge in the Gateway configuration. */
document.querySelectorAll("[data-broker-plan]").forEach(button => {
  button.addEventListener("click", async () => {
    const confirmation = feedbackFor(button);
    if (!navigator.credentials?.get || !window.PublicKeyCredential) {
      report(confirmation, "Este navegador não permite testar a passkey.", "error");
      return;
    }
    const old = button.textContent;
    let verified = false;
    button.disabled = true;
    button.setAttribute("aria-busy", "true");
    button.textContent = "Solicitando desafio ao broker...";
    try {
      const started = await api({
        action: "begin_broker_proof",
        plan_id: button.dataset.brokerPlan,
      });
      if (started.executable !== false || !started.options?.challenge)
        throw new Error("Desafio inválido recebido do broker");
      report(confirmation,
        "O broker gerou um desafio para " + started.plan.operation +
        " em " + started.plan.target +
        ". Confirme no Android. NÃO será executada nenhuma operação.");
      button.textContent = "Aguardando passkey...";
      const credential = await navigator.credentials.get({
        publicKey: assertionOptions(started.options),
      });
      if (!credential) throw new Error("Confirmação cancelada no Android.");
      button.textContent = "Broker validando assinatura...";
      const response = {
        id: credential.id, rawId: encode(credential.rawId),
        type: credential.type,
        response: {
          authenticatorData: encode(credential.response.authenticatorData),
          clientDataJSON: encode(credential.response.clientDataJSON),
          signature: encode(credential.response.signature),
          userHandle: encode(credential.response.userHandle),
        },
        clientExtensionResults: credential.getClientExtensionResults?.() ?? {},
      };
      const finished = await api({
        action: "complete_broker_proof",
        challenge_id: started.challenge_id,
        response,
      });
      if (finished.source !== "root-broker" || finished.verified !== true ||
          finished.executable !== false)
        throw new Error("O broker não confirmou a assinatura.");
      report(confirmation,
        "✓ Assinatura confirmada pelo broker. Teste concluído. " +
        "Nenhum serviço foi reiniciado e nenhuma operação executada.", "success");
      verified = true;
      button.textContent = "Assinatura confirmada ✓";
      confirmation?.focus();
    } catch (error) {
      report(confirmation, explain(error), "error");
      confirmation?.focus();
    } finally {
      button.removeAttribute("aria-busy");
      if (!verified) {
        button.disabled = false;
        button.textContent = old;
      }
    }
  });
});

async function checkReadonlyReceipt(challengeId, target, button = null) {
  // Lookup only: never submits another WebAuthn assertion or operation.
  for (let attempt = 0; attempt < 8; attempt++) {
    const result = await api({ action: "readonly_status", challenge_id: challengeId });
    if (result.state === "succeeded" && result.executed === true &&
        result.modified === false && result.operation === "git.status" &&
        result.target === "nexo-commander") {
      report(target, "✓ Consulta Git concluída. Nenhum arquivo alterado. " +
        (result.output || "Repositório sem alterações rastreadas."), "success");
      if (button) button.textContent = "Consulta concluída ✓";
      return true;
    }
    if (result.state === "refused" && result.executed === false) {
      report(target, "O broker recusou a consulta. Nenhuma execução foi confirmada.", "error");
      return false;
    }
    if (result.state !== "pending_confirmation") {
      report(target, "Não foi possível confirmar o resultado. " +
        "Não reenvie a biometria; consulte o histórico antes de solicitar outra tarefa.");
      return false;
    }
    report(target, "Aguardando confirmação da consulta pelo broker. " +
      "A autorização não será reenviada.");
    if (attempt < 7) await new Promise(resolve => setTimeout(resolve, 2000));
  }
  report(target, "O resultado ainda está pendente. Atualize esta página " +
    "para consultar novamente, sem autorizar outra execução.");
  return false;
}
document.querySelectorAll("[data-readonly-pending]").forEach(element => {
  void checkReadonlyReceipt(element.dataset.readonlyPending, element)
    .catch(() => report(element, "Consulta indisponível. " +
      "Não é possível afirmar se a operação terminou; atualize a página."));
});

/* Read-only NEXO Git inspection. Enabled only after a distinct reviewed
   Gateway, agent and independent broker rollout. No write/restart command. */
document.querySelectorAll("[data-readonly-plan]").forEach(button => {
  button.addEventListener("click", async () => {
    const local = feedbackFor(button);
    if (!navigator.credentials?.get || !window.PublicKeyCredential) {
      report(local, "Este navegador não permite autorização biométrica.", "error");
      return;
    }
    let completed = false;
    const old = button.textContent;
    button.disabled = true;
    button.setAttribute("aria-busy", "true");
    button.textContent = "Preparando consulta segura...";
    try {
      const started = await api({
        action: "begin_readonly",
        plan_id: button.dataset.readonlyPlan,
      });
      if (started.executable !== false || !started.options?.challenge ||
          started.plan?.operation !== "git.status" ||
          started.plan?.target !== "nexo-commander")
        throw new Error("O NEXO recusou o escopo de leitura.");
      report(local, "Confirme no Android para executar apenas git status, " +
        "sem alterações em arquivos ou reinício de serviços.");
      button.textContent = "Aguardando biometria...";
      const credential = await navigator.credentials.get({
        publicKey: assertionOptions(started.options),
      });
      if (!credential) throw new Error("Autorização cancelada no Android.");
      button.textContent = "Validando no broker...";
      const response = {
        id: credential.id, rawId: encode(credential.rawId), type: credential.type,
        response: {
          authenticatorData: encode(credential.response.authenticatorData),
          clientDataJSON: encode(credential.response.clientDataJSON),
          signature: encode(credential.response.signature),
          userHandle: encode(credential.response.userHandle),
        },
        clientExtensionResults: credential.getClientExtensionResults?.() ?? {},
      };
      const finished = await api({
        action: "complete_readonly",
        challenge_id: started.challenge_id, response,
      });
      if (finished.state === "pending_confirmation" ||
          finished.state === "confirmation_unavailable") {
        completed = true; // Never enable resubmission of a consumed challenge.
        button.textContent = "Consultando confirmação...";
        await checkReadonlyReceipt(started.challenge_id, local, button);
        local?.focus();
        return;
      }
      if (finished.state !== "succeeded" || finished.executed !== true ||
          finished.modified !== false || finished.operation !== "git.status" ||
          finished.target !== "nexo-commander")
        throw new Error("O broker não comprovou a operação de leitura.");
      report(local, "✓ Consulta Git autorizada e realizada. Nenhum arquivo " +
        "alterado ou serviço reiniciado. " +
        (finished.output ? "Estado: " + finished.output : "Repositório sem alterações rastreadas."),
        "success");
      button.textContent = "Consulta concluída ✓";
      completed = true;
      local?.focus();
    } catch (error) {
      report(local, explain(error), "error");
      local?.focus();
    } finally {
      button.removeAttribute("aria-busy");
      if (!completed) {
        button.disabled = false;
        button.textContent = old;
      }
    }
  });
});
