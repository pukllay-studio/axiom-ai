"use strict";

// Cliente de la interfaz web de AXIOM.
// Mismo origen que la API: la cookie de sesión viaja sola. Nunca se usa
// innerHTML con datos del servidor (se usa textContent) para evitar XSS.

const $ = (id) => document.getElementById(id);

async function api(path, { method = "GET", body } = {}) {
    let res;
    try {
        res = await fetch(path, {
            method,
            credentials: "same-origin",
            headers: body ? { "Content-Type": "application/json" } : undefined,
            body: body ? JSON.stringify(body) : undefined
        });
    } catch {
        // Servidor caído o sin red: devolver un error normal para que la
        // pantalla no se quede bloqueada ("Entrando…", chat desactivado).
        return { ok: false, status: 0, data: { error: "No hay conexión con el servidor. Inténtalo de nuevo." } };
    }
    let data = null;
    try { data = await res.json(); } catch { /* sin cuerpo */ }
    // Sesión caducada o cerrada en otra pestaña: volver al acceso.
    if (res.status === 401 && !path.startsWith("/api/auth/") && path !== "/api/me") backToAuth();
    return { ok: res.ok, status: res.status, data };
}

function backToAuth() {
    show($("view-app"), false);
    show($("view-auth"), true);
    setAuthMsg("Tu sesión caducó. Entra de nuevo.", "err");
}

function show(el, visible) { el.classList.toggle("hidden", !visible); }

// ---------- Acceso ----------
function setAuthMsg(text, kind) {
    const m = $("auth-msg");
    m.textContent = text || "";
    m.className = "msg" + (kind ? " " + kind : "");
}

$("tab-login").addEventListener("click", () => switchAuth(true));
$("tab-register").addEventListener("click", () => switchAuth(false));
function switchAuth(login) {
    $("tab-login").classList.toggle("active", login);
    $("tab-register").classList.toggle("active", !login);
    show($("form-login"), login);
    show($("form-register"), !login);
    setAuthMsg("");
}

$("form-login").addEventListener("submit", async (e) => {
    e.preventDefault();
    const f = e.target;
    setAuthMsg("Entrando…");
    const r = await api("/api/auth/login", {
        method: "POST",
        body: { email: f.email.value, password: f.password.value }
    });
    if (r.ok) { f.reset(); await enterApp(); }
    else setAuthMsg(r.data?.error || "No se pudo entrar.", "err");
});

$("form-register").addEventListener("submit", async (e) => {
    e.preventDefault();
    const f = e.target;
    setAuthMsg("Creando cuenta…");
    const r = await api("/api/auth/register", {
        method: "POST",
        body: { name: f.name.value, email: f.email.value, password: f.password.value }
    });
    if (r.ok) { f.reset(); await enterApp(); }
    else setAuthMsg(r.data?.error || "No se pudo crear la cuenta.", "err");
});

$("logout").addEventListener("click", async () => {
    await api("/api/auth/logout", { method: "POST" });
    location.reload();
});

// ---------- Navegación de la app ----------
document.querySelectorAll(".navbtn").forEach((btn) => {
    btn.addEventListener("click", () => {
        const tab = btn.dataset.tab;
        document.querySelectorAll(".navbtn").forEach((b) => b.classList.toggle("active", b === btn));
        show($("tab-practicar"), tab === "practicar");
        show($("tab-tutor"), tab === "tutor");
        show($("tab-progreso"), tab === "progreso");
        if (tab === "progreso") loadProgress();
        if (tab === "tutor") loadChat();
    });
});

// ---------- Ejercicios ----------
let currentExerciseId = null;

$("new-exercise").addEventListener("click", newExercise);
$("ex-next").addEventListener("click", newExercise);

async function newExercise() {
    const r = await api("/api/me/exercises", { method: "POST" });
    if (!r.ok) return;
    currentExerciseId = r.data.exerciseId;
    $("ex-topic").textContent = "Tema: " + r.data.topic;
    $("ex-diff").textContent = r.data.difficulty;
    $("ex-question").textContent = r.data.question;
    $("ex-answer").value = "";
    $("ex-answer").disabled = false;
    $("form-answer").querySelector("button").disabled = false;
    const res = $("ex-result"); res.className = "result hidden"; res.textContent = "";
    show($("ex-empty"), false);
    show($("ex-box"), true);
    show($("ex-next"), false);
    $("ex-answer").focus();
}

$("form-answer").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!currentExerciseId) return;
    const answer = Number($("ex-answer").value);
    const r = await api(`/api/exercises/${currentExerciseId}/answer`, {
        method: "POST",
        body: { answer }
    });
    const box = $("ex-result");
    if (!r.ok) {
        box.className = "result bad";
        box.textContent = r.data?.error || "No se pudo enviar la respuesta.";
        return;
    }
    $("ex-answer").disabled = true;
    $("form-answer").querySelector("button").disabled = true;
    box.className = "result " + (r.data.correct ? "ok" : "bad");
    box.textContent = r.data.message;
    if (!r.data.correct && Array.isArray(r.data.steps) && r.data.steps.length) {
        const ul = document.createElement("ul");
        r.data.steps.forEach((s) => {
            const li = document.createElement("li");
            li.textContent = s;
            ul.appendChild(li);
        });
        box.appendChild(ul);
    }
    show($("ex-next"), true);
});

// ---------- Tutor ----------
function addBubble(role, text) {
    const div = document.createElement("div");
    div.className = "bubble " + (role === "user" ? "user" : role === "assistant" ? "ai" : "sys");
    div.textContent = text;
    $("chat-log").appendChild(div);
    $("chat-log").scrollTop = $("chat-log").scrollHeight;
    return div;
}

let chatLoaded = false;
async function loadChat() {
    if (chatLoaded) return;
    chatLoaded = true;
    const r = await api("/api/me/messages");
    $("chat-log").textContent = "";
    if (r.ok && r.data.messages.length) {
        r.data.messages.forEach((m) => addBubble(m.role, m.content));
    } else {
        addBubble("sys", "Escríbele al tutor para empezar.");
    }
}

$("form-chat").addEventListener("submit", async (e) => {
    e.preventDefault();
    const input = $("chat-input");
    const text = input.value.trim();
    if (!text) return;
    addBubble("user", text);
    input.value = "";
    input.disabled = true;
    const pending = addBubble("sys", "…");
    const r = await api("/api/me/chat", { method: "POST", body: { message: text } });
    pending.remove();
    if (r.ok) addBubble("assistant", r.data.message);
    else addBubble("sys", r.data?.error || "El tutor no respondió.");
    input.disabled = false;
    input.focus();
});

$("chat-clear").addEventListener("click", async () => {
    await api("/api/me/messages", { method: "DELETE" });
    $("chat-log").textContent = "";
    addBubble("sys", "Conversación borrada.");
});

// ---------- Progreso ----------
async function loadProgress() {
    const r = await api("/api/me");
    if (!r.ok || !r.data.progress) return;
    const p = r.data.progress;
    $("st-level").textContent = p.level;
    $("st-done").textContent = p.exercisesCompleted;
    $("st-acc").textContent = p.accuracy + "%";
    const box = $("st-contents");
    box.textContent = "";
    if (!p.contents.length) {
        const empty = document.createElement("p");
        empty.className = "bubble sys";
        empty.textContent = "Aún no has practicado ningún tema.";
        box.appendChild(empty);
        return;
    }
    p.contents.forEach((c) => {
        const row = document.createElement("div");
        row.className = "ctrow";
        const name = document.createElement("span");
        name.textContent = c.topic;
        const val = document.createElement("b");
        val.textContent = c.accuracy + "% (" + c.exercisesCompleted + ")";
        row.append(name, val);
        box.appendChild(row);
    });
}

// ---------- Arranque: ¿hay sesión? ----------
async function enterApp() {
    // Otro usuario puede entrar en la misma pestaña: no reutilizar su chat.
    chatLoaded = false;
    $("chat-log").textContent = "";
    show($("view-auth"), false);
    show($("view-app"), true);
    const r = await api("/api/me");
    if (r.ok) {
        $("user-email").textContent = r.data.email;
        show($("userbar"), true);
    }
}

async function boot() {
    const r = await api("/api/me");
    if (r.ok) await enterApp();
    else { show($("view-auth"), true); show($("view-app"), false); }
}
boot();
