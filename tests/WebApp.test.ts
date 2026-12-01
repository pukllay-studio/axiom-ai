import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import test from "node:test";
import vm from "node:vm";

// Prueba del cliente web (public/app.js) con un DOM falso mínimo.

class FakeEl {
    hiddenClass = false;
    textContent = "";
    className = "";
    disabled = false;
    value = "";
    dataset: Record<string, string> = {};
    children: FakeEl[] = [];
    handlers: Record<string, Array<(e: unknown) => unknown>> = {};
    classList = {
        toggle: (name: string, force?: boolean) => {
            if (name === "hidden") this.hiddenClass = force === undefined ? !this.hiddenClass : force;
        },
        add: () => {},
        remove: () => {}
    };
    addEventListener(type: string, fn: (e: unknown) => unknown) {
        (this.handlers[type] ??= []).push(fn);
    }
    appendChild(c: FakeEl) { this.children.push(c); return c; }
    append(...c: FakeEl[]) { this.children.push(...c); }
    remove() {}
    focus() {}
    reset() {}
    querySelector() { return new FakeEl(); }
    scrollTop = 0;
    scrollHeight = 0;
}

function loadApp(fetchImpl: (url: string, init?: unknown) => Promise<unknown>) {
    const els = new Map<string, FakeEl>();
    const get = (id: string) => {
        if (!els.has(id)) els.set(id, new FakeEl());
        return els.get(id)!;
    };
    const document = {
        getElementById: get,
        createElement: () => new FakeEl(),
        querySelectorAll: () => []
    };
    const location = { reload() {} };
    const code = readFileSync(path.join(process.cwd(), "public", "app.js"), "utf8");
    vm.runInNewContext(code, { document, fetch: fetchImpl, location, Number, JSON });
    return { get };
}

const wait = () => new Promise((r) => setTimeout(r, 10));
const json = (status: number, body: unknown) =>
    Promise.resolve({ ok: status < 400, status, json: async () => body });

test("web: si el servidor no responde, el chat no se queda bloqueado", async () => {
    let chatCalls = 0;
    const { get } = loadApp(async (url) => {
        if (url === "/api/me") return json(200, { email: "a@b.c", progress: null });
        if (url === "/api/me/messages") return json(200, { messages: [] });
        chatCalls++;
        throw new TypeError("fetch failed");
    });
    await wait();
    const input = get("chat-input");
    input.value = "hola";
    await get("form-chat").handlers.submit![0]!({ preventDefault() {} });
    assert.equal(chatCalls, 1);
    assert.equal(input.disabled, false, "el campo de chat debe reactivarse");
});

test("web: sin red, el login muestra error en vez de quedarse en 'Entrando…'", async () => {
    const { get } = loadApp(async (url) => {
        if (url === "/api/me") return json(401, { error: "Inicia sesión." });
        throw new TypeError("fetch failed");
    });
    await wait();
    const form = get("form-login");
    await form.handlers.submit![0]!({
        preventDefault() {},
        target: { email: { value: "a@b.c" }, password: { value: "x" }, reset() {} }
    });
    assert.match(get("auth-msg").textContent, /conexi/i);
});

test("web: sesión caducada (401) devuelve a la pantalla de acceso", async () => {
    const { get } = loadApp(async (url) => {
        if (url === "/api/me") return json(200, { email: "a@b.c" });
        if (url === "/api/me/exercises") return json(401, { error: "Inicia sesión." });
        return json(200, {});
    });
    await wait();
    assert.equal(get("view-app").hiddenClass, false);
    await get("new-exercise").handlers.click![0]!({});
    assert.equal(get("view-app").hiddenClass, true);
    assert.equal(get("view-auth").hiddenClass, false);
});
