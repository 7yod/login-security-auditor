const express = require("express");
const helmet = require("helmet");
const dns = require("node:dns").promises;
const net = require("node:net");
const crypto = require("node:crypto");

const app = express();
app.disable("x-powered-by");
app.set("trust proxy", 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "20kb" }));
app.use(express.static("public"));

const PORT = Number(process.env.PORT || 3000);
const ALLOWED_ORIGINS = new Set((process.env.ALLOWED_TARGETS || "http://localhost:3000")
  .split(",").map(x => x.trim()).filter(Boolean));
const audits = [];
const appRate = new Map();
const loginRate = new Map();

function isPublicIp(ip) {
  if (net.isIPv4(ip)) {
    const [a,b] = ip.split(".").map(Number);
    return !(a === 10 || a === 127 || a === 0 || (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) ||
      a >= 224 || (a === 100 && b >= 64 && b <= 127));
  }
  if (net.isIPv6(ip)) {
    const v = ip.toLowerCase();
    return v.startsWith("::ffff:") ? isPublicIp(v.slice(7)) :
      !(v === "::1" || v.startsWith("fc") || v.startsWith("fd") || v.startsWith("fe80:") || v === "::");
  }
  return false;
}

async function validateTarget(raw) {
  let url;
  try { url = new URL(raw); } catch { throw new Error("Некорректный URL"); }
  if (!["http:", "https:"].includes(url.protocol)) throw new Error("Разрешены только HTTP и HTTPS");
  if (url.username || url.password) throw new Error("Укажите URL без встроенных учётных данных");
  if (!ALLOWED_ORIGINS.has(url.origin)) throw new Error("Origin отсутствует в ALLOWED_TARGETS. Добавьте точный origin в переменные окружения.");
  const host = url.hostname.replace(/^\[|\]$/g, "");
  if (host === "localhost") return url;
  const addresses = net.isIP(host) ? [{ address: host }] : await dns.lookup(host, { all: true });
  if (!addresses.length || addresses.some(a => !isPublicIp(a.address))) {
    throw new Error("Цель разрешается в непубличный адрес; запрос заблокирован");
  }
  return url;
}

function getAttr(source, name) {
  const match = source.match(new RegExp("(?:^|\\s)" + name + "\\s*=\\s*(?:\"([^\"]*)\"|'([^']*)'|([^\\s>]+))", "i"));
  return match ? (match[1] ?? match[2] ?? match[3] ?? "") : "";
}
function decodeHtml(value) {
  return String(value).replace(/&amp;/g, "&").replace(/&quot;/g, '"').replace(/&#39;|&apos;/g, "'").replace(/&lt;/g, "<").replace(/&gt;/g, ">");
}
function parseForms(html, baseUrl) {
  return [...html.matchAll(/<form\\b([^>]*)>([\\s\\S]*?)<\\/form\\s*>/gi)].map((m, index) => {
    const attrs = m[1], body = m[2];
    let action = decodeHtml(getAttr(attrs, "action")) || baseUrl.href;
    try { action = new URL(action, baseUrl).href; } catch {}
    const inputs = [...body.matchAll(/<input\\b([^>]*)>/gi)].map(x => ({
      type: (getAttr(x[1], "type") || "text").toLowerCase(),
      name: decodeHtml(getAttr(x[1], "name")),
      value: decodeHtml(getAttr(x[1], "value")),
      autocomplete: getAttr(x[1], "autocomplete")
    })).filter(x => x.name);
    return {
      index, method: (getAttr(attrs, "method") || "GET").toUpperCase(),
      action, inputs,
      hasPasswordField: inputs.some(i => i.type === "password"),
      hasHiddenToken: inputs.some(i => i.type === "hidden" && /csrf|token|authenticity/i.test(i.name))
    };
  });
}
function extractForms(html, baseUrl) {
  return parseForms(html, baseUrl).map(({ index, method, action, inputs, hasPasswordField, hasHiddenToken }) =>
    ({ index, method, action, inputs: inputs.map(({type,name,autocomplete}) => ({type,name,autocomplete})), hasPasswordField, hasHiddenToken }));
}
const finding = (id, title, severity, detail) => ({ id, title, severity, detail });

async function fetchWithTimeout(url, options = {}) {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 10_000);
  try { return await fetch(url, { ...options, signal: controller.signal }); }
  finally { clearTimeout(timeout); }
}
function responseCookies(response) {
  return response.headers.getSetCookie ? response.headers.getSetCookie() :
    (response.headers.get("set-cookie") ? [response.headers.get("set-cookie")] : []);
}
function cookieHeader(cookies) {
  return cookies.map(c => c.split(";")[0]).filter(Boolean).join("; ");
}
function findLoginForm(html, pageUrl) {
  const forms = parseForms(html, pageUrl);
  const form = forms.find(f => f.method === "POST" && f.inputs.some(i => i.type === "password"));
  if (!form) throw new Error("Не найдена POST-форма с полем пароля. Автоотправка остановлена.");
  const action = new URL(form.action, pageUrl);
  if (action.origin !== pageUrl.origin) throw new Error("Форма отправляет данные на другой origin. Запрос заблокирован.");
  const password = form.inputs.find(i => i.type === "password");
  const email = form.inputs.find(i => i.type !== "password" && (
    i.type === "email" || /email|user|login|identifier/i.test(i.name) || /username/i.test(i.autocomplete)
  ));
  if (!email) throw new Error("Не удалось безопасно определить поле email/логина. Запрос не отправлен.");
  return { form, action, emailName: email.name, passwordName: password.name };
}
async function prepareLogin(target) {
  const page = await fetchWithTimeout(target, {
    method: "GET", redirect: "manual",
    headers: { "User-Agent": "LoginSecurityAuditor/1.1 (authorized test)" }
  });
  if (page.status >= 300 && page.status < 400) throw new Error("Страница входа перенаправляет запрос; сначала укажите конечный URL.");
  if (!page.ok) throw new Error("Не удалось открыть страницу входа (HTTP " + page.status + ").");
  const html = (await page.text()).slice(0, 1_000_000);
  const parsed = findLoginForm(html, target);
  const fields = new URLSearchParams();
  for (const input of parsed.form.inputs) {
    if (input.type === "hidden") fields.append(input.name, input.value);
  }
  return { ...parsed, fields, cookies: responseCookies(page) };
}
async function submitCredentials(target, email, password) {
  const prepared = await prepareLogin(target);
  prepared.fields.set(prepared.emailName, email);
  prepared.fields.set(prepared.passwordName, password);
  const headers = {
    "Content-Type": "application/x-www-form-urlencoded",
    "User-Agent": "LoginSecurityAuditor/1.1 (authorized test)",
    "Referer": target.href,
    "Origin": target.origin
  };
  const cookie = cookieHeader(prepared.cookies);
  if (cookie) headers.Cookie = cookie;
  const response = await fetchWithTimeout(prepared.action, {
    method: "POST", redirect: "manual", headers, body: prepared.fields.toString()
  });
  const location = response.headers.get("location") || "";
  const next = location ? new URL(location, prepared.action) : null;
  if (next && next.origin !== target.origin) {
    return { status: response.status, outcome: "redirect_external", message: "Сервер перенаправляет на другой origin; переход не выполнялся." };
  }
  if (response.status === 429) return { status: response.status, outcome: "rate_limited", message: "Сервер ограничил частоту попыток (HTTP 429)." };
  if (response.status === 423) return { status: response.status, outcome: "locked", message: "Сервер сообщил о блокировке (HTTP 423)." };
  if (response.status >= 500) return { status: response.status, outcome: "server_error", message: "Ошибка на стороне тестового сервера." };
  if (response.status >= 300 && response.status < 400) {
    const path = (next?.pathname || "").toLowerCase();
    const loginPath = new URL(target).pathname.toLowerCase();
    if (path && path !== loginPath && !/login|signin|auth/.test(path)) {
      return { status: response.status, outcome: "accepted", message: "После отправки сервер перенаправил на другую страницу; вероятно, вход выполнен." };
    }
    return { status: response.status, outcome: "rejected", message: "Сервер вернул перенаправление на страницу входа; авторизация не подтверждена." };
  }
  if (response.status === 401 || response.status === 403 || response.status === 400 || response.status === 422) {
    return { status: response.status, outcome: "rejected", message: "Сервер отклонил запрос авторизации." };
  }
  const body = (await response.text()).slice(0, 500_000).toLowerCase();
  if (/invalid|incorrect|wrong|неверн|ошибк.*парол|login failed|sign in/.test(body)) {
    return { status: response.status, outcome: "rejected", message: "Ответ страницы похож на отказ в авторизации." };
  }
  if (!/type\\s*=\\s*["']password/i.test(body)) {
    return { status: response.status, outcome: "accepted", message: "Поле входа больше не обнаружено в ответе; проверьте результат в тестовом браузере." };
  }
  return { status: response.status, outcome: "unknown", message: "Сервер ответил, но по ответу нельзя надёжно определить результат входа." };
}
function checkLoginRate(ip) {
  const now = Date.now();
  const recent = (loginRate.get(ip) || []).filter(t => now - t < 10 * 60_000);
  if (recent.length >= 5) return false;
  recent.push(now);
  loginRate.set(ip, recent);
  return true;
}
const wait = ms => new Promise(resolve => setTimeout(resolve, ms));

app.post("/api/audits", async (req, res) => {
  const ip = req.ip, now = Date.now();
  const recent = (appRate.get(ip) || []).filter(t => now - t < 60_000);
  if (recent.length >= 5) return res.status(429).json({ error: "Лимит запусков: 5 проверок в минуту" });
  recent.push(now); appRate.set(ip, recent);
  try {
    const target = await validateTarget(String(req.body.url || ""));
    const response = await fetchWithTimeout(target, {
      method: "GET", redirect: "manual",
      headers: { "User-Agent": "LoginSecurityAuditor/1.1 (passive authorized audit)" }
    });
    const html = (await response.text()).slice(0, 1_000_000);
    const forms = extractForms(html, target);
    const headers = response.headers;
    const cookies = responseCookies(response);
    const csp = headers.get("content-security-policy") || "";
    const findings = [];
    if (target.protocol !== "https:") findings.push(finding("https", "Страница использует HTTP", "high", "Данные и сессионные cookie могут передаваться без транспортного шифрования."));
    if (target.protocol === "https:" && !headers.get("strict-transport-security")) findings.push(finding("hsts", "Нет заголовка HSTS", "medium", "Рекомендуется включить Strict-Transport-Security."));
    if (!csp) findings.push(finding("csp", "Нет Content-Security-Policy", "low", "CSP помогает ограничивать выполнение нежелательных скриптов."));
    if (!headers.get("x-frame-options") && !/frame-ancestors/i.test(csp)) findings.push(finding("clickjacking", "Не обнаружена защита от iframe", "medium", "Проверьте X-Frame-Options или директиву frame-ancestors в CSP."));
    if (!headers.get("x-content-type-options")) findings.push(finding("nosniff", "Нет X-Content-Type-Options", "low", "Рекомендуется значение nosniff."));
    if (!forms.some(f => f.hasPasswordField)) findings.push(finding("form", "Поле пароля не обнаружено", "info", "Автоматически распознать форму входа не удалось."));
    for (const cookieValue of cookies) {
      const lower = cookieValue.toLowerCase();
      if (!lower.includes("httponly")) findings.push(finding("cookie-httponly", "Cookie без HttpOnly", "medium", "Одна из cookie ответа не содержит флаг HttpOnly."));
      if (target.protocol === "https:" && !lower.includes("secure")) findings.push(finding("cookie-secure", "Cookie без Secure", "medium", "Одна из cookie ответа не содержит флаг Secure."));
      if (!lower.includes("samesite")) findings.push(finding("cookie-samesite", "Cookie без SameSite", "low", "Одна из cookie ответа не содержит атрибут SameSite."));
    }
    const audit = {
      id: crypto.randomUUID(), createdAt: new Date().toISOString(), target: target.href,
      status: response.status, forms, findings,
      summary: {
        high: findings.filter(f => f.severity === "high").length,
        medium: findings.filter(f => f.severity === "medium").length,
        low: findings.filter(f => f.severity === "low").length
      }
    };
    audits.unshift(audit); audits.length = Math.min(audits.length, 50);
    res.json(audit);
  } catch (error) {
    res.status(400).json({ error: error.name === "AbortError" ? "Истекло время ожидания" : error.message });
  }
});

// One deliberate credential submission. Password is accepted only in the request body,
// never persisted, returned, or logged.
app.post("/api/login-check", async (req, res) => {
  if (!checkLoginRate(req.ip)) return res.status(429).json({ error: "Лимит проверок учётных данных: 5 за 10 минут." });
  try {
    const target = await validateTarget(String(req.body.url || ""));
    const email = String(req.body.email || "").trim();
    const password = String(req.body.password || "");
    if (!email || email.length > 254 || !/^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$/.test(email)) return res.status(400).json({ error: "Укажите корректный email." });
    if (!password || password.length > 256) return res.status(400).json({ error: "Введите пароль (до 256 символов)." });
    const result = await submitCredentials(target, email, password);
    res.json({ target: target.href, email, ...result, checkedAt: new Date().toISOString() });
  } catch (error) {
    res.status(400).json({ error: error.name === "AbortError" ? "Истекло время ожидания" : error.message });
  }
});

// Controlled lockout/rate-limit probe: up to 3 identical, deliberately invalid
// sentinel submissions, spaced 2 seconds apart. No password list or guessing.
app.post("/api/login-protection-test", async (req, res) => {
  if (!checkLoginRate(req.ip)) return res.status(429).json({ error: "Лимит тестов авторизации: 5 за 10 минут." });
  try {
    const target = await validateTarget(String(req.body.url || ""));
    const email = String(req.body.email || "").trim();
    const attempts = Math.min(3, Math.max(1, Number(req.body.attempts) || 3));
    if (!email || email.length > 254 || !/^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$/.test(email)) return res.status(400).json({ error: "Укажите корректный email тестовой учётной записи." });
    const results = [];
    for (let i = 0; i < attempts; i++) {
      if (i) await wait(2000);
      const result = await submitCredentials(target, email, "LSA-INVALID-CREDENTIAL-CHECK");
      results.push({ attempt: i + 1, status: result.status, outcome: result.outcome, message: result.message });
      if (["rate_limited", "locked", "server_error", "redirect_external"].includes(result.outcome) || result.status === 403) break;
    }
    const protectedNow = results.some(r => ["rate_limited", "locked"].includes(r.outcome));
    res.json({
      target: target.href, email, results,
      assessment: protectedNow ? "protection_observed" : "no_protection_observed",
      note: protectedNow ? "Сервер явно сообщил об ограничении или блокировке." : "За отведённое число попыток явный ответ об ограничении не получен. Это не доказывает отсутствие защиты; проверьте серверные журналы и состояние тестовой учётной записи.",
      checkedAt: new Date().toISOString()
    });
  } catch (error) {
    res.status(400).json({ error: error.name === "AbortError" ? "Истекло время ожидания" : error.message });
  }
});

app.get("/api/audits", (_req, res) => res.json(audits));
app.get("/api/health", (_req, res) => res.json({ ok: true }));
app.listen(PORT, "0.0.0.0", () => console.log(`Login Security Auditor listening on ${PORT}`));
