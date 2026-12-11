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

// Fail closed: the public panel is unavailable until AUDIT_PASSWORD is set.
const AUDIT_USER = process.env.AUDIT_USER || "admin";
const AUDIT_PASSWORD = process.env.AUDIT_PASSWORD || "";
function safeEqual(a, b) {
  const left = Buffer.from(a);
  const right = Buffer.from(b);
  return left.length === right.length && crypto.timingSafeEqual(left, right);
}
app.use((req, res, next) => {
  if (!AUDIT_PASSWORD) {
    res.set("Cache-Control", "no-store");
    return res.status(503).send("Панель отключена: задайте AUDIT_PASSWORD в переменных окружения.");
  }
  const header = req.get("authorization") || "";
  const match = header.match(/^Basic\\s+([A-Za-z0-9+/=]+)$/i);
  if (match) {
    try {
      const decoded = Buffer.from(match[1], "base64").toString("utf8");
      const separator = decoded.indexOf(":");
      if (separator >= 0) {
        const username = decoded.slice(0, separator);
        const password = decoded.slice(separator + 1);
        if (safeEqual(username, AUDIT_USER) && safeEqual(password, AUDIT_PASSWORD)) return next();
      }
    } catch {}
  }
  res.set("WWW-Authenticate", 'Basic realm="Login Security Auditor", charset="UTF-8"');
  res.set("Cache-Control", "no-store");
  return res.status(401).send("Требуется авторизация.");
});
app.use(express.static("public", { fallthrough: false }));

const PORT = Number(process.env.PORT || 3000);
const ALLOWED_ORIGINS = new Set((process.env.ALLOWED_TARGETS || "http://localhost:3000")
  .split(",").map(x => x.trim()).filter(Boolean));
const audits = [];
const appRate = new Map();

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

function extractForms(html, baseUrl) {
  return [...html.matchAll(/<form\b([^>]*)>([\s\S]*?)<\/form\s*>/gi)].map((m, index) => {
    const attrs = m[1], body = m[2];
    const get = (source, name) => (source.match(new RegExp(name + "\\s*=\\s*[\"']([^\"']*)[\"']", "i")) || [])[1] || "";
    let action = get(attrs, "action") || baseUrl.href;
    try { action = new URL(action, baseUrl).href; } catch {}
    const inputs = [...body.matchAll(/<input\b([^>]*)>/gi)].map(x => ({
      type: get(x[1], "type") || "text",
      name: get(x[1], "name"),
      autocomplete: get(x[1], "autocomplete")
    }));
    return {
      index, method: (get(attrs, "method") || "GET").toUpperCase(), action, inputs,
      hasPasswordField: inputs.some(i => i.type.toLowerCase() === "password"),
      hasHiddenToken: inputs.some(i => i.type.toLowerCase() === "hidden" && /csrf|token|authenticity/i.test(i.name))
    };
  });
}

const finding = (id, title, severity, detail) => ({ id, title, severity, detail });

app.post("/api/audits", async (req, res) => {
  const ip = req.ip;
  const now = Date.now();
  const recent = (appRate.get(ip) || []).filter(t => now - t < 60_000);
  if (recent.length >= 5) return res.status(429).json({ error: "Лимит запусков: 5 проверок в минуту" });
  recent.push(now);
  appRate.set(ip, recent);

  try {
    const target = await validateTarget(String(req.body.url || ""));
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 10_000);
    let response;
    try {
      response = await fetch(target, {
        method: "GET", redirect: "manual", signal: controller.signal,
        headers: { "User-Agent": "LoginSecurityAuditor/1.0 (passive authorized audit)" }
      });
    } finally { clearTimeout(timeout); }

    const html = (await response.text()).slice(0, 1_000_000);
    const forms = extractForms(html, target);
    const headers = response.headers;
    const cookies = headers.getSetCookie ? headers.getSetCookie() :
      (headers.get("set-cookie") ? [headers.get("set-cookie")] : []);
    const csp = headers.get("content-security-policy") || "";
    const findings = [];

    if (target.protocol !== "https:") findings.push(finding("https", "Страница использует HTTP", "high", "Данные и сессионные cookie могут передаваться без транспортного шифрования."));
    if (target.protocol === "https:" && !headers.get("strict-transport-security")) findings.push(finding("hsts", "Нет заголовка HSTS", "medium", "Рекомендуется включить Strict-Transport-Security."));
    if (!csp) findings.push(finding("csp", "Нет Content-Security-Policy", "low", "CSP помогает ограничивать выполнение нежелательных скриптов."));
    if (!headers.get("x-frame-options") && !/frame-ancestors/i.test(csp)) findings.push(finding("clickjacking", "Не обнаружена защита от iframe", "medium", "Проверьте X-Frame-Options или директиву frame-ancestors в CSP."));
    if (!headers.get("x-content-type-options")) findings.push(finding("nosniff", "Нет X-Content-Type-Options", "low", "Рекомендуется значение nosniff."));
    if (!forms.some(f => f.hasPasswordField)) findings.push(finding("form", "Поле пароля не обнаружено", "info", "Автоматически распознать форму входа не удалось."));
    for (const cookie of cookies) {
      const lower = cookie.toLowerCase();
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
    audits.unshift(audit);
    audits.length = Math.min(audits.length, 50);
    res.json(audit);
  } catch (error) {
    res.status(400).json({ error: error.name === "AbortError" ? "Истекло время ожидания" : error.message });
  }
});

app.get("/api/audits", (_req, res) => res.json(audits));
app.get("/api/health", (_req, res) => res.json({ ok: true }));
app.listen(PORT, "0.0.0.0", () => console.log(`Login Security Auditor listening on ${PORT}`));
