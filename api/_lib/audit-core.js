"use strict";

const dns = require("dns").promises;
const net = require("net");

const UA = "Mozilla/5.0 (compatible; TesseraAudit/1.0; +https://tessera.kz)";
const MAX_BYTES = 2 * 1024 * 1024;

function normalizeUrl(input) {
  let s = String(input || "").trim();
  if (!s) throw new Error("Укажите адрес сайта");
  if (!/^https?:\/\//i.test(s)) s = "https://" + s;
  let u;
  try { u = new URL(s); } catch (e) { throw new Error("Не похоже на адрес сайта"); }
  if (!/^https?:$/.test(u.protocol)) throw new Error("Нужен адрес вида site.kz");
  if (!u.hostname.includes(".")) throw new Error("Нужен адрес вида site.kz");
  u.hash = "";
  return u;
}

function isPrivateIp(ip) {
  if (net.isIPv4(ip)) {
    const p = ip.split(".").map(Number);
    return p[0] === 10 || p[0] === 127 || p[0] === 0 ||
      (p[0] === 169 && p[1] === 254) ||
      (p[0] === 172 && p[1] >= 16 && p[1] <= 31) ||
      (p[0] === 192 && p[1] === 168) ||
      (p[0] === 100 && p[1] >= 64 && p[1] <= 127) || p[0] >= 224;
  }
  const v = ip.toLowerCase();
  return v === "::1" || v === "::" || v.startsWith("fc") || v.startsWith("fd") || v.startsWith("fe80") || v.startsWith("::ffff:127.") || v.startsWith("::ffff:10.") || v.startsWith("::ffff:192.168.");
}

async function assertPublicHost(hostname) {
  if (/^(localhost|.*\.local|.*\.internal)$/i.test(hostname)) throw new Error("Этот адрес недоступен для проверки");
  const addrs = await dns.lookup(hostname, { all: true }).catch(() => { throw new Error("Сайт не найден: проверьте адрес"); });
  if (!addrs.length || addrs.some(a => isPrivateIp(a.address))) throw new Error("Этот адрес недоступен для проверки");
}

async function fetchText(url, { timeout = 9000, maxRedirects = 5 } = {}) {
  let current = new URL(url);
  const started = Date.now();
  for (let i = 0; i <= maxRedirects; i++) {
    await assertPublicHost(current.hostname);
    const ctrl = new AbortController();
    const t = setTimeout(() => ctrl.abort(), timeout);
    let res;
    try {
      res = await fetch(current, { redirect: "manual", signal: ctrl.signal, headers: { "user-agent": UA, "accept": "text/html,application/xhtml+xml,text/plain,*/*", "accept-language": "ru,kk;q=0.9,en;q=0.8" } });
    } catch (e) {
      clearTimeout(t);
      return { ok: false, status: 0, url: current.toString(), text: "", ms: Date.now() - started, error: e.name === "AbortError" ? "timeout" : "network" };
    }
    if (res.status >= 300 && res.status < 400 && res.headers.get("location")) {
      clearTimeout(t);
      current = new URL(res.headers.get("location"), current);
      if (!/^https?:$/.test(current.protocol)) break;
      continue;
    }
    let text = "";
    try {
      const reader = res.body.getReader();
      const chunks = [];
      let size = 0;
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        size += value.length;
        if (size > MAX_BYTES) { ctrl.abort(); break; }
        chunks.push(value);
      }
      text = Buffer.concat(chunks.map(c => Buffer.from(c))).toString("utf8");
    } catch (e) { }
    clearTimeout(t);
    return { ok: res.ok, status: res.status, url: current.toString(), text, ms: Date.now() - started, headers: Object.fromEntries(res.headers) };
  }
  return { ok: false, status: 0, url: current.toString(), text: "", ms: Date.now() - started, error: "redirects" };
}

function stripTags(html) {
  return html
    .replace(/<script[\s\S]*?<\/script>/gi, " ")
    .replace(/<style[\s\S]*?<\/style>/gi, " ")
    .replace(/<noscript[\s\S]*?<\/noscript>/gi, " ")
    .replace(/<svg[\s\S]*?<\/svg>/gi, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/&nbsp;/g, " ").replace(/&amp;/g, "&").replace(/&quot;/g, "\"").replace(/&#39;/g, "'").replace(/&lt;/g, "<").replace(/&gt;/g, ">")
    .replace(/\s+/g, " ").trim();
}

function attr(tag, name) {
  const m = tag.match(new RegExp(name + "\\s*=\\s*(\"([^\"]*)\"|'([^']*)'|([^\\s>]+))", "i"));
  return m ? (m[2] ?? m[3] ?? m[4] ?? "").trim() : null;
}

function metaContent(html, key) {
  const tags = html.match(/<meta\b[^>]*>/gi) || [];
  for (const t of tags) {
    const n = (attr(t, "name") || attr(t, "property") || "").toLowerCase();
    if (n === key) return attr(t, "content");
  }
  return null;
}

function parseRobots(txt) {
  const groups = [];
  let cur = null, lastWasAgent = false;
  for (const raw of txt.split(/\r?\n/)) {
    const line = raw.replace(/#.*/, "").trim();
    if (!line) continue;
    const i = line.indexOf(":");
    if (i < 0) continue;
    const k = line.slice(0, i).trim().toLowerCase(), v = line.slice(i + 1).trim();
    if (k === "user-agent") {
      if (!cur || !lastWasAgent) { cur = { agents: [], rules: [] }; groups.push(cur); }
      cur.agents.push(v.toLowerCase());
      lastWasAgent = true;
    } else {
      lastWasAgent = false;
      if (cur && (k === "allow" || k === "disallow")) cur.rules.push({ type: k, path: v });
    }
  }
  return groups;
}

function robotsAllows(groups, agent, path = "/") {
  const a = agent.toLowerCase();
  let g = groups.find(x => x.agents.some(n => n !== "*" && a.includes(n)));
  if (!g) g = groups.find(x => x.agents.includes("*"));
  if (!g) return true;
  let best = null;
  for (const r of g.rules) {
    if (!r.path) { continue; }
    const p = r.path.replace(/\*$/, "");
    if (path.startsWith(p) && (!best || p.length > best.len || (p.length === best.len && r.type === "allow"))) best = { len: p.length, type: r.type };
  }
  return !best || best.type === "allow";
}

function extractJsonLdTypes(html) {
  const types = new Set();
  const blocks = html.match(/<script[^>]+application\/ld\+json[^>]*>([\s\S]*?)<\/script>/gi) || [];
  for (const b of blocks) {
    const body = b.replace(/^<script[^>]*>/i, "").replace(/<\/script>$/i, "");
    try {
      const walk = o => {
        if (Array.isArray(o)) return o.forEach(walk);
        if (o && typeof o === "object") {
          const t = o["@type"];
          if (t) (Array.isArray(t) ? t : [t]).forEach(x => types.add(String(x)));
          Object.values(o).forEach(walk);
        }
      };
      walk(JSON.parse(body));
    } catch (e) { }
  }
  return [...types];
}

function analyzeSite(page, robotsTxt, sitemapRes, llmsRes, url) {
  const html = page.text || "";
  const text = stripTags(html);
  const words = text ? text.split(/\s+/).length : 0;
  const titleM = html.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  const title = titleM ? stripTags(titleM[1]) : "";
  const desc = metaContent(html, "description") || "";
  const robotsMeta = (metaContent(html, "robots") || "").toLowerCase();
  const xRobots = String((page.headers || {})["x-robots-tag"] || "").toLowerCase();
  const h1s = (html.match(/<h1\b[\s\S]*?<\/h1>/gi) || []).map(stripTags).filter(Boolean);
  const canonical = (html.match(/<link\b[^>]*rel=["']?canonical[^>]*>/i) || [null])[0];
  const viewport = metaContent(html, "viewport");
  const lang = attr((html.match(/<html\b[^>]*>/i) || [""])[0], "lang");
  const ogTitle = metaContent(html, "og:title");
  const ldTypes = extractJsonLdTypes(html);
  const hasOrg = ldTypes.some(t => /Organization|LocalBusiness|School|Store|Restaurant|Dentist|MedicalBusiness|ProfessionalService|EducationalOrganization|Corporation|Service/i.test(t));
  const hasFaq = ldTypes.some(t => /FAQPage|QAPage/i.test(t));
  const phone = /(\+7|8)[\s\-(]*\d{3}[\s\-)]*\d{3}[\s\-]*\d{2}[\s\-]*\d{2}/.test(text) || /href=["']tel:/i.test(html);
  const address = /(ул\.|улица|проспект|пр\.|мкр|микрорайон|көшесі|даңғылы|street|avenue|г\.\s?[А-ЯA-Z]|Астана|Алматы|Шымкент|Караганда|Актобе|Атырау|Павлодар|Усть-Каменогорск|Костанай|Тараз|Кызылорда|Семей|Актау|Петропавловск|Туркестан|Кокшетау|Талдыкорган|Экибастуз|Уральск)/i.test(text);
  const prices = /(₸|тг\b|тенге|руб|₽|\$|KZT)/i.test(text);
  const scripts = (html.match(/<script\b/gi) || []).length;
  const spaShell = words < 120 && scripts > 3;
  const https = url.protocol === "https:" && page.url.startsWith("https:");
  const groups = parseRobots(robotsTxt || "");
  const pathName = new URL(page.url || url).pathname || "/";
  const allow = a => robotsAllows(groups, a, pathName);
  const noindex = /noindex/.test(robotsMeta) || /noindex/.test(xRobots);
  const sitemapInRobots = /^\s*sitemap\s*:/im.test(robotsTxt || "");
  const sitemapOk = sitemapInRobots || (sitemapRes && sitemapRes.ok && /<(urlset|sitemapindex)/i.test(sitemapRes.text));
  const llmsOk = llmsRes && llmsRes.ok && llmsRes.text.trim().length > 20 && !/<html/i.test(llmsRes.text);

  const checks = [
    { id: "reachable", group: "google", w: 10, ok: page.ok, title: "Сайт открывается", fix: "Сайт не отвечает или отдаёт ошибку " + (page.status || "") + ". Без этого ни Google, ни ИИ не увидят вас вообще." },
    { id: "https", group: "google", w: 5, ok: https, title: "Защищённое соединение HTTPS", fix: "Подключите HTTPS-сертификат: браузеры помечают сайты без него как небезопасные, и поисковики понижают их." },
    { id: "noindex", group: "google", w: 10, ok: !noindex, title: "Страница открыта для индексации", fix: "На странице стоит запрет индексации (noindex). Google не покажет её в поиске, пока его не убрать." },
    { id: "googlebot", group: "google", w: 10, ok: allow("Googlebot"), title: "robots.txt пускает Google", fix: "robots.txt запрещает Googlebot читать сайт. Откройте доступ, иначе вас не будет в поиске." },
    { id: "yandex", group: "google", w: 4, ok: allow("YandexBot"), title: "robots.txt пускает Яндекс", fix: "robots.txt закрывает сайт от Яндекса, а через него вас ищут и в Алисе AI." },
    { id: "title", group: "google", w: 6, ok: title.length >= 10 && title.length <= 80, title: "Заголовок страницы (title)", fix: title ? "Заголовок «" + title.slice(0, 60) + "» слишком " + (title.length < 10 ? "короткий" : "длинный") + ". Напишите 30–65 символов: кто вы, что делаете и где." : "У страницы нет заголовка title. Это первое, что видит человек в выдаче Google." },
    { id: "desc", group: "google", w: 5, ok: desc.length >= 50, title: "Описание для поиска (meta description)", fix: "Добавьте описание 120–160 символов с услугой и городом: его Google показывает под ссылкой." },
    { id: "h1", group: "google", w: 4, ok: h1s.length === 1, title: "Один главный заголовок H1", fix: h1s.length ? "На странице " + h1s.length + " заголовков H1. Оставьте один, который говорит, что вы делаете." : "На странице нет заголовка H1, который объясняет, чем вы занимаетесь." },
    { id: "sitemap", group: "google", w: 4, ok: !!sitemapOk, title: "Карта сайта (sitemap.xml)", fix: "Нет карты сайта. Без неё поисковикам сложнее найти все ваши страницы." },
    { id: "viewport", group: "google", w: 4, ok: !!viewport, title: "Адаптация под телефоны", fix: "Сайт не настроен под мобильные. Большинство клиентов ищут с телефона, и Google оценивает именно мобильную версию." },
    { id: "speed", group: "google", w: 4, ok: page.ms < 2500, title: "Скорость ответа сервера", fix: "Сайт отвечает " + (page.ms / 1000).toFixed(1) + " с. Медленные сайты теряют клиентов и позиции." },
    { id: "lang", group: "google", w: 2, ok: !!lang, title: "Указан язык страницы", fix: "Укажите язык страницы (ru, kk или en), чтобы поисковики показывали её нужной аудитории." },
    { id: "canonical", group: "google", w: 2, ok: !!canonical, title: "Каноническая ссылка", fix: "Добавьте canonical, чтобы дубли страниц не мешали друг другу в поиске." },
    { id: "og", group: "google", w: 2, ok: !!ogTitle, title: "Превью для соцсетей и мессенджеров", fix: "Добавьте Open Graph: ссылка на сайт в WhatsApp и Telegram будет показываться с картинкой и названием." },
    { id: "text", group: "ai", w: 10, ok: words >= 250 && !spaShell, title: "Текст виден без JavaScript", fix: spaShell ? "Сайт собран на JavaScript: роботы ИИ видят почти пустую страницу (" + words + " слов). Нужен текст прямо в HTML." : "На главной всего " + words + " слов. ИИ нечего о вас пересказать: опишите услуги, цены, адрес и преимущества." },
    { id: "gptbot", group: "ai", w: 6, ok: allow("GPTBot") && allow("OAI-SearchBot") && allow("ChatGPT-User"), title: "Доступ для ChatGPT", fix: "robots.txt закрывает сайт от роботов OpenAI (GPTBot, OAI-SearchBot). ChatGPT не сможет прочитать и посоветовать вас." },
    { id: "google-ai", group: "ai", w: 4, ok: allow("Google-Extended"), title: "Доступ для Gemini", fix: "robots.txt закрывает сайт от Google-Extended. Gemini не сможет использовать ваши страницы в ответах." },
    { id: "schema", group: "ai", w: 7, ok: hasOrg, title: "Данные о компании (JSON-LD)", fix: "Нет структурированных данных о компании. Разметка Organization/LocalBusiness говорит ИИ, кто вы, где вы и что продаёте." },
    { id: "faq", group: "ai", w: 4, ok: hasFaq, title: "Разметка вопросов и ответов", fix: "Добавьте FAQ с реальными ответами (цены, сроки, условия) и разметкой FAQPage — ИИ охотно цитирует такие ответы." },
    { id: "llms", group: "ai", w: 3, ok: !!llmsOk, title: "Файл llms.txt", fix: "Нет llms.txt — короткой справки о компании специально для ИИ-ассистентов." },
    { id: "phone", group: "ai", w: 4, ok: phone, title: "Телефон на сайте", fix: "На странице не найден телефон. ИИ и карты сверяют контакты: одинаковый номер везде повышает доверие." },
    { id: "address", group: "ai", w: 4, ok: address, title: "Город и адрес на сайте", fix: "Не найден город или адрес. На вопрос «где в моём городе…» ИИ советует тех, у кого город указан явно." },
    { id: "prices", group: "ai", w: 3, ok: prices, title: "Цены на сайте", fix: "Не найдены цены. Клиенты спрашивают ИИ «сколько стоит», и он называет тех, у кого цены указаны." }
  ];

  return {
    finalUrl: page.url, status: page.status, ms: page.ms, title, description: desc, h1: h1s[0] || "",
    words, ldTypes, text: text.slice(0, 6000), checks
  };
}

function scoreOf(checks, group) {
  const list = checks.filter(c => !group || c.group === group);
  const total = list.reduce((s, c) => s + c.w, 0);
  const got = list.reduce((s, c) => s + (c.ok ? c.w : 0), 0);
  return total ? Math.round(got / total * 100) : 0;
}

async function openaiJson(prompt, env) {
  const r = await fetch("https://api.openai.com/v1/chat/completions", {
    method: "POST",
    headers: { "content-type": "application/json", authorization: "Bearer " + env.OPENAI_API_KEY },
    body: JSON.stringify({ model: env.OPENAI_EXTRACT_MODEL || env.OPENAI_MODEL || "gpt-4o-mini", response_format: { type: "json_object" }, messages: [{ role: "user", content: prompt }], temperature: 0 })
  });
  if (!r.ok) throw new Error("openai " + r.status);
  const j = await r.json();
  return JSON.parse(j.choices[0].message.content);
}

async function geminiText(prompt, env, grounded) {
  const model = env.GEMINI_MODEL || "gemini-2.5-flash";
  const body = { contents: [{ role: "user", parts: [{ text: prompt }] }] };
  if (grounded) body.tools = [{ google_search: {} }];
  const r = await fetch("https://generativelanguage.googleapis.com/v1beta/models/" + model + ":generateContent?key=" + encodeURIComponent(env.GEMINI_API_KEY), {
    method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body)
  });
  if (!r.ok) throw new Error("gemini " + r.status);
  const j = await r.json();
  return ((j.candidates || [])[0]?.content?.parts || []).map(p => p.text || "").join("").trim();
}

async function chatgptAnswer(prompt, env) {
  const r = await fetch("https://api.openai.com/v1/responses", {
    method: "POST",
    headers: { "content-type": "application/json", authorization: "Bearer " + env.OPENAI_API_KEY },
    body: JSON.stringify({ model: env.OPENAI_MODEL || "gpt-4o-mini", tools: [{ type: env.OPENAI_SEARCH_TOOL || "web_search_preview", user_location: { type: "approximate", country: "KZ" } }], input: prompt })
  });
  if (!r.ok) throw new Error("openai " + r.status);
  const j = await r.json();
  if (j.output_text) return j.output_text.trim();
  return (j.output || []).flatMap(o => o.content || []).map(c => c.text || "").join("").trim();
}

async function profileBusiness(site, host, env) {
  const fallback = { name: (site.title.split(/[|\-–—:]/)[0] || host).trim().slice(0, 60), niche: "", city: "", queries: [] };
  const prompt = "Ниже текст главной страницы сайта " + host + ". Определи по нему бизнес. Ответь строго JSON: {\"name\":\"название компании как его пишут клиенты\",\"aliases\":[\"другие написания названия\"],\"niche\":\"чем занимается, 2-4 слова в родительном/именительном падеже для поискового запроса, например 'курсы IELTS'\",\"city\":\"город, если указан, иначе пусто\",\"queries\":[\"2 запроса, которые клиент этого бизнеса задал бы ИИ-ассистенту на русском, без названия компании, с городом если он известен\"]}\n\nTITLE: " + site.title + "\nDESCRIPTION: " + site.description + "\nTEXT: " + site.text.slice(0, 4000);
  try {
    if (env.OPENAI_API_KEY) return Object.assign(fallback, await openaiJson(prompt, env));
    if (env.GEMINI_API_KEY) {
      const t = await geminiText(prompt, env, false);
      const m = t.match(/\{[\s\S]*\}/);
      if (m) return Object.assign(fallback, JSON.parse(m[0]));
    }
  } catch (e) { }
  return fallback;
}

function mentioned(answer, profile, host) {
  const a = (answer || "").toLowerCase();
  const base = host.replace(/^www\./, "");
  const names = [profile.name, ...(profile.aliases || []), base, base.split(".")[0]].filter(n => n && n.length >= 3).map(n => n.toLowerCase());
  return names.some(n => a.includes(n));
}

async function checkAssistants(profile, host, env) {
  const queries = (profile.queries || []).filter(Boolean).slice(0, 2);
  if (!queries.length && profile.niche) queries.push("Посоветуй, где " + profile.niche + (profile.city ? " в городе " + profile.city : "") + ". Назови конкретные компании.");
  const result = { queries, chatgpt: null, gemini: null };
  if (!queries.length) return result;
  const wrap = q => q + "\nОтветь списком из 3–7 конкретных компаний с коротким пояснением.";
  const run = async (fn, key) => {
    if (!env[key]) return { available: false };
    const items = await Promise.all(queries.map(async q => {
      try { const ans = await fn(wrap(q)); return { query: q, mentioned: mentioned(ans, profile, host), excerpt: ans.slice(0, 700) }; }
      catch (e) { return { query: q, error: true }; }
    }));
    const done = items.filter(i => !i.error);
    return { available: done.length > 0, items, hits: done.filter(i => i.mentioned).length, total: done.length };
  };
  const [c, g] = await Promise.all([
    run(q => chatgptAnswer(q, env), "OPENAI_API_KEY"),
    run(q => geminiText(q, env, true), "GEMINI_API_KEY")
  ]);
  result.chatgpt = c; result.gemini = g;
  return result;
}

async function checkGoogle(profile, host, env) {
  if (!env.SERPER_API_KEY) return { available: false };
  const base = host.replace(/^www\./, "");
  const serper = async q => {
    const r = await fetch("https://google.serper.dev/search", {
      method: "POST", headers: { "x-api-key": env.SERPER_API_KEY, "content-type": "application/json" },
      body: JSON.stringify({ q, gl: env.SERPER_GL || "kz", hl: "ru", num: 20 })
    });
    if (!r.ok) throw new Error("serper " + r.status);
    return r.json();
  };
  try {
    const site = await serper("site:" + base);
    const indexed = (site.organic || []).length;
    const est = site.searchInformation && site.searchInformation.totalResults ? Number(site.searchInformation.totalResults) : null;
    const rankings = [];
    for (const q of (profile.queries || []).slice(0, 2).concat(profile.niche ? [profile.niche + (profile.city ? " " + profile.city : "")] : []).slice(0, 3)) {
      const s = await serper(q);
      const org = s.organic || [];
      const idx = org.findIndex(o => (o.link || "").includes(base));
      rankings.push({ query: q, position: idx >= 0 ? (org[idx].position || idx + 1) : null, top: org.slice(0, 3).map(o => ({ title: o.title, domain: (o.link || "").replace(/^https?:\/\//, "").split("/")[0] })) });
    }
    return { available: true, indexed, indexedEstimate: est, rankings };
  } catch (e) { return { available: false, error: true }; }
}

async function notifyLead(env, payload) {
  if (!env.TELEGRAM_BOT_TOKEN || !env.TELEGRAM_CHAT_ID) return;
  const text = "Новый аудит\nСайт: " + payload.url + "\nEmail: " + payload.email + "\nОценка: " + payload.score + "/100 (Google " + payload.google + ", ИИ " + payload.ai + ")" + (payload.profile && payload.profile.niche ? "\nНиша: " + payload.profile.niche + (payload.profile.city ? ", " + payload.profile.city : "") : "");
  try {
    await fetch("https://api.telegram.org/bot" + env.TELEGRAM_BOT_TOKEN + "/sendMessage", {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ chat_id: env.TELEGRAM_CHAT_ID, text, disable_web_page_preview: true })
    });
  } catch (e) { }
}

async function runAudit({ url: rawUrl, email }, env = process.env) {
  const url = normalizeUrl(rawUrl);
  const mail = String(email || "").trim();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(mail)) throw new Error("Укажите корректный email");
  await assertPublicHost(url.hostname);
  const origin = url.origin;
  const [page, robots, sitemap, llms] = await Promise.all([
    fetchText(url.toString()),
    fetchText(origin + "/robots.txt", { timeout: 6000 }),
    fetchText(origin + "/sitemap.xml", { timeout: 6000 }),
    fetchText(origin + "/llms.txt", { timeout: 6000 })
  ]);
  const site = analyzeSite(page, robots.ok ? robots.text : "", sitemap, llms, url);
  const host = new URL(page.url || url).hostname;
  const profile = page.ok ? await profileBusiness(site, host, env) : { name: host, niche: "", city: "", queries: [] };
  const [assistants, google] = await Promise.all([
    page.ok ? checkAssistants(profile, host, env) : Promise.resolve({ queries: [] }),
    page.ok ? checkGoogle(profile, host, env) : Promise.resolve({ available: false })
  ]);
  const score = scoreOf(site.checks), googleScore = scoreOf(site.checks, "google"), aiScore = scoreOf(site.checks, "ai");
  const fixes = site.checks.filter(c => !c.ok).sort((a, b) => b.w - a.w).map(c => ({ id: c.id, group: c.group, title: c.title, fix: c.fix, weight: c.w }));
  const out = {
    url: url.toString(), finalUrl: site.finalUrl, host, score, googleScore, aiScore,
    site: { status: site.status, ms: site.ms, title: site.title, description: site.description, h1: site.h1, words: site.words, ldTypes: site.ldTypes },
    profile: { name: profile.name, niche: profile.niche, city: profile.city },
    checks: site.checks.map(c => ({ id: c.id, group: c.group, ok: c.ok, title: c.title })),
    fixes, assistants, google, checkedAt: new Date().toISOString()
  };
  await notifyLead(env, { url: out.finalUrl || out.url, email: mail, score, google: googleScore, ai: aiScore, profile: out.profile });
  return out;
}

module.exports = { runAudit, analyzeSite, parseRobots, robotsAllows, normalizeUrl };
