"use strict";

const { runAudit } = require("./_lib/audit-core");

const hits = new Map();

function limited(ip) {
  const now = Date.now();
  const list = (hits.get(ip) || []).filter(t => now - t < 10 * 60 * 1000);
  list.push(now);
  hits.set(ip, list);
  return list.length > 5;
}

module.exports = async (req, res) => {
  res.setHeader("access-control-allow-origin", "*");
  res.setHeader("access-control-allow-methods", "POST, OPTIONS");
  res.setHeader("access-control-allow-headers", "content-type");
  if (req.method === "OPTIONS") return res.status(204).end();
  if (req.method !== "POST") return res.status(405).json({ error: "Используйте POST" });
  const ip = String(req.headers["x-forwarded-for"] || "").split(",")[0].trim() || "anon";
  if (limited(ip)) return res.status(429).json({ error: "Слишком много проверок подряд. Попробуйте через 10 минут." });
  let body = req.body;
  if (typeof body === "string") { try { body = JSON.parse(body); } catch (e) { body = {}; } }
  try {
    const result = await runAudit({ url: body && body.url, email: body && body.email });
    res.setHeader("cache-control", "no-store");
    return res.status(200).json(result);
  } catch (e) {
    return res.status(400).json({ error: e.message || "Не удалось проверить сайт" });
  }
};

