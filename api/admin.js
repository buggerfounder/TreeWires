// Vercel Serverless Function: /api/admin
// Пароль берётся из переменной окружения ADMIN_PASSWORD (в код и в GitHub его не писать).
const crypto = require("crypto");
const URL_ = process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL;
const TOKEN = process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN;
const PASS = process.env.ADMIN_PASSWORD;
const NOTES = "admin:notes";

async function redis(cmd) {
  const r = await fetch(URL_, {
    method: "POST",
    headers: { Authorization: "Bearer " + TOKEN, "Content-Type": "application/json" },
    body: JSON.stringify(cmd),
  });
  const j = await r.json();
  if (!r.ok || j.error) throw new Error(j.error || "redis " + r.status);
  return j.result;
}
const sha = (s) => crypto.createHash("sha256").update(String(s)).digest();
const idOf = (code) => sha(code).toString("hex").slice(0, 24);

async function allCodes() {
  const set = new Set();
  let cur = "0";
  do {
    const [next, keys] = await redis(["SCAN", cur, "MATCH", "share:*", "COUNT", 500]);
    keys.forEach((k) => set.add(k.slice(6)));
    cur = String(next);
  } while (cur !== "0");
  return [...set];
}

async function list() {
  const codes = await allCodes();
  const flat = (await redis(["HGETALL", NOTES])) || [];
  const notes = {};
  for (let i = 0; i < flat.length; i += 2) notes[flat[i]] = flat[i + 1];
  const items = [];
  for (let i = 0; i < codes.length; i += 10) {
    const part = codes.slice(i, i + 10);
    const vals = await redis(["MGET", ...part.map((c) => "share:" + c)]);
    part.forEach((c, k) => {
      if (!vals[k]) return;
      let at = 0, n = 0, title = "";
      try {
        const v = JSON.parse(vals[k]);
        const g = JSON.parse(v.data);
        at = v.at; n = g.nodes.length;
        title = String((g.nodes[0] && g.nodes[0].t) || "").slice(0, 60);
      } catch (e) {}
      items.push({ id: idOf(c), at, n, title, note: notes[c] || "" });
    });
  }
  return items.sort((a, b) => b.at - a.at);
}

module.exports = async (req, res) => {
  res.setHeader("Cache-Control", "no-store");
  if (req.method !== "POST") return res.status(405).json({ error: "Метод не поддерживается" });
  if (!URL_ || !TOKEN) return res.status(500).json({ error: "База данных не подключена" });
  if (!PASS) return res.status(500).json({ error: "Не задана переменная ADMIN_PASSWORD" });
  try {
    const body = typeof req.body === "string" ? JSON.parse(req.body) : req.body || {};

    // защита от перебора: 10 неверных паролей с одного IP за 15 минут
    const ip = req.headers["x-real-ip"] || String(req.headers["x-forwarded-for"] || "?").split(",")[0];
    const failKey = "admin:fail:" + ip;
    if (Number(await redis(["GET", failKey])) >= 10)
      return res.status(429).json({ error: "Слишком много попыток. Подождите 15 минут" });
    if (!crypto.timingSafeEqual(sha(body.password || ""), sha(PASS))) {
      await redis(["INCR", failKey]);
      await redis(["EXPIRE", failKey, 900]);
      return res.status(401).json({ error: "Неверный пароль" });
    }

    if (body.action === "list") return res.status(200).json({ items: await list() });

    const code = (await allCodes()).find((c) => idOf(c) === body.id);
    if (!code) return res.status(404).json({ error: "Этого кода уже нет. Обновите список" });

    if (body.action === "reveal")
      return res.status(200).json({ code: code.slice(0, 4) + "-" + code.slice(4) });
    if (body.action === "preview") {
      const v = await redis(["GET", "share:" + code]);
      return res.status(200).json({ data: v ? JSON.parse(v).data : null });
    }
    if (body.action === "note") {
      const t = String(body.note || "").slice(0, 2000);
      await redis(t.trim() ? ["HSET", NOTES, code, t] : ["HDEL", NOTES, code]);
      return res.status(200).json({ ok: true });
    }
    if (body.action === "delete") {
      await redis(["DEL", "share:" + code]);
      await redis(["HDEL", NOTES, code]);
      return res.status(200).json({ ok: true });
    }
    return res.status(400).json({ error: "Неизвестное действие" });
  } catch (e) {
    return res.status(500).json({ error: "Ошибка сервера" });
  }
};
