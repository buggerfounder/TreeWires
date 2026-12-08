// Vercel Serverless Function: /api/share
// Хранит схемы по коду в Upstash Redis (подключается в Vercel → Storage).

const URL_ = process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL;
const TOKEN = process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN;
const TTL = 60 * 60 * 24 * 180; // коды живут 180 дней, каждое обновление продлевает срок
const MAX = 400000;             // максимальный размер схемы, символов
const AL = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";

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

function rnd(n) {
  const b = require("crypto").randomBytes(n);
  let s = "";
  for (let i = 0; i < n; i++) s += AL[b[i] % AL.length];
  return s;
}

const plain = (s) => String(s || "").toUpperCase().replace(/[^A-Z0-9]/g, "");

module.exports = async (req, res) => {
  res.setHeader("Cache-Control", "no-store");
  if (!URL_ || !TOKEN) return res.status(500).json({ error: "База данных не подключена" });
  try {
    if (req.method === "GET") {
      const code = plain(req.query.code);
      if (code.length !== 8) return res.status(400).json({ error: "Неверный код" });
      const v = await redis(["GET", "share:" + code]);
      if (!v) return res.status(404).json({ error: "Такого кода нет" });
      return res.status(200).json({ data: JSON.parse(v).data });
    }

    if (req.method === "POST") {
      const body = typeof req.body === "string" ? JSON.parse(req.body) : req.body || {};
      const data = body.data;
      if (typeof data !== "string" || data.length > MAX)
        return res.status(413).json({ error: "Схема слишком большая" });
      try {
        const g = JSON.parse(data);
        if (!Array.isArray(g.nodes) || !Array.isArray(g.edges)) throw 0;
      } catch (e) {
        return res.status(400).json({ error: "Это не похоже на схему" });
      }

      let code = plain(body.code), key;
      if (code) {
        // обновление: нужен ключ создателя
        const old = await redis(["GET", "share:" + code]);
        if (!old) return res.status(404).json({ error: "Такого кода нет" });
        const o = JSON.parse(old);
        if (!body.key || body.key !== o.key)
          return res.status(403).json({ error: "Обновить может только тот, кто создал код" });
        key = o.key;
      } else {
        for (let i = 0; i < 5 && !code; i++) {
          const c = rnd(8);
          if (!(await redis(["EXISTS", "share:" + c]))) code = c;
        }
        if (!code) return res.status(500).json({ error: "Не удалось создать код" });
        key = rnd(32);
      }
      await redis(["SET", "share:" + code, JSON.stringify({ data, key, at: Date.now() }), "EX", TTL]);
      return res.status(200).json({ code: code.slice(0, 4) + "-" + code.slice(4), key });
    }

    res.setHeader("Allow", "GET, POST");
    return res.status(405).json({ error: "Метод не поддерживается" });
  } catch (e) {
    return res.status(500).json({ error: "Ошибка сервера" });
  }
};
