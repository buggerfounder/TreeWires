// Vercel Serverless Function: /api/file
// Файлы-вложения к схемам. Хранятся в том же Upstash Redis, что и схемы:
// файл режется на куски по 512 КБ (base64), каждый кусок лежит под своим ключом.
// Файл можно скачать, зная его id; id хранится внутри схемы, поэтому открыть файл может каждый, у кого есть код схемы.
// Срок жизни — 180 дней; каждое обновление кода продлевает срок файлов (см. _files.js).

const crypto = require("crypto");
const { sameOrigin } = require("./_guard");
const URL_ = process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL;
const TOKEN = process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN;
const { ID, TTL, CHUNK, MAXFILE } = require("./_files");
const HOURLY = 400; // не больше 400 кусков (≈200 МБ) в час с одного адреса
const AL = "ABCDEFGHJKMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789";
const B64 = /^[A-Za-z0-9+/]+={0,2}$/;
const MAXB64 = Math.ceil(CHUNK / 3) * 4;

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
  const b = crypto.randomBytes(n);
  let s = "";
  for (let i = 0; i < n; i++) s += AL[b[i] % AL.length];
  return s;
}

async function quota(ip, n) {
  const k = "up:" + ip;
  const v = await redis(["INCRBY", k, n]);
  if (v === n) await redis(["EXPIRE", k, 3600]);
  return v <= HOURLY;
}

module.exports = async (req, res) => {
  res.setHeader("Cache-Control", "no-store");
  if (!URL_ || !TOKEN) return res.status(500).json({ error: "База данных не подключена" });
  try {
    if (req.method === "GET") {
      const id = String(req.query.id || "");
      if (!ID.test(id)) return res.status(400).json({ error: "Неверный id файла" });
      const raw = await redis(["GET", "file:" + id + ":m"]);
      if (!raw) return res.status(404).json({ error: "Файл не найден или срок хранения истёк" });
      const m = JSON.parse(raw);
      if (req.query.i === undefined) return res.status(200).json({ name: m.name, type: m.type, size: m.size, n: m.n });
      const i = Number(req.query.i);
      if (!Number.isInteger(i) || i < 0 || i >= m.n) return res.status(400).json({ error: "Неверный номер части" });
      const data = await redis(["GET", "file:" + id + ":" + i]);
      if (!data) return res.status(404).json({ error: "Часть файла не найдена" });
      return res.status(200).json({ data });
    }

    if (req.method === "POST") {
      if (!sameOrigin(req)) return res.status(403).json({ error: "Запрос с другого сайта отклонён" });
      const b = typeof req.body === "string" ? JSON.parse(req.body) : req.body || {};

      if (b.action === "init") {
        const size = Number(b.size);
        if (!Number.isInteger(size) || size < 1) return res.status(400).json({ error: "Пустой файл" });
        if (size > MAXFILE) return res.status(413).json({ error: "Файл больше " + MAXFILE / 1048576 + " МБ" });
        const n = Math.ceil(size / CHUNK);
        const ip = req.headers["x-real-ip"] || String(req.headers["x-forwarded-for"] || "?").split(",")[0];
        if (!(await quota(ip, n))) return res.status(429).json({ error: "Слишком много загрузок. Подождите час" });
        const id = rnd(20), uk = rnd(32);
        const meta = {
          name: String(b.name || "файл").slice(0, 120),
          type: String(b.type || "").slice(0, 100),
          size, n, uk, at: Date.now(),
        };
        await redis(["SET", "file:" + id + ":m", JSON.stringify(meta), "EX", TTL]);
        return res.status(200).json({ id, uk, n, chunk: CHUNK });
      }

      if (b.action === "put") {
        const id = String(b.id || "");
        if (!ID.test(id)) return res.status(400).json({ error: "Неверный id файла" });
        const raw = await redis(["GET", "file:" + id + ":m"]);
        if (!raw) return res.status(404).json({ error: "Загрузка не найдена" });
        const m = JSON.parse(raw);
        const a = Buffer.from(String(b.uk || "")), k = Buffer.from(m.uk);
        if (a.length !== k.length || !crypto.timingSafeEqual(a, k)) return res.status(403).json({ error: "Нет доступа к загрузке" });
        const i = Number(b.i);
        if (!Number.isInteger(i) || i < 0 || i >= m.n) return res.status(400).json({ error: "Неверный номер части" });
        const d = b.data;
        if (typeof d !== "string" || !d.length || d.length > MAXB64 || !B64.test(d))
          return res.status(400).json({ error: "Неверные данные части" });
        await redis(["SET", "file:" + id + ":" + i, d, "EX", TTL]);
        return res.status(200).json({ ok: true });
      }

      return res.status(400).json({ error: "Неизвестное действие" });
    }

    res.setHeader("Allow", "GET, POST");
    return res.status(405).json({ error: "Метод не поддерживается" });
  } catch (e) {
    return res.status(500).json({ error: "Ошибка сервера" });
  }
};
