// Vercel Serverless Function: /api/vault
// Личный раздел владельца. Холсты приходят уже зашифрованными в браузере (AES-GCM, ключ получается из пароля,
// который сюда не отправляется), поэтому сервер хранит только шифротекст и ключа не знает.
// Доступ только у аккаунта из переменной окружения VAULT_USER; всем остальным (и если переменная не задана)
// ответ такой же, как на любой несуществующий запрос. Ключи в базе начинаются с "vlt:", админ-панель их не читает.

const crypto = require("crypto");
const { sameOrigin } = require("./_guard");
const URL_ = process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL;
const TOKEN = process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN;
const OWNER = String(process.env.VAULT_USER || "").trim().toLowerCase();
const CFG = "vlt:cfg", IDX = "vlt:idx", LIMIT = 3, MAXD = 600000, MAXL = 4000;
const B64 = /^[A-Za-z0-9+/]+={0,2}$/;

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

async function hit(key, sec) {
  const n = await redis(["INCR", key]);
  if (n === 1) await redis(["EXPIRE", key, sec]);
  return n;
}

// логин по проверенной сессии (как в share.js)
async function who(token) {
  if (!token) return null;
  const h = crypto.createHash("sha256").update(String(token)).digest("hex");
  const [user, salt] = String((await redis(["GET", "sess:" + h])) || "").split("|");
  if (!user) return null;
  const rec = JSON.parse((await redis(["GET", "user:" + user])) || "null");
  return rec && !rec.del && rec.salt === salt ? user : null;
}

const enc = (o, max) =>
  o && typeof o.iv === "string" && typeof o.ct === "string" &&
  o.iv.length <= 32 && B64.test(o.iv) && o.ct.length <= max && B64.test(o.ct);
const idOk = (id) => typeof id === "string" && /^[a-f0-9]{16}$/.test(id);

module.exports = async (req, res) => {
  res.setHeader("Cache-Control", "no-store");
  const none = () => res.status(404).json({ error: "Нет такого действия" });
  if (req.method !== "POST" || !OWNER || !URL_ || !TOKEN || !sameOrigin(req)) return none();
  try {
    const b = typeof req.body === "string" ? JSON.parse(req.body) : req.body || {};
    const ip = req.headers["x-real-ip"] || String(req.headers["x-forwarded-for"] || "?").split(",")[0].trim();
    if (Number(await redis(["GET", "rl:vf:" + ip])) >= 15 || (await hit("rl:v:" + ip, 600)) > 120)
      return res.status(429).json({ error: "Слишком много запросов. Подождите" });
    if ((await who(b.token)) !== OWNER) {
      await hit("rl:vf:" + ip, 600);
      return none();
    }

    if (b.action === "status") {
      const cfg = await redis(["GET", CFG]);
      const flat = (await redis(["HGETALL", IDX])) || [], items = [];
      for (let i = 0; i < flat.length; i += 2) items.push({ id: flat[i], ...JSON.parse(flat[i + 1]) });
      return res.status(200).json({ cfg: cfg ? JSON.parse(cfg) : null, items: items.sort((x, y) => y.at - x.at) });
    }

    if (b.action === "setup") {
      const c = b.cfg;
      if (!c || typeof c.salt !== "string" || !B64.test(c.salt) || c.salt.length > 64 ||
          !Number.isInteger(c.iter) || c.iter < 100000 || c.iter > 5000000 || !enc(c.ver, 200))
        return res.status(400).json({ error: "Неверные данные" });
      const ok = await redis(["SET", CFG, JSON.stringify({ salt: c.salt, iter: c.iter, ver: c.ver }), "NX"]);
      if (!ok) return res.status(409).json({ error: "Пароль уже задан" });
      return res.status(200).json({ ok: true });
    }

    if (b.action === "get") {
      if (!idOk(b.id)) return res.status(400).json({ error: "Неверный id" });
      const v = await redis(["GET", "vlt:d:" + b.id]), m = await redis(["HGET", IDX, b.id]);
      if (!v || !m) return res.status(404).json({ error: "Холст не найден" });
      return res.status(200).json({ data: JSON.parse(v), at: JSON.parse(m).at });
    }

    if (b.action === "put") {
      if (!enc(b.data, MAXD) || !enc(b.lab, MAXL)) return res.status(400).json({ error: "Неверные данные" });
      let id = b.id;
      if (id !== undefined && id !== null) {
        if (!idOk(id)) return res.status(400).json({ error: "Неверный id" });
        const m = await redis(["HGET", IDX, id]);
        if (!m) return res.status(404).json({ error: "Холст не найден" });
        if (JSON.parse(m).at !== b.base) return res.status(409).json({ error: "Холст изменён в другом месте" });
      } else {
        if ((await redis(["HLEN", IDX])) >= LIMIT) return res.status(400).json({ error: "Достигнут лимит: " + LIMIT + " холста" });
        id = crypto.randomBytes(8).toString("hex");
      }
      const at = Date.now();
      await redis(["SET", "vlt:d:" + id, JSON.stringify({ iv: b.data.iv, ct: b.data.ct })]);
      await redis(["HSET", IDX, id, JSON.stringify({ lab: { iv: b.lab.iv, ct: b.lab.ct }, at, sz: b.data.ct.length })]);
      return res.status(200).json({ id, at });
    }

    if (b.action === "delete") {
      if (!idOk(b.id)) return res.status(400).json({ error: "Неверный id" });
      await redis(["DEL", "vlt:d:" + b.id]);
      await redis(["HDEL", IDX, b.id]);
      return res.status(200).json({ ok: true });
    }

    return none();
  } catch (e) {
    return res.status(500).json({ error: "Ошибка сервера" });
  }
};
