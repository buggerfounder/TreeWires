// /api/account: регистрация, вход и холсты пользователя (Upstash Redis)
const crypto = require("crypto");
const URL_ = process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL;
const TOKEN = process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN;
const SESSION = 60 * 60 * 24 * 30, MAX = 400000, LIMIT = 30;

async function redis(...cmd) {
  const r = await fetch(URL_, { method: "POST", headers: { Authorization: "Bearer " + TOKEN }, body: JSON.stringify(cmd) });
  const j = await r.json();
  if (!r.ok || j.error) throw new Error(j.error || "redis");
  return j.result;
}
const sha = (s) => crypto.createHash("sha256").update(s).digest("hex");
const hash = (p, salt) => crypto.scryptSync(p, salt, 32).toString("hex");
async function hit(key, sec) { const n = await redis("INCR", key); if (n === 1) await redis("EXPIRE", key, sec); return n; }

module.exports = async (req, res) => {
  res.setHeader("Cache-Control", "no-store");
  const out = (status, body) => res.status(status).json(body);
  if (req.method !== "POST") return out(405, { error: "Метод не поддерживается" });
  if (!URL_ || !TOKEN) return out(500, { error: "База данных не подключена" });
  try {
    const b = typeof req.body === "string" ? JSON.parse(req.body) : req.body || {};
    const ip = req.headers["x-real-ip"] || String(req.headers["x-forwarded-for"] || "?").split(",")[0];

    if (b.action === "register" || b.action === "login") {
      const login = String(b.login || "").trim().toLowerCase(), pass = String(b.password || "");
      if (!/^[a-z0-9_]{3,24}$/.test(login)) return out(400, { error: "Логин: 3–24 символа, латиница, цифры или _" });
      if (pass.length < 8 || pass.length > 100) return out(400, { error: "Пароль: от 8 до 100 символов" });
      if (b.action === "register") {
        if ((await hit("reg:" + ip, 3600)) > 5) return out(429, { error: "Слишком много регистраций. Подождите час" });
        const salt = crypto.randomBytes(16).toString("hex");
        const ok = await redis("SET", "user:" + login, JSON.stringify({ salt, h: hash(pass, salt) }), "NX");
        if (!ok) return out(409, { error: "Этот логин занят" });
      } else {
        const fail = "fail:" + ip + ":" + login;
        if (Number(await redis("GET", fail)) >= 10) return out(429, { error: "Слишком много попыток. Подождите 15 минут" });
        const raw = await redis("GET", "user:" + login), u = raw && JSON.parse(raw);
        if (!u || hash(pass, u.salt) !== u.h) { await hit(fail, 900); return out(401, { error: "Неверный логин или пароль" }); }
      }
      const token = crypto.randomBytes(32).toString("hex");
      await redis("SET", "sess:" + sha(token), login, "EX", SESSION);
      return out(200, { token, login });
    }

    const sess = "sess:" + sha(String(b.token || ""));
    const user = await redis("GET", sess);
    if (!user) return out(401, { error: "Войдите заново" });
    const meta = "cmeta:" + user, dataKey = (id) => "cdata:" + user + ":" + id;

    if (b.action === "logout") { await redis("DEL", sess); return out(200, {}); }
    if (b.action === "list") {
      const flat = await redis("HGETALL", meta), items = [];
      for (let i = 0; i < flat.length; i += 2) items.push({ id: flat[i], ...JSON.parse(flat[i + 1]) });
      return out(200, { items: items.sort((x, y) => y.at - x.at) });
    }
    let id = String(b.id || "");
    const old = id && (await redis("HGET", meta, id));
    if (b.action === "save") {
      if (typeof b.data !== "string" || b.data.length > MAX) return out(413, { error: "Холст слишком большой" });
      const g = JSON.parse(b.data);
      if (!Array.isArray(g.nodes) || !Array.isArray(g.edges)) return out(400, { error: "Это не похоже на схему" });
      if (id) {
        if (!old || JSON.parse(old).at !== b.base) return out(409, { error: "Холст изменён в другом месте" });
      } else {
        if ((await redis("HLEN", meta)) >= LIMIT) return out(400, { error: "Достигнут лимит: " + LIMIT + " холстов" });
        id = crypto.randomBytes(8).toString("hex");
      }
      const at = Date.now();
      await redis("SET", dataKey(id), b.data);
      await redis("HSET", meta, id, JSON.stringify({ name: String(b.name || "Без названия").slice(0, 60), at, n: g.nodes.length }));
      return out(200, { id, at });
    }
    if (!old) return out(404, { error: "Холст не найден" });
    if (b.action === "open") return out(200, { data: await redis("GET", dataKey(id)), at: JSON.parse(old).at });
    if (b.action === "delete") { await redis("HDEL", meta, id); await redis("DEL", dataKey(id)); return out(200, {}); }
    return out(400, { error: "Неизвестное действие" });
  } catch (e) {
    return out(500, { error: "Ошибка сервера" });
  }
};
