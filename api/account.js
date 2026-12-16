// /api/account: регистрация, вход и холсты пользователя (Upstash Redis)
const crypto = require("crypto");
const { sameOrigin, safeEq } = require("./_guard");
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
  if (!sameOrigin(req)) return out(403, { error: "Запрос с другого сайта отклонён" });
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
        const fail = "fail:" + ip + ":" + login, failIp = "failip:" + ip;
        // не больше 10 неверных попыток на один логин и 30 на любые логины с одного адреса за 15 минут
        if (Number(await redis("GET", fail)) >= 10 || Number(await redis("GET", failIp)) >= 30) return out(429, { error: "Слишком много попыток. Подождите 15 минут" });
        const raw = await redis("GET", "user:" + login), u = raw && JSON.parse(raw);
        // пароль считается и для несуществующего логина, чтобы по времени ответа нельзя было узнать, есть ли такой аккаунт
        const good = u ? safeEq(hash(pass, u.salt), u.h) : (hash(pass, "0".repeat(32)), false);
        if (!good) { await hit(fail, 900); await hit(failIp, 900); return out(401, { error: "Неверный логин или пароль" }); }
      }
      const rec = JSON.parse(await redis("GET", "user:" + login));
      if (rec.del) return out(403, { error: "Аккаунт удалён администратором" });
      const token = crypto.randomBytes(32).toString("hex");
      await redis("SET", "sess:" + sha(token), login + "|" + rec.salt, "EX", SESSION);
      return out(200, { token, login });
    }

    const sess = "sess:" + sha(String(b.token || ""));
    // сессия перестаёт действовать после смены пароля, удаления или пересоздания аккаунта
    const [user, salt] = String((await redis("GET", sess)) || "").split("|");
    const rec = user && JSON.parse((await redis("GET", "user:" + user)) || "null");
    if (!rec || rec.del || rec.salt !== salt) return out(401, { error: "Войдите заново" });
    const meta = "cmeta:" + user, dataKey = (id) => "cdata:" + user + ":" + id;

    if (b.action === "logout") { await redis("DEL", sess); return out(200, {}); }
    if (b.action === "list") {
      const flat = await redis("HGETALL", meta), items = [];
      for (let i = 0; i < flat.length; i += 2) { const m = JSON.parse(flat[i + 1]); if (!m.del) items.push({ id: flat[i], ...m }); }
      return out(200, { items: items.sort((x, y) => y.at - x.at) });
    }
    let id = String(b.id || "");
    if (id && !/^[a-f0-9]{16}$/.test(id)) return out(400, { error: "Неверный id" });
    let old = id && (await redis("HGET", meta, id));
    if (old && JSON.parse(old).del) old = null;
    if (b.action === "save") {
      if (typeof b.data !== "string" || b.data.length > MAX) return out(413, { error: "Холст слишком большой" });
      const g = JSON.parse(b.data);
      if (!Array.isArray(g.nodes) || !Array.isArray(g.edges)) return out(400, { error: "Это не похоже на схему" });
      if (id) {
        if (!old || JSON.parse(old).at !== b.base) return out(409, { error: "Холст изменён в другом месте" });
      } else {
        if ((await redis("HVALS", meta)).filter((v) => !JSON.parse(v).del).length >= LIMIT) return out(400, { error: "Достигнут лимит: " + LIMIT + " холстов" });
        id = crypto.randomBytes(8).toString("hex");
      }
      const at = Date.now();
      await redis("SET", dataKey(id), b.data);
      await redis("HSET", meta, id, JSON.stringify({ name: String(b.name || "Без названия").slice(0, 60), at, n: g.nodes.length }));
      return out(200, { id, at });
    }
    if (!old) return out(404, { error: "Холст не найден" });
    if (b.action === "open") return out(200, { data: await redis("GET", dataKey(id)), at: JSON.parse(old).at });
    if (b.action === "delete") { await redis("HSET", meta, id, JSON.stringify({ ...JSON.parse(old), del: Date.now() })); return out(200, {}); }
    return out(400, { error: "Неизвестное действие" });
  } catch (e) {
    return out(500, { error: "Ошибка сервера" });
  }
};
