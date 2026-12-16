// Vercel Serverless Function: /api/admin
// Пароль берётся из переменной окружения ADMIN_PASSWORD (в код и в GitHub его не писать).
const crypto = require("crypto");
const URL_ = process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL;
const TOKEN = process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN;
const PASS = process.env.ADMIN_PASSWORD;
const NOTES = "admin:notes";
const { findKey, INDEX } = require("./_codes");
const { sameOrigin } = require("./_guard");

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

// код -> { key, name }; заодно переводит старые ключи "share:КОД" в новый вид
async function allCodes() {
  for (const c of await scan("share:")) if (c.length === 8) await findKey(redis, c);
  const map = new Map();
  for (const rest of await scan("Name: ")) {
    const m = rest.match(/^(.*)\. Share: (\w{4})-(\w{4})$/);
    if (m) map.set(m[2] + m[3], { key: "Name: " + rest, name: m[1] });
  }
  return map;
}

async function scan(prefix) {
  const set = new Set();
  let cur = "0";
  do {
    const [next, keys] = await redis(["SCAN", cur, "MATCH", prefix + "*", "COUNT", 500]);
    keys.forEach((k) => set.add(k.slice(prefix.length)));
    cur = String(next);
  } while (cur !== "0");
  return [...set].sort();
}

async function canvases(login) {
  const flat = (await redis(["HGETALL", "cmeta:" + login])) || [], items = [];
  for (let i = 0; i < flat.length; i += 2) items.push({ id: flat[i], ...JSON.parse(flat[i + 1]) });
  return items.sort((a, b) => b.at - a.at);
}

// действия с аккаунтами (все начинаются с "u:")
async function accounts(body, res) {
  const out = (status, j) => res.status(status).json(j);
  if (body.action === "u:list") {
    const items = [];
    for (const login of await scan("user:")) {
      const u = JSON.parse(await redis(["GET", "user:" + login]));
      items.push({ login, del: u.del || 0, n: await redis(["HLEN", "cmeta:" + login]) });
    }
    return out(200, { items });
  }
  const login = String(body.login || ""), key = "user:" + login, meta = "cmeta:" + login;
  if (!/^[a-z0-9_]{3,24}$/.test(login)) return out(400, { error: "Неверный логин" });
  const raw = await redis(["GET", key]);
  if (!raw) return out(404, { error: "Аккаунта уже нет. Обновите список" });
  const u = JSON.parse(raw);

  if (body.action === "u:canvases") return out(200, { items: await canvases(login) });
  if (body.action === "u:delete" || body.action === "u:restore") {
    if (body.action === "u:delete") u.del = Date.now(); else delete u.del;
    await redis(["SET", key, JSON.stringify(u)]);
    return out(200, {});
  }
  if (body.action === "u:password") {
    const pass = String(body.newPassword || "");
    if (pass.length < 8 || pass.length > 100) return out(400, { error: "Пароль: от 8 до 100 символов" });
    u.salt = crypto.randomBytes(16).toString("hex");
    u.h = crypto.scryptSync(pass, u.salt, 32).toString("hex");
    await redis(["SET", key, JSON.stringify(u)]);
    return out(200, {});
  }
  if (body.action === "u:purge") {
    if (!u.del) return out(400, { error: "Сначала удалите аккаунт обычным способом" });
    for (const c of await canvases(login)) await redis(["DEL", "cdata:" + login + ":" + c.id]);
    await redis(["DEL", meta]);
    await redis(["DEL", key]);
    return out(200, {});
  }

  const id = String(body.id || "");
  if (!/^[a-f0-9]{16}$/.test(id)) return out(400, { error: "Неверный id" });
  const old = await redis(["HGET", meta, id]);
  if (!old) return out(404, { error: "Холста уже нет" });
  const m = JSON.parse(old), dataKey = "cdata:" + login + ":" + id;
  if (body.action === "u:preview") return out(200, { data: await redis(["GET", dataKey]) });
  if (body.action === "u:cdelete" || body.action === "u:crestore") {
    if (body.action === "u:cdelete") m.del = Date.now(); else delete m.del;
    await redis(["HSET", meta, id, JSON.stringify(m)]);
    return out(200, {});
  }
  if (body.action === "u:cpurge") {
    await redis(["HDEL", meta, id]);
    await redis(["DEL", dataKey]);
    return out(200, {});
  }
  return out(400, { error: "Неизвестное действие" });
}

async function list() {
  const all = await allCodes(), codes = [...all.keys()];
  const flat = (await redis(["HGETALL", NOTES])) || [];
  const notes = {};
  for (let i = 0; i < flat.length; i += 2) notes[flat[i]] = flat[i + 1];
  const items = [];
  for (let i = 0; i < codes.length; i += 10) {
    const part = codes.slice(i, i + 10);
    const vals = await redis(["MGET", ...part.map((c) => all.get(c).key)]);
    part.forEach((c, k) => {
      if (!vals[k]) return;
      let at = 0, n = 0, title = "";
      try {
        const v = JSON.parse(vals[k]);
        const g = JSON.parse(v.data);
        at = v.at; n = g.nodes.length;
        title = String((g.nodes[0] && g.nodes[0].t) || "").slice(0, 60);
      } catch (e) {}
      items.push({ id: idOf(c), name: all.get(c).name, at, n, title, note: notes[c] || "" });
    });
  }
  return items.sort((a, b) => b.at - a.at);
}

module.exports = async (req, res) => {
  res.setHeader("Cache-Control", "no-store");
  if (req.method !== "POST") return res.status(405).json({ error: "Метод не поддерживается" });
  if (!sameOrigin(req)) return res.status(403).json({ error: "Запрос с другого сайта отклонён" });
  if (!URL_ || !TOKEN) return res.status(500).json({ error: "База данных не подключена" });
  if (!PASS) return res.status(500).json({ error: "Не задана переменная ADMIN_PASSWORD" });
  try {
    const body = typeof req.body === "string" ? JSON.parse(req.body) : req.body || {};

    // защита от перебора: 10 неверных паролей с одного IP за 15 минут
    const ip = req.headers["x-real-ip"] || String(req.headers["x-forwarded-for"] || "?").split(",")[0];
    const failKey = "admin:fail:" + ip;
    if (Number(await redis(["GET", failKey])) >= 6)
      return res.status(429).json({ error: "Слишком много попыток. Подождите 15 минут" });
    if (!crypto.timingSafeEqual(sha(body.password || ""), sha(PASS))) {
      await redis(["INCR", failKey]);
      await redis(["EXPIRE", failKey, 900]);
      await new Promise((r) => setTimeout(r, 500)); // замедляет перебор
      return res.status(401).json({ error: "Неверный пароль" });
    }

    if (String(body.action).startsWith("u:")) return await accounts(body, res);
    if (body.action === "list") return res.status(200).json({ items: await list() });

    const all = await allCodes(), code = [...all.keys()].find((c) => idOf(c) === body.id);
    if (!code) return res.status(404).json({ error: "Этого кода уже нет. Обновите список" });

    if (body.action === "reveal")
      return res.status(200).json({ code: code.slice(0, 4) + "-" + code.slice(4) });
    if (body.action === "preview") {
      const v = await redis(["GET", all.get(code).key]);
      return res.status(200).json({ data: v ? JSON.parse(v).data : null });
    }
    if (body.action === "note") {
      const t = String(body.note || "").slice(0, 2000);
      await redis(t.trim() ? ["HSET", NOTES, code, t] : ["HDEL", NOTES, code]);
      return res.status(200).json({ ok: true });
    }
    if (body.action === "delete") {
      await redis(["DEL", all.get(code).key]);
      await redis(["HDEL", INDEX, code]);
      await redis(["HDEL", NOTES, code]);
      return res.status(200).json({ ok: true });
    }
    return res.status(400).json({ error: "Неизвестное действие" });
  } catch (e) {
    return res.status(500).json({ error: "Ошибка сервера" });
  }
};
