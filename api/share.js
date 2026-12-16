// Vercel Serverless Function: /api/share
// Хранит схемы по коду в Upstash Redis (подключается в Vercel → Storage).

const URL_ = process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL;
const TOKEN = process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN;
const TTL = 60 * 60 * 24 * 180; // коды живут 180 дней, каждое обновление продлевает срок
const MAX = 400000;             // максимальный размер схемы, символов
const AL = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";

const { keyName, rename, findKey, INDEX } = require("./_codes");
const { sameOrigin, safeEq } = require("./_guard");

// ник берётся только из проверенной сессии, а не из того, что прислал браузер
async function nickOf(token) {
  if (!token) return null;
  const hash = require("crypto").createHash("sha256").update(String(token)).digest("hex");
  const [user, salt] = String((await redis(["GET", "sess:" + hash])) || "").split("|");
  if (!user) return null;
  const rec = JSON.parse((await redis(["GET", "user:" + user])) || "null");
  return rec && !rec.del && rec.salt === salt ? user : null;
}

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

const ipOf = (req) => req.headers["x-real-ip"] || String(req.headers["x-forwarded-for"] || "?").split(",")[0].trim();

// счётчик обращений: возвращает, какое это по счёту за окно sec секунд
async function hit(key, sec) {
  const n = await redis(["INCR", key]);
  if (n === 1) await redis(["EXPIRE", key, sec]);
  return n;
}

const plain = (s) => String(s || "").toUpperCase().replace(/[^A-Z0-9]/g, "");

module.exports = async (req, res) => {
  res.setHeader("Cache-Control", "no-store");
  if (!URL_ || !TOKEN) return res.status(500).json({ error: "База данных не подключена" });
  try {
    if (req.method === "GET") {
      const ip = ipOf(req);
      // перебор кодов: не больше 30 неверных за 10 минут и 120 запросов в минуту с одного адреса
      if (Number(await redis(["GET", "rl:miss:" + ip])) >= 30)
        return res.status(429).json({ error: "Слишком много неверных кодов. Подождите 10 минут" });
      if ((await hit("rl:get:" + ip, 60)) > 120)
        return res.status(429).json({ error: "Слишком много запросов. Подождите минуту" });
      const code = plain(req.query.code);
      if (code.length !== 8) {
        await hit("rl:miss:" + ip, 600);
        return res.status(400).json({ error: "Неверный код" });
      }
      const found = await findKey(redis, code);
      const v = found && (await redis(["GET", found]));
      if (!v) {
        await hit("rl:miss:" + ip, 600);
        return res.status(404).json({ error: "Такого кода нет" });
      }
      return res.status(200).json({ data: JSON.parse(v).data });
    }

    if (req.method === "POST") {
      if (!sameOrigin(req)) return res.status(403).json({ error: "Запрос с другого сайта отклонён" });
      const body = typeof req.body === "string" ? JSON.parse(req.body) : req.body || {};
      // создание кодов и обновления ограничены, чтобы нельзя было забить базу
      const ip = ipOf(req), isNew = !plain(body.code);
      if ((await hit((isNew ? "rl:new:" : "rl:upd:") + ip, 3600)) > (isNew ? 20 : 120))
        return res.status(429).json({ error: isNew ? "Слишком много новых кодов. Подождите час" : "Слишком много обновлений. Подождите час" });
      const data = body.data;
      if (typeof data !== "string" || data.length > MAX)
        return res.status(413).json({ error: "Схема слишком большая" });
      try {
        const g = JSON.parse(data);
        if (!Array.isArray(g.nodes) || !Array.isArray(g.edges)) throw 0;
      } catch (e) {
        return res.status(400).json({ error: "Это не похоже на схему" });
      }

      let code = plain(body.code), key, dbKey;
      if (code && code.length !== 8) return res.status(400).json({ error: "Неверный код" });
      const nick = await nickOf(body.token);
      if (code) {
        // обновление: нужен ключ создателя
        dbKey = await findKey(redis, code);
        const old = dbKey && (await redis(["GET", dbKey]));
        if (!old) return res.status(404).json({ error: "Такого кода нет" });
        const o = JSON.parse(old);
        if (!body.key || !safeEq(body.key, o.key))
          return res.status(403).json({ error: "Обновить может только тот, кто создал код" });
        key = o.key;
        // анонимный код получает ник, когда автор обновляет его после входа
        if (nick && dbKey === keyName("-", code)) dbKey = await rename(redis, code, dbKey, keyName(nick, code));
      } else {
        for (let i = 0; i < 5 && !code; i++) {
          const c = rnd(8);
          if (!(await findKey(redis, c))) code = c;
        }
        if (!code) return res.status(500).json({ error: "Не удалось создать код" });
        key = rnd(32);
        dbKey = keyName(nick || "-", code);
        await redis(["HSET", INDEX, code, dbKey]);
      }
      await redis(["SET", dbKey, JSON.stringify({ data, key, at: Date.now() }), "EX", TTL]);
      return res.status(200).json({ code: code.slice(0, 4) + "-" + code.slice(4), key });
    }

    res.setHeader("Allow", "GET, POST");
    return res.status(405).json({ error: "Метод не поддерживается" });
  } catch (e) {
    return res.status(500).json({ error: "Ошибка сервера" });
  }
};
