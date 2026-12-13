// Общие настройки файлов-вложений. Файл с "_" в начале Vercel не публикует как отдельную функцию.
const ID = /^[A-Za-z0-9]{20}$/;
const TTL = 60 * 60 * 24 * 180; // как у кодов схем
const CHUNK = 512 * 1024;       // размер куска, байт (после base64 ≈ 683 КБ, влезает в лимит Upstash 1 МБ на запрос)
const MAXFILE = 10 * 1024 * 1024;

// id файлов, на которые ссылается схема (вложение k:"f" с полем r)
function idsOf(g) {
  const out = new Set();
  (g.nodes || []).forEach((n) => (n.a || []).forEach((a) => {
    if (a && a.k === "f" && typeof a.r === "string" && ID.test(a.r)) out.add(a.r);
  }));
  return [...out].slice(0, 50);
}

// продлевает срок жизни файлов, пока жив код схемы
async function touch(redis, g) {
  for (const id of idsOf(g)) {
    const raw = await redis(["GET", "file:" + id + ":m"]);
    if (!raw) continue;
    const n = JSON.parse(raw).n;
    const cmds = [redis(["EXPIRE", "file:" + id + ":m", TTL])];
    for (let i = 0; i < n; i++) cmds.push(redis(["EXPIRE", "file:" + id + ":" + i, TTL]));
    await Promise.all(cmds);
  }
}

module.exports = { ID, TTL, CHUNK, MAXFILE, idsOf, touch };
