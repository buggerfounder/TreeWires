// Ключи кодов в базе: "Name: ник. Share: XXXX-XXXX" (вместо ника "-", если автор не вошёл).
// Файлы с "_" в начале Vercel не публикует как отдельные функции.
const INDEX = "codes:index"; // код -> имя ключа

const keyName = (name, code) => "Name: " + name + ". Share: " + code.slice(0, 4) + "-" + code.slice(4);

async function rename(redis, code, from, to) {
  await redis(["HSET", INDEX, code, to]);
  if (from !== to) await redis(["RENAME", from, to]);
  return to;
}

// находит ключ по коду; старый "share:КОД" по пути переименовывает (срок жизни сохраняется)
async function findKey(redis, code) {
  const k = await redis(["HGET", INDEX, code]);
  if (k && (await redis(["EXISTS", k]))) return k;
  if (await redis(["EXISTS", "share:" + code])) return rename(redis, code, "share:" + code, keyName("-", code));
  return null;
}

module.exports = { INDEX, keyName, rename, findKey };
