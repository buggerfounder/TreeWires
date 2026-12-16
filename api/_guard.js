// Общие проверки безопасности. Файл с "_" в начале Vercel не публикует как отдельную функцию.
const crypto = require("crypto");

// Запросы из браузера с чужого сайта отклоняются. Запросы без заголовка Origin (curl, серверные клиенты, ИИ-агенты) проходят.
function sameOrigin(req) {
  if (String(req.headers["sec-fetch-site"] || "") === "cross-site") return false;
  const o = req.headers.origin;
  if (!o) return true;
  try {
    return new URL(o).host === String(req.headers.host || "");
  } catch (e) {
    return false;
  }
}

// сравнение секретов за постоянное время
function safeEq(a, b) {
  const h = (s) => crypto.createHash("sha256").update(String(s)).digest();
  return crypto.timingSafeEqual(h(a), h(b));
}

module.exports = { sameOrigin, safeEq };
