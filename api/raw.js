const TEMPLATE = require("./_template.js");

const DB = "https://vndhubkey-default-rtdb.asia-southeast1.firebasedatabase.app";

// Đưa code vào chuỗi dài Lua [=====[ ... ]=====] với số dấu = không trùng trong code
function luaLongString(code) {
  const used = new Set();
  for (const m of code.matchAll(/\](=*)\]/g)) used.add(m[1].length);
  let n = 4;
  while (used.has(n)) n++;
  const eq = "=".repeat(n);
  return `[${eq}[\n${code}\n]${eq}]`;
}

// Trình duyệt khi mở link sẽ gửi các header này; executor Roblox thì không
function isBrowser(req) {
  const h = req.headers || {};
  const accept = String(h["accept"] || "");
  return (
    h["sec-fetch-mode"] === "navigate" ||
    h["sec-fetch-dest"] === "document" ||
    accept.includes("text/html")
  );
}

const DENIED_HTML = `<!DOCTYPE html>
<html lang="vi"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex">
<title>Không có quyền truy cập</title>
<style>
  html,body{height:100%;margin:0}
  body{display:flex;align-items:center;justify-content:center;background:#07070f;color:#e2e8f0;font-family:system-ui,-apple-system,"Segoe UI",sans-serif;padding:20px;box-sizing:border-box}
  .card{max-width:420px;width:100%;text-align:center;background:#0d0d1a;border:1px solid #242445;border-radius:16px;padding:36px 28px;box-shadow:0 24px 64px rgba(0,0,0,.6)}
  .ico{font-size:44px;margin-bottom:14px}
  h1{font-size:19px;margin:0 0 10px;color:#a78bfa}
  p{margin:0;font-size:14px;line-height:1.6;color:#94a3b8}
</style></head><body>
<div class="card">
  <div class="ico">🔒</div>
  <h1>Bạn không có quyền truy cập script này</h1>
  <p>Script chỉ chạy được trong game thông qua executor, không thể xem trực tiếp bằng trình duyệt.</p>
</div>
</body></html>`;

module.exports = async (req, res) => {
  const name = String(req.query.name || "");
  res.setHeader("Content-Type", "text/plain; charset=utf-8");
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("Vary", "Accept, Sec-Fetch-Mode, Sec-Fetch-Dest");
  res.setHeader("Access-Control-Allow-Origin", "*");

  if (!/^[A-Za-z0-9_-]+$/.test(name)) return res.status(404).send("-- Not found");

  try {
    const r = await fetch(`${DB}/scripts/${encodeURIComponent(name)}.json`);
    const sc = r.ok ? await r.json() : null;
    if (!sc || typeof sc.code !== "string") {
      return res.status(404).send("-- Script not found: " + name);
    }

    // Mở bằng trình duyệt -> báo không có quyền (mặc định bật, chỉ tắt khi blockBrowser === false)
    if (sc.blockBrowser !== false && isBrowser(req)) {
      res.setHeader("Content-Type", "text/html; charset=utf-8");
      return res.status(403).send(DENIED_HTML);
    }

    // Không tích "thêm key" -> trả thẳng script
    if (!sc.requireKey) return res.status(200).send(sc.code);

    // Có tích "thêm key" -> giao diện xác thực key + script chạy sau khi xác thực thành công
    const out = TEMPLATE.split("__VND_MAIN__").join(luaLongString(sc.code));
    return res.status(200).send(out);
  } catch (e) {
    return res.status(500).send("-- Server error");
  }
};
