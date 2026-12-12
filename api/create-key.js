import crypto from "crypto";

const DB_URL = (process.env.FIREBASE_DB_URL || "").replace(/\/+$/, "");
const FIREBASE_AUTH = process.env.FIREBASE_AUTH || "";
const LINK4M_TOKEN = process.env.LINK4M_API_TOKEN || "";
const CLAIM_PAGE_URL = process.env.CLAIM_PAGE_URL || "https://namdexvnd.github.io/VNDhubKEY/";
const ALLOWED_ORIGIN = process.env.ALLOWED_ORIGIN || "*";

const DEFAULT_DURATION_SEC = 8 * 3600; // Mặc định 8 giờ
const MAX_HOURS = 24 * 365; // Giới hạn an toàn: 1 năm

// Giới hạn tối đa 3 request trong 1 giờ (3600 giây) cho mỗi IP
const RATE_LIMIT_WINDOW_MS = 60 * 60 * 1000; // 1 giờ
const MAX_REQUESTS_PER_WINDOW = 3;
const rateLimitStore = new Map();

function getClientIp(req) {
  const xff = req.headers?.["x-forwarded-for"];
  if (typeof xff === "string" && xff.trim().length > 0) {
    return xff.split(",")[0].trim();
  }
  const realIp = req.headers?.["x-real-ip"];
  if (typeof realIp === "string" && realIp.trim().length > 0) {
    return realIp.trim();
  }
  return req.socket?.remoteAddress || "unknown";
}

function checkRateLimit(ip) {
  const now = Date.now();

  // Dọn bớt các IP đã hết hạn cửa sổ 1 giờ để tránh phình bộ nhớ
  if (rateLimitStore.size > 5000) {
    for (const [keyIp, record] of rateLimitStore.entries()) {
      if (now - record.windowStart >= RATE_LIMIT_WINDOW_MS) {
        rateLimitStore.delete(keyIp);
      }
    }
  }

  const current = rateLimitStore.get(ip);
  if (!current || now - current.windowStart >= RATE_LIMIT_WINDOW_MS) {
    rateLimitStore.set(ip, { windowStart: now, count: 1 });
    return {
      allowed: true,
      remaining: MAX_REQUESTS_PER_WINDOW - 1,
      retryAfterSec: 0,
    };
  }

  if (current.count >= MAX_REQUESTS_PER_WINDOW) {
    const retryAfterSec = Math.max(
      1,
      Math.ceil((RATE_LIMIT_WINDOW_MS - (now - current.windowStart)) / 1000)
    );
    return {
      allowed: false,
      remaining: 0,
      retryAfterSec,
    };
  }

  current.count += 1;
  return {
    allowed: true,
    remaining: MAX_REQUESTS_PER_WINDOW - current.count,
    retryAfterSec: 0,
  };
}

function makeKey(suffix = "") {
  const cleanSuffix = String(suffix || "")
    .trim()
    .toUpperCase()
    .replace(/[^A-Z0-9_]/g, "_");
  if (cleanSuffix) {
    return `VND_${cleanSuffix}`;
  }
  const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
  const bytes = crypto.randomBytes(12);
  let code = "";
  for (let i = 0; i < 12; i++) {
    code += chars[bytes[i] % chars.length];
  }
  return `VND_${code}`;
}

function buildDbUrl(path) {
  const query = FIREBASE_AUTH ? `?auth=${encodeURIComponent(FIREBASE_AUTH)}` : "";
  return `${DB_URL}/${path}.json${query}`;
}

// Đọc thời hạn do admin đặt trên web (mục Customize → Firebase config/createKey).
// Không có / lỗi → mặc định 8 giờ.
async function getDurationSec() {
  try {
    const r = await fetch(buildDbUrl("config/createKey"), { signal: AbortSignal.timeout(6000) });
    const cfg = await r.json();
    const h = Number(cfg && cfg.hours);
    if (h > 0 && h <= MAX_HOURS) return Math.round(h * 3600);
  } catch (e) {}
  return DEFAULT_DURATION_SEC;
}

async function shortenWithLink4M(targetUrl) {
  if (!LINK4M_TOKEN) {
    return { shortenedUrl: targetUrl, shortened: false };
  }
  const apiUrl =
    `https://link4m.co/api-shorten/v2?api=${encodeURIComponent(LINK4M_TOKEN)}` +
    `&url=${encodeURIComponent(targetUrl)}`;
  const res = await fetch(apiUrl, { signal: AbortSignal.timeout(6000) });
  const data = await res.json();
  if (
    res.ok &&
    data &&
    data.status === "success" &&
    typeof data.shortenedUrl === "string" &&
    data.shortenedUrl
  ) {
    return { shortenedUrl: data.shortenedUrl, shortened: true };
  }
  return { shortenedUrl: targetUrl, shortened: false };
}

export default async function handler(req, res) {
  res.setHeader("Access-Control-Allow-Origin", ALLOWED_ORIGIN);
  res.setHeader("Access-Control-Allow-Methods", "POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");

  if (req.method === "OPTIONS") {
    return res.status(200).end();
  }
  if (req.method !== "POST") {
    return res.status(405).json({ ok: false, error: "Method not allowed" });
  }
  if (!DB_URL) {
    return res.status(500).json({ ok: false, error: "Missing FIREBASE_DB_URL env" });
  }

  const clientIp = getClientIp(req);
  const limitStatus = checkRateLimit(clientIp);
  res.setHeader("X-RateLimit-Limit", String(MAX_REQUESTS_PER_WINDOW));
  res.setHeader("X-RateLimit-Remaining", String(limitStatus.remaining));

  if (!limitStatus.allowed) {
    res.setHeader("Retry-After", String(limitStatus.retryAfterSec));
    return res.status(429).json({
      ok: false,
      error: `Bạn đã vượt quá giới hạn 3 lần tạo key mỗi giờ. Vui lòng thử lại sau ${limitStatus.retryAfterSec} giây.`,
      retryAfterSec: limitStatus.retryAfterSec,
    });
  }

  try {
    const body =
      typeof req.body === "string" ? JSON.parse(req.body || "{}") : req.body || {};
    const type = "custom"; // loại Customize, hiện trong Quản lý Key
    const durationSec = await getDurationSec();
    const key = makeKey(body.suffix || "");
    const keyId = key.replace(/[^a-zA-Z0-9_]/g, "_");
    const nowSec = Math.floor(Date.now() / 1000);

    // 1. Kiểm tra trùng key trên Firebase
    const checkRes = await fetch(buildDbUrl(`keys/${keyId}`), {
      signal: AbortSignal.timeout(6000),
    });
    const existing = await checkRes.json();
    if (existing && typeof existing === "object") {
      return res.status(409).json({ ok: false, error: "Key đã tồn tại" });
    }

    // 2. Tạo key rỗng chủ trên Firebase (hạn theo cấu hình Customize)
    const payload = {
      key,
      userId: "",
      type,
      expireAt: nowSec + durationSec,
      created: new Date().toLocaleDateString("vi-VN"),
    };

    const writeRes = await fetch(buildDbUrl(`keys/${keyId}`), {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(6000),
    });

    if (!writeRes.ok) {
      return res.status(502).json({ ok: false, error: "Không ghi được key lên Firebase" });
    }

    // 3. Tạo link đích và rút gọn qua Link4M ở phía server
    const joiner = CLAIM_PAGE_URL.includes("?") ? "&" : "?";
    const targetUrl = `${CLAIM_PAGE_URL}${joiner}ma=${encodeURIComponent(key)}`;
    const linkInfo = await shortenWithLink4M(targetUrl);

    return res.status(200).json({
      ok: true,
      key: payload.key,
      type: payload.type,
      durationHours: durationSec / 3600,
      expireAt: payload.expireAt,
      targetUrl,
      shortenedUrl: linkInfo.shortenedUrl,
      shortened: linkInfo.shortened,
    });
  } catch (err) {
    return res.status(500).json({ ok: false, error: "Lỗi máy chủ khi tạo key và link 4M" });
  }
}
