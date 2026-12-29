/* ============================================================
 * S-Massenger — پیام‌رسان امن روی Cloudflare Workers (پلن رایگان)
 * توسعه‌دهنده: SeyedZellollahi  |  نسخه: 1.1
 * ------------------------------------------------------------
 * یک فایل واحد: سرور API + رابط کاربری کامل
 * ذخیره‌سازی: Cloudflare KV (نام اتصال باید KV باشد)
 * رمزنگاری سرتاسری در مرورگر: ECDH P-256 + AES-256-GCM
 * سرور فقط «متنِ رمزشده» را ذخیره می‌کند و هیچ کلیدی ندارد.
 * سازگار با Cloudflare Workers و Cloudflare Pages (advanced mode)
 * ------------------------------------------------------------
 * مهندسی پایداری (تمرکز این نگارش — بدون قابلیت جدید):
 * - بودجه‌بندی دقیق subrequest (سقف ۵۰ پلن رایگان) در «همه» مسیرها
 * - مقاوم در برابر هم‌نویسی هم‌زمان KV (بدون شاخص شکننده؛ gmem مستقل)
 * - زمان پیام به‌ازای هر گفتگو مونوتیک؛ ترتیب هرگز جابه‌جا نمی‌شود
 * - قفل ضد Brute-Force، تمدید خودکار نشست، بررسی Origin، خطای پاک
 * ============================================================ */
'use strict';

const APP_NAME = 'S-Massenger';
const APP_DEV  = 'SeyedZellollahi';
const APP_VER  = '1.1';

/* ⚠️ مهم: کد راه‌اندازی را قبل از انتشار تغییر دهید — یا متغیر محیطی
 * ADMIN_SETUP_CODE را در داشبورد Cloudflare ست کنید.
 * کسانی که با این کد ثبت‌نام کنند مدیر می‌شوند (حداکثر ۳ حساب). */
const DEFAULT_SETUP_CODE = 'SM-SETUP-2026-CHANGE-ME';

const SESSION_TTL = 60 * 60 * 24 * 30;      // ۳۰ روز (ثانیه)
const SESSION_RENEW_IF = 60 * 60 * 24 * 10; // اگر کمتر از ۱۰ روز مانده بود، تمدید
const MAX_CT        = 16384;                // حداکثر متن رمز پیام متنی (base64)
const MAX_CT_IMG    = 160000;               // حداکثر متن رمز پیام تصویری (~۱۱۸KB باینری)
const MAX_MEMBERS   = 20;                   // حداکثر اعضای گروه (محدودیت subrequest پلن رایگان)
const MAX_MSGS_FETCH= 40;                   // حداکثر پیام در هر درخواست (بودجه subrequest)
const DELETE_BUDGET = 40;                   // حداکثر حذف/خواندن دسته‌ای در هر درخواست
const RATE = { reg: 10, login: 10, msg: 60, react: 40, typing: 25, read: 40, seen: 12, misc: 60 };
const SEEN_MIN_INTERVAL = 240000;           // حداقل فاصله به‌روزرسانی «آخرین بازدید» (۴ دقیقه)
const TYPING_TTL = 8;                       // عمر نشان «در حال نوشتن» (ثانیه)

/* ---------- ابزارهای پاسخ ---------- */
const SEC_HEADERS = { 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer' };
const json = (o, s = 200) => new Response(JSON.stringify(o), {
  status: s,
  headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...SEC_HEADERS }
});
const ok  = (o = {}) => json({ ok: true, ...o });
const bad = (m, s = 400) => json({ ok: false, error: m }, s);

/* ---------- ابزارهای عمومی ---------- */
const now = () => Date.now();
const rnd = (n = 16) => {
  const a = new Uint8Array(n);
  crypto.getRandomValues(a);
  return [...a].map(b => b.toString(16).padStart(2, '0')).join('');
};
const pad = (n) => String(n).padStart(16, '0');
const sha256hex = async (s) => {
  const d = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s));
  return [...new Uint8Array(d)].map(b => b.toString(16).padStart(2, '0')).join('');
};
async function readBody(req) {
  let t = '';
  try { t = await req.text(); } catch (e) { return {}; }
  if (!t || t.length > 262144) return {};
  try { const v = JSON.parse(t); return (v && typeof v === 'object') ? v : {}; } catch (e) { return {}; }
}

/* ---------- کلیدهای KV (اسکیمای 1.1 — سازگار با 1.0) ---------- */
const K = {
  user:     (u)        => 'user:' + u,
  sess:     (t)        => 'sess:' + t,
  sessidx:  (u)        => 'sessidx:' + u,
  inv:      (c)        => 'inv:' + c,
  lock:     (u)        => 'lock:' + u,
  grp:      (id)       => 'grp:' + id,
  gmem:     (gid, u)   => 'gmem:' + gid + ':' + u,
  msg:      (cid, id)  => 'm:' + cid + ':' + id,
  last:     (cid)      => 'last:' + cid,
  read:     (cid, u)   => 'read:' + u + ':' + cid,
  typing:   (cid)      => 'typing:' + cid,
  react:    (cid, mid) => 'react:' + cid + ':' + mid,
  block:    (u, t)     => 'block:' + u + ':' + t,
  lastseen: (u)        => 'lastseen:' + u,
  cfg:      ()         => 'cfg:main',
  meta:     (k)        => 'meta:' + k
};

const DEF_CFG = { serverName: APP_NAME, maxMsgLen: 8000, announce: '', announceTs: 0 };
async function getConfig(env) {
  const c = await env.KV.get(K.cfg(), 'json');
  return Object.assign({}, DEF_CFG, c || {});
}
const pubCfg = (cfg) => ({ serverName: cfg.serverName || APP_NAME, maxMsgLen: cfg.maxMsgLen || DEF_CFG.maxMsgLen });
const setupCode = (env) => (env && env.ADMIN_SETUP_CODE) ? String(env.ADMIN_SETUP_CODE) : DEFAULT_SETUP_CODE;

/* فهرست کلیدها با prefix (صفحه‌بندی کامل KV) */
async function listKeys(env, prefix, cap = 1000) {
  const out = [];
  if (cap <= 0) return out;
  let cursor;
  do {
    const r = await env.KV.list({ prefix, limit: Math.min(1000, cap - out.length), cursor });
    for (const k of (r && r.keys) || []) out.push(k.name);
    if (!r || r.list_complete) break;
    cursor = r.cursor;
  } while (out.length < cap);
  return out;
}

/* استخراج ts از نام کلید پیام m:<cid>:<pad16>:<rand> (cid می‌تواند ':' داشته باشد) */
function msgKeyTs(name, prefixLen) { return parseInt(name.slice(prefixLen, prefixLen + 16), 10) || 0; }

/* ---------- احراز هویت + تمدید خودکار نشست ---------- */
async function auth(env, req) {
  const h = req.headers.get('Authorization') || '';
  const t = h.startsWith('Bearer ') ? h.slice(7).trim() : '';
  if (!t || t.length < 16 || t.length > 128) return null;
  const s = await env.KV.get(K.sess(t), 'json');
  if (!s || !s.u || s.exp < now()) return null;
  if (s.exp - now() < SESSION_RENEW_IF * 1000) {
    const exp = now() + SESSION_TTL * 1000;
    try { await env.KV.put(K.sess(t), JSON.stringify({ u: s.u, exp }), { expirationTtl: SESSION_TTL }); s.exp = exp; } catch (e) {}
  }
  const u = await env.KV.get(K.user(s.u), 'json');
  if (!u) return null;
  return { token: t, u, sess: s };
}

/* ---------- محدودسازی نرخ (به‌ازای هر isolate) ---------- */
const rlMap = new Map();
function rateLimited(key, perMin) {
  const w = Math.floor(now() / 60000);
  const e = rlMap.get(key);
  if (!e || e.w !== w) { rlMap.set(key, { w, n: 1 }); if (rlMap.size > 5000) rlMap.clear(); return false; }
  e.n += 1;
  return e.n > perMin;
}
const ipOf = (req) => req.headers.get('CF-Connecting-IP') || 'local';

/* ---------- امنیت: بررسی هم‌مبدأ بودن POSTها ---------- */
function originOk(req, url) {
  const o = req.headers.get('Origin');
  if (!o) return true; // درخواست هم‌مبدأ معمولی Origin نمی‌فرستد در برخی مرورگرها
  try { return new URL(o).host === url.host; } catch (e) { return false; }
}

/* ---------- اعتبارسنجی ---------- */
const B64RE = /^[A-Za-z0-9+/]+={0,2}$/;
const MSGID_RE = /^[0-9a-f]{16}:[0-9a-f]{1,16}$/;
const EMOJIS_ALLOWED = ['👍', '❤️', '😂', '😮', '😢', '🎉', '🔥', '🌹'];
function okCipher(iv, ct, maxLen) {
  if (typeof iv !== 'string' || !B64RE.test(iv) || iv.length < 12 || iv.length > 64) return 'مقدار IV نامعتبر است';
  if (typeof ct !== 'string' || !B64RE.test(ct)) return 'متن رمز نامعتبر است';
  if (ct.length < 24 || ct.length > maxLen) return 'طول پیام خارج از محدوده مجاز است';
  return null;
}
/* پیام تصویری: IV داخل متن رمز جاسازی می‌شود (فرمت encBytes سمت کلاینت) */
function okCipherImg(ct, maxLen) {
  if (typeof ct !== 'string' || !B64RE.test(ct)) return 'متن رمز تصویر نامعتبر است';
  if (ct.length < 40 || ct.length > maxLen) return 'حجم تصویر خارج از محدوده مجاز است';
  return null;
}
function okUser(u) { return /^[a-z0-9_]{3,20}$/.test(u); }
function cleanText(s, maxLen) {
  s = String(s === undefined || s === null ? '' : s);
  s = s.replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '');
  return s.trim().slice(0, maxLen);
}
function publicMe(u) { return { u: u.u, dn: u.dn, admin: !!u.admin, bio: u.bio || '' }; }
function chatIdFor(a, b) { const [x, y] = [a, b].sort(); return 'dm:' + x + '|' + y; }
function dmPartner(cid, me) {
  const parts = cid.slice(3).split('|');
  if (parts.length !== 2) return null;
  return parts[0] === me ? parts[1] : (parts[1] === me ? parts[0] : null);
}

/* متن HTML رابط کاربری (توسط build_worker.py تزریق می‌شود) */
const APP_HTML = "<!DOCTYPE html>\n<html lang=\"fa\" dir=\"rtl\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1, viewport-fit=cover\">\n<title>S-Massenger \u2014 \u067e\u06cc\u0627\u0645\u200c\u0631\u0633\u0627\u0646 \u0627\u0645\u0646</title>\n<link rel=\"icon\" type=\"image/svg+xml\" href=\"/favicon.svg\">\n<meta name=\"color-scheme\" content=\"dark light\">\n<meta name=\"theme-color\" content=\"#0b1020\" media=\"(prefers-color-scheme: dark)\">\n<meta name=\"theme-color\" content=\"#eef1fa\" media=\"(prefers-color-scheme: light)\">\n<meta name=\"description\" content=\"S-Massenger v1.1 \u2014 \u067e\u06cc\u0627\u0645\u200c\u0631\u0633\u0627\u0646 \u0627\u0645\u0646 \u0628\u0627 \u0631\u0645\u0632\u0646\u06af\u0627\u0631\u06cc \u0633\u0631\u062a\u0627\u0633\u0631\u06cc | \u062a\u0648\u0633\u0639\u0647\u200c\u062f\u0647\u0646\u062f\u0647: SeyedZellollahi\">\n<meta name=\"apple-mobile-web-app-capable\" content=\"yes\">\n<meta name=\"apple-mobile-web-app-status-bar-style\" content=\"black-translucent\">\n<!-- \u0641\u0648\u0646\u062a \u0648\u0632\u06cc\u0631\u0645\u062a\u0646 \u0627\u0632 CDN (\u0628\u0627 \u0634\u06a9\u0633\u062a \u0646\u0631\u0645\u061b \u062f\u0631 \u0646\u0628\u0648\u062f \u0627\u06cc\u0646\u062a\u0631\u0646\u062a \u0641\u0648\u0646\u062a \u0633\u06cc\u0633\u062a\u0645\u06cc \u0627\u0633\u062a\u0641\u0627\u062f\u0647 \u0645\u06cc\u200c\u0634\u0648\u062f) -->\n<link rel=\"preconnect\" href=\"https://cdn.jsdelivr.net\" crossorigin>\n<link rel=\"stylesheet\" href=\"https://cdn.jsdelivr.net/gh/rastikerdar/vazirmatn@v33.003/Vazirmatn-font-face.css\">\n<style>\n:root {\n--acc1: #6366f1; --acc2: #22d3ee; --accg: linear-gradient(135deg, #6366f1, #22d3ee);\n--danger: #ef4444; --okc: #22c55e; --warn: #f59e0b;\n--r-lg: 22px; --r-md: 15px; --r-sm: 11px;\n--font: \"Vazirmatn\", \"Segoe UI\", Tahoma, system-ui, -apple-system, sans-serif;\n--glow: 0 10px 34px rgba(99, 102, 241, .35);\n--t-fast: .15s cubic-bezier(.4, 0, .2, 1);\n--t-med: .28s cubic-bezier(.4, 0, .2, 1);\n}\n:root[data-theme=\"dark\"] {\n--bg0: #0a0e1f; --bg1: #121a33;\n--glass: rgba(255, 255, 255, .06); --glass2: rgba(255, 255, 255, .10);\n--brd: rgba(255, 255, 255, .12); --brd2: rgba(255, 255, 255, .24);\n--txt: #e9eefb; --txt2: #a3b2cf; --txt3: #6b7ba0;\n--bub-me: linear-gradient(135deg, #5f63f2, #4338ca);\n--bub-me-txt: #f4f6ff;\n--bub-oth: rgba(255, 255, 255, .085);\n--field: rgba(255, 255, 255, .07);\n--shadow: 0 12px 44px rgba(0, 0, 0, .45);\n--shadow-sm: 0 3px 14px rgba(0, 0, 0, .28);\n--scroll: rgba(255, 255, 255, .16);\n--hl: rgba(255, 255, 255, .09);\n}\n:root[data-theme=\"light\"] {\n--bg0: #eef1fa; --bg1: #e1e7f6;\n--glass: rgba(255, 255, 255, .66); --glass2: rgba(255, 255, 255, .92);\n--brd: rgba(15, 23, 42, .10); --brd2: rgba(15, 23, 42, .20);\n--txt: #0f1a33; --txt2: #475784; --txt3: #8391b5;\n--bub-me: linear-gradient(135deg, #6366f1, #4f46e5);\n--bub-me-txt: #ffffff;\n--bub-oth: rgba(255, 255, 255, .92);\n--field: rgba(255, 255, 255, .78);\n--shadow: 0 12px 44px rgba(30, 41, 89, .13);\n--shadow-sm: 0 3px 12px rgba(30, 41, 89, .09);\n--scroll: rgba(15, 23, 42, .20);\n--hl: rgba(255, 255, 255, .85);\n}\n* { box-sizing: border-box; }\nhtml, body { margin: 0; padding: 0; height: 100%; }\nbody {\nfont-family: var(--font); color: var(--txt);\nbackground: var(--bg0);\noverflow: hidden; -webkit-font-smoothing: antialiased; text-rendering: optimizeLegibility;\ntransition: color .3s ease;\n}\n::selection { background: rgba(99, 102, 241, .38); color: inherit; }\n#app { position: relative; z-index: 1; height: 100%; }\nh1, h2, h3, h4 { margin: 0; font-weight: 800; }\nbutton { font-family: var(--font); cursor: pointer; border: 0; }\ninput, textarea, select { font-family: var(--font); }\n:focus { outline: none; }\n:focus-visible { outline: 2px solid var(--acc1); outline-offset: 2px; border-radius: 6px; }\n#bgfx { position: fixed; inset: 0; z-index: 0; pointer-events: none; overflow: hidden;\nbackground:\nradial-gradient(900px 500px at 85% -10%, rgba(99, 102, 241, .30), transparent 60%),\nradial-gradient(700px 450px at 5% 110%, rgba(34, 211, 238, .20), transparent 60%),\nradial-gradient(500px 400px at 60% 60%, rgba(139, 92, 246, .12), transparent 65%),\nlinear-gradient(160deg, var(--bg0), var(--bg1));\n}\n#bgfx i { position: absolute; border-radius: 50%; filter: blur(70px); opacity: .5; will-change: transform; }\n#bgfx i:first-child { width: 46vmax; height: 46vmax; inset-inline-start: -12vmax; top: -14vmax;\nbackground: radial-gradient(circle, rgba(99, 102, 241, .30), transparent 65%);\nanimation: drift1 26s ease-in-out infinite alternate; }\n#bgfx i:last-child { width: 40vmax; height: 40vmax; inset-inline-end: -10vmax; bottom: -14vmax;\nbackground: radial-gradient(circle, rgba(34, 211, 238, .22), transparent 65%);\nanimation: drift2 32s ease-in-out infinite alternate; }\n@keyframes drift1 { from { transform: translate3d(0, 0, 0) scale(1); } to { transform: translate3d(6vmax, 4vmax, 0) scale(1.12); } }\n@keyframes drift2 { from { transform: translate3d(0, 0, 0) scale(1.08); } to { transform: translate3d(-5vmax, -4vmax, 0) scale(.95); } }\n:root[data-theme=\"light\"] #bgfx {\nbackground:\nradial-gradient(900px 500px at 85% -10%, rgba(99, 102, 241, .17), transparent 60%),\nradial-gradient(700px 450px at 5% 110%, rgba(34, 211, 238, .13), transparent 60%),\nlinear-gradient(160deg, var(--bg0), var(--bg1));\n}\n:root[data-theme=\"light\"] #bgfx i { opacity: .38; }\n::-webkit-scrollbar { width: 9px; height: 9px; }\n::-webkit-scrollbar-thumb { background: var(--scroll); border-radius: 99px; border: 2px solid transparent; background-clip: padding-box; }\n::-webkit-scrollbar-thumb:hover { background: var(--brd2); background-clip: padding-box; }\n::-webkit-scrollbar-track { background: transparent; }\n.glass { background: var(--glass); border: 1px solid var(--brd); border-radius: var(--r-lg);\nbackdrop-filter: blur(18px) saturate(1.25); -webkit-backdrop-filter: blur(18px) saturate(1.25);\nbox-shadow: var(--shadow), inset 0 1px 0 var(--hl); }\n.btn { display: inline-flex; align-items: center; justify-content: center; gap: 7px;\npadding: 10px 18px; border-radius: var(--r-sm); font-size: 14px; font-weight: 700;\nbackground: var(--glass2); color: var(--txt); border: 1px solid var(--brd);\ntransition: transform var(--t-fast), filter var(--t-fast), background var(--t-fast), box-shadow var(--t-fast), border-color var(--t-fast); }\n.btn:hover { filter: brightness(1.12); }\n.btn:active { transform: scale(.965); }\n.btn.primary { background: var(--accg); color: #fff; border: 0; box-shadow: 0 4px 16px rgba(99, 102, 241, .32); }\n.btn.primary:hover { filter: brightness(1.08) saturate(1.1); box-shadow: 0 6px 22px rgba(99, 102, 241, .45); transform: translateY(-1px); }\n.btn.primary:active { transform: scale(.97); }\n.btn.danger { background: rgba(239, 68, 68, .13); color: #f87171; border-color: rgba(239, 68, 68, .3); }\n.btn.danger:hover { background: rgba(239, 68, 68, .2); }\n.btn.ghost { background: transparent; }\n.btn.ghost:hover { background: var(--glass2); }\n.btn.icon { padding: 9px; width: 38px; height: 38px; border-radius: 12px; }\n.btn.icon:hover { background: var(--glass2); filter: none; }\n.btn:disabled { opacity: .5; cursor: not-allowed; transform: none; box-shadow: none; }\n.field { width: 100%; padding: 12px 15px; border-radius: var(--r-sm); font-size: 15px;\nbackground: var(--field); border: 1px solid var(--brd); color: var(--txt); outline: none;\ntransition: border-color var(--t-fast), box-shadow var(--t-fast), background var(--t-fast); }\n.field:focus { border-color: var(--acc1); box-shadow: 0 0 0 3.5px rgba(99, 102, 241, .20); background: var(--glass2); }\n.field::placeholder { color: var(--txt3); }\nlabel.lbl { display: block; font-size: 13px; font-weight: 700; color: var(--txt2); margin: 14px 2px 6px; }\n.hint { font-size: 12px; color: var(--txt3); line-height: 1.8; }\n.err { color: #f87171; font-size: 13px; margin-top: 10px; min-height: 18px; line-height: 1.7; }\n.avatar { display: flex; align-items: center; justify-content: center; border-radius: 50%;\ncolor: #fff; font-weight: 800; flex: none; user-select: none;\nbox-shadow: inset 0 -2px 6px rgba(0, 0, 0, .18), inset 0 1px 2px rgba(255, 255, 255, .25);\ntransition: box-shadow var(--t-med); }\n.muted { color: var(--txt2); }\n.lockbadge { font-size: 10.5px; color: var(--txt3); display: inline-flex; align-items: center; gap: 4px;\npadding: 4px 9px; border: 1px solid var(--brd); border-radius: 99px; background: var(--field); white-space: nowrap; }\n.skel { position: relative; overflow: hidden; background: var(--field); border-radius: 10px; }\n.skel::after { content: ''; position: absolute; inset: 0; transform: translateX(-100%);\nbackground: linear-gradient(90deg, transparent, var(--hl), transparent);\nanimation: shimmer 1.3s ease-in-out infinite; }\n@keyframes shimmer { to { transform: translateX(100%); } }\n.skel-msg { display: flex; align-items: flex-end; gap: 8px; max-width: 70%; }\n.skel-msg.rev { flex-direction: row-reverse; align-self: flex-start; margin-inline-start: auto; }\n.skel-msg .skel-av { width: 30px; height: 30px; border-radius: 50%; flex: none; }\n.skel-msg .skel-bub { height: 38px; border-radius: 16px; flex: 1; }\n.skel-msg.rev .skel-bub { background: linear-gradient(135deg, rgba(99, 102, 241, .16), rgba(34, 211, 238, .10)); }\n.skel-line { height: 12px; border-radius: 6px; margin: 8px 0; }\n.auth-wrap { height: 100%; display: flex; align-items: center; justify-content: center; padding: 20px; overflow: auto; }\n.auth-card { width: min(430px, 100%); padding: clamp(24px, 5vw, 38px);\nanimation: card-in .45s cubic-bezier(.22, 1.2, .36, 1) both; }\n@keyframes card-in { from { opacity: 0; transform: translateY(18px) scale(.97); } to { opacity: 1; transform: none; } }\n.auth-logo { display: flex; flex-direction: column; align-items: center; gap: 10px; margin-bottom: 6px; }\n.auth-logo .mark { width: 64px; height: 64px; border-radius: 20px; background: var(--accg);\ndisplay: flex; align-items: center; justify-content: center; box-shadow: var(--glow); }\n.auth-logo h1 { font-size: clamp(22px, 4.5vw, 27px); letter-spacing: -.3px;\nbackground: linear-gradient(120deg, var(--txt) 55%, var(--acc2)); -webkit-background-clip: text; background-clip: text; color: transparent; }\n.ver-pill { display: inline-flex; align-items: center; gap: 5px; font-size: 11px; font-weight: 800;\ncolor: var(--acc2); background: rgba(34, 211, 238, .10); border: 1px solid rgba(34, 211, 238, .30);\npadding: 3px 11px; border-radius: 99px; direction: ltr; }\n.tabs { display: flex; background: var(--field); border: 1px solid var(--brd); border-radius: 13px; padding: 4px; margin: 18px 0 6px; }\n.tabs button { flex: 1; padding: 10px; border-radius: 10px; background: transparent; color: var(--txt2);\nfont-size: 14px; font-weight: 700; transition: all var(--t-med); }\n.tabs button:hover { color: var(--txt); }\n.tabs button.on { background: var(--accg); color: #fff; box-shadow: 0 3px 12px rgba(99, 102, 241, .35); }\n.auth-foot { margin-top: 18px; text-align: center; font-size: 12px; color: var(--txt3); line-height: 2; }\n.auth-foot b { color: var(--txt2); }\n.main { height: 100%; display: grid; grid-template-columns: 340px 1fr; }\n.sidebar { display: flex; flex-direction: column; padding: 14px; gap: 10px;\nborder-left: 1px solid var(--brd); background: var(--glass);\nbackdrop-filter: blur(18px) saturate(1.2); -webkit-backdrop-filter: blur(18px) saturate(1.2); min-width: 0;\nanimation: pane-in .3s ease both; }\n@keyframes pane-in { from { opacity: 0; } to { opacity: 1; } }\n.side-head { display: flex; align-items: center; gap: 10px; }\n.side-head .who { flex: 1; min-width: 0; }\n.side-head .who b { display: block; font-size: 15px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }\n.side-head .who span { font-size: 12px; color: var(--txt3); direction: ltr; unicode-bidi: embed; display: block; text-align: right; }\n.srv-name { font-size: 12px; color: var(--txt2); display: flex; align-items: center; gap: 6px; padding: 8px 11px;\nbackground: var(--field); border-radius: 11px; border: 1px solid var(--brd); }\n.srv-name b { color: var(--txt); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }\n.searchbox { position: relative; }\n.searchbox .field { padding-inline-start: 38px; border-radius: 12px; }\n.searchbox svg { position: absolute; inset-inline-start: 12px; top: 50%; transform: translateY(-50%); opacity: .5; pointer-events: none; }\n.chatlist { flex: 1; overflow-y: auto; display: flex; flex-direction: column; gap: 3px; margin: 0 -4px; padding: 0 4px; contain: content; }\n.chat-item { display: flex; align-items: center; gap: 10px; padding: 10px; border-radius: var(--r-md);\ncursor: pointer; border: 1px solid transparent; transition: background var(--t-fast), border-color var(--t-fast), transform var(--t-fast); min-width: 0; position: relative; }\n.chat-item:hover { background: var(--glass2); }\n.chat-item:active { transform: scale(.985); }\n.chat-item.on { background: var(--glass2); border-color: var(--brd2); }\n.chat-item.on::before { content: ''; position: absolute; inset-inline-start: 0; top: 22%; bottom: 22%; width: 3px;\nborder-radius: 99px; background: var(--accg); }\n.chat-item .meta { flex: 1; min-width: 0; }\n.chat-item .meta b { display: block; font-size: 14px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }\n.chat-item .meta span { display: block; font-size: 12px; color: var(--txt3); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }\n.chat-item .meta span.typing { color: var(--acc2); font-weight: 700; }\n.chat-item .sub { display: flex; flex-direction: column; align-items: flex-end; gap: 5px; flex: none; }\n.chat-item .sub .time { font-size: 11px; color: var(--txt3); }\n.dot-unread { min-width: 11px; height: 11px; border-radius: 99px; background: var(--acc2);\nbox-shadow: 0 0 0 0 rgba(34, 211, 238, .55); animation: pulse-dot 2.2s ease-out infinite; }\n@keyframes pulse-dot { 0% { box-shadow: 0 0 0 0 rgba(34, 211, 238, .50); } 70% { box-shadow: 0 0 0 7px rgba(34, 211, 238, 0); } 100% { box-shadow: 0 0 0 0 rgba(34, 211, 238, 0); } }\n.side-foot { display: flex; gap: 8px; align-items: center; border-top: 1px solid var(--brd); padding-top: 10px; }\n.side-foot .spacer { flex: 1; }\n.side-actions { display: flex; gap: 8px; margin-top: 2px; }\n.side-actions .btn { flex: 1; font-size: 13px; padding: 9px 6px; }\n.sec-title { font-size: 11px; font-weight: 800; color: var(--txt3); letter-spacing: .5px; margin: 8px 4px 2px; }\n.chatpane { display: none; flex-direction: column; min-width: 0; min-height: 0; }\n.chatpane.open { display: flex; flex: 1; width: 100%; animation: pane-in .25s ease both; }\n.chat-head { display: flex; align-items: center; gap: 10px; padding: 12px 16px;\nborder-bottom: 1px solid var(--brd); background: var(--glass);\nbackdrop-filter: blur(18px) saturate(1.2); -webkit-backdrop-filter: blur(18px) saturate(1.2); }\n.chat-head .who { flex: 1; min-width: 0; }\n.chat-head .who b { display: block; font-size: 15px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }\n.chat-head .who span { display: block; font-size: 12px; color: var(--txt3); direction: ltr; text-align: right; }\n.chat-head .who span.rtl-id { direction: rtl; }\n.chat-search-bar { padding: 8px 14px; border-bottom: 1px solid var(--brd); background: var(--glass); }\n.msgs { flex: 1; overflow-y: auto; padding: 18px clamp(10px, 3vw, 26px); display: flex; flex-direction: column; gap: 8px; contain: content; }\n.date-sep { align-self: center; font-size: 11.5px; color: var(--txt3); background: var(--glass);\nborder: 1px solid var(--brd); padding: 4px 15px; border-radius: 99px; margin: 10px 0; backdrop-filter: blur(8px); }\n.row-msg { display: flex; align-items: flex-end; gap: 8px; max-width: 86%;\nanimation: bub-in .20s cubic-bezier(.3, 1.4, .5, 1) both; position: relative; }\n@keyframes bub-in { from { opacity: 0; transform: translateY(8px) scale(.97); } to { opacity: 1; transform: none; } }\n.row-msg.mine { align-self: flex-start; flex-direction: row-reverse; }\n.row-msg.theirs { align-self: flex-end; }\n.bub { padding: 9px 14px; border-radius: 17px; font-size: 14.5px; line-height: 1.9;\nwhite-space: pre-wrap; word-break: break-word; box-shadow: var(--shadow-sm);\ntransition: transform var(--t-fast), box-shadow var(--t-fast); }\n.row-msg:hover .bub { transform: translateY(-1px); box-shadow: 0 6px 18px rgba(0, 0, 0, .16); }\n.row-msg.mine .bub { background: var(--bub-me); color: var(--bub-me-txt); border-bottom-right-radius: 5px;\nbox-shadow: 0 4px 16px rgba(90, 94, 240, .30); }\n.row-msg.theirs .bub { background: var(--bub-oth); border: 1px solid var(--brd); border-bottom-left-radius: 5px; }\n.bub .t { display: block; font-size: 10.5px; opacity: .72; margin-top: 4px; letter-spacing: .2px; }\n.bub .t .tick { color: var(--acc2); font-weight: 800; }\n.row-msg.encrypted .bub { opacity: .85; font-style: italic; background: var(--field); color: var(--txt2);\nborder: 1px dashed var(--brd2); box-shadow: none; }\n.sysmsg { align-self: center; font-size: 12px; color: var(--txt2); background: var(--field);\nborder: 1px dashed var(--brd); padding: 6px 15px; border-radius: 99px; max-width: 90%; text-align: center; }\n.composer { display: flex; align-items: flex-end; gap: 8px;\npadding: 10px 14px calc(10px + env(safe-area-inset-bottom));\nborder-top: 1px solid var(--brd); background: var(--glass);\nbackdrop-filter: blur(18px) saturate(1.2); -webkit-backdrop-filter: blur(18px) saturate(1.2);\ntransition: box-shadow var(--t-med); }\n.composer:focus-within { box-shadow: inset 0 1px 0 var(--hl), 0 -6px 26px rgba(99, 102, 241, .07); }\n.composer textarea { flex: 1; resize: none; max-height: 140px; min-height: 44px; padding: 12px 15px;\nborder-radius: var(--r-md); background: var(--field); border: 1px solid var(--brd); color: var(--txt);\nfont-size: 14.5px; line-height: 1.7; outline: none;\ntransition: border-color var(--t-fast), box-shadow var(--t-fast); }\n.composer textarea:focus { border-color: var(--acc1); box-shadow: 0 0 0 3.5px rgba(99, 102, 241, .18); }\n.composer .send { width: 47px; height: 47px; border-radius: 15px; background: var(--accg); color: #fff; flex: none;\nbox-shadow: 0 5px 18px rgba(99, 102, 241, .35); transition: transform var(--t-fast), box-shadow var(--t-fast), filter var(--t-fast); }\n.composer .send:hover { transform: translateY(-1px); filter: brightness(1.08); box-shadow: 0 7px 24px rgba(99, 102, 241, .48); }\n.composer .send:active { transform: scale(.92); }\n.composer .send.sending { opacity: .75; pointer-events: none; animation: send-pulse .9s ease-in-out infinite; }\n@keyframes send-pulse { 50% { filter: brightness(1.25); } }\n.empty-chat { flex: 1; display: flex; flex-direction: column; align-items: center; justify-content: center; gap: 14px; color: var(--txt3); padding: 20px; }\n.empty-chat .big { width: 92px; height: 92px; border-radius: 28px; opacity: .95;\ndisplay: flex; align-items: center; justify-content: center; position: relative; }\n.empty-chat .big::before { content: ''; position: absolute; inset: -14px; border-radius: 40px;\nbackground: radial-gradient(circle, rgba(99, 102, 241, .30), transparent 70%);\nanimation: breathe 3.4s ease-in-out infinite; }\n@keyframes breathe { 0%, 100% { opacity: .55; transform: scale(.94); } 50% { opacity: 1; transform: scale(1.05); } }\n.empty-hero { font-weight: 800; font-size: 17px; color: var(--txt); }\n.overlay { position: fixed; inset: 0; background: rgba(5, 8, 20, .58); backdrop-filter: blur(7px);\n-webkit-backdrop-filter: blur(7px); z-index: 50; display: flex; align-items: center; justify-content: center; padding: 18px;\nanimation: fade-in .18s ease both; }\n@keyframes fade-in { from { opacity: 0; } to { opacity: 1; } }\n.modal { width: min(480px, 100%); max-height: min(86vh, 700px); overflow-y: auto; padding: 22px;\nanimation: modal-in .26s cubic-bezier(.3, 1.35, .5, 1) both; }\n@keyframes modal-in { from { opacity: 0; transform: translateY(14px) scale(.965); } to { opacity: 1; transform: none; } }\n.modal h3 { font-size: 17px; margin-bottom: 4px; padding-inline-start: 11px; position: relative; }\n.modal h3::before { content: ''; position: absolute; inset-inline-start: 0; top: 4px; bottom: 4px; width: 3.5px;\nborder-radius: 99px; background: var(--accg); }\n.modal .mrow { display: flex; gap: 9px; align-items: center; padding: 9px 11px; border-radius: 12px; cursor: pointer;\ntransition: background var(--t-fast), transform var(--t-fast); }\n.modal .mrow:hover { background: var(--glass2); }\n.modal .mrow:active { transform: scale(.985); }\n.chips { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 10px; }\n.chip { display: inline-flex; align-items: center; gap: 6px; background: var(--field); border: 1px solid var(--brd);\nborder-radius: 99px; padding: 5px 12px; font-size: 13px; animation: bub-in .18s ease both; }\n.chip .x { cursor: pointer; color: var(--txt3); font-weight: 800; padding: 0 2px; transition: color var(--t-fast); }\n.chip .x:hover { color: var(--danger); }\n.modal-actions { display: flex; gap: 8px; margin-top: 18px; }\n.modal-actions .btn { flex: 1; }\n.member-row { display: flex; align-items: center; gap: 10px; padding: 9px 10px; border-radius: 12px; cursor: pointer;\ntransition: background var(--t-fast); }\n.member-row:hover { background: var(--glass2); }\n.member-row .who { flex: 1; min-width: 0; }\n.member-row .who b { display: block; font-size: 14px; }\n.member-row .who span { font-size: 11.5px; color: var(--txt3); direction: ltr; text-align: right; display: block; }\n#toasts { position: fixed; bottom: 18px; left: 50%; transform: translateX(-50%); z-index: 100;\ndisplay: flex; flex-direction: column; gap: 8px; align-items: center; width: min(92vw, 420px); }\n.toast { background: var(--glass2); border: 1px solid var(--brd2); color: var(--txt); padding: 11px 18px;\nborder-radius: 14px; font-size: 13.5px; box-shadow: var(--shadow); backdrop-filter: blur(16px);\n-webkit-backdrop-filter: blur(16px); animation: tin .28s cubic-bezier(.3, 1.3, .5, 1) both;\nmax-width: 100%; text-align: center; transition: opacity .3s ease; }\n.toast.out { opacity: 0; }\n.toast.err { border-color: rgba(239, 68, 68, .5); color: #fca5a5; }\n.toast.ok { border-color: rgba(34, 197, 94, .5); color: #86efac; }\n@keyframes tin { from { opacity: 0; transform: translateY(14px) scale(.95); } to { opacity: 1; transform: none; } }\n.announce { display: flex; gap: 10px; align-items: flex-start; margin: 0 14px; margin-top: 10px;\npadding: 10px 14px; border-radius: var(--r-md); font-size: 13px; line-height: 1.9;\nbackground: rgba(245, 158, 11, .09); border: 1px solid rgba(245, 158, 11, .32); color: #fcd34d;\nanimation: bub-in .25s ease both; }\n.admin-wrap { height: 100%; overflow-y: auto; padding: clamp(14px, 3vw, 30px); }\n.admin-inner { max-width: 1080px; margin: 0 auto; display: flex; flex-direction: column; gap: 16px; }\n.admin-head { display: flex; align-items: center; gap: 12px; padding: 18px 22px; }\n.admin-head h2 { font-size: clamp(17px, 3vw, 21px); flex: 1; }\n.cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; }\n.card { padding: 16px 18px; transition: transform var(--t-fast), box-shadow var(--t-fast); }\n.card:hover { transform: translateY(-2px); box-shadow: var(--shadow), var(--glow); }\n.card .num { font-size: clamp(22px, 4vw, 30px); font-weight: 900; background: var(--accg);\n-webkit-background-clip: text; background-clip: text; color: transparent; }\n.card .lbl2 { font-size: 12.5px; color: var(--txt2); margin-top: 3px; }\n.panel { padding: 18px 20px; }\n.panel > h3 { font-size: 15.5px; margin-bottom: 12px; display: flex; align-items: center; gap: 8px; }\n.tbl-wrap { overflow-x: auto; border: 1px solid var(--brd); border-radius: var(--r-md); }\ntable.tbl { width: 100%; border-collapse: collapse; font-size: 13.5px; min-width: 520px; }\n.tbl th { text-align: right; padding: 10px 12px; background: var(--field); color: var(--txt2);\nfont-size: 12px; font-weight: 800; border-bottom: 1px solid var(--brd); white-space: nowrap; }\n.tbl td { padding: 9px 12px; border-bottom: 1px solid var(--brd); white-space: nowrap;\ntransition: background var(--t-fast); }\n.tbl tbody tr:hover td { background: var(--glass2); }\n.tbl tr:last-child td { border-bottom: 0; }\n.tbl td.wrapy { white-space: normal; word-break: break-all; }\n.tbl code { direction: ltr; unicode-bidi: embed; font-family: ui-monospace, monospace; font-size: 12px;\nbackground: var(--field); padding: 2px 7px; border-radius: 6px; display: inline-block; }\n.badge { display: inline-flex; padding: 3px 10px; border-radius: 99px; font-size: 11.5px; font-weight: 800; }\n.badge.g { background: rgba(34, 197, 94, .13); color: #4ade80; }\n.badge.r { background: rgba(239, 68, 68, .13); color: #f87171; }\n.badge.b { background: rgba(99, 102, 241, .15); color: #a5b4fc; }\n.badge.y { background: rgba(245, 158, 11, .15); color: #fcd34d; }\n.grid2 { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }\n.codebar { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }\n.danger-zone { border-color: rgba(239, 68, 68, .4); }\n.mono { direction: ltr; unicode-bidi: embed; font-family: ui-monospace, monospace; }\n@media (max-width: 860px) {\n.main { display: block; }\n.sidebar { height: 100%; border-left: 0; }\n.chatpane.open { position: fixed; inset: 0; z-index: 6; background: var(--bg1); animation: slidein .24s cubic-bezier(.3, 1, .4, 1) both; }\n@keyframes slidein { from { transform: translateX(-105%); } to { transform: none; } }\n.btn.backbtn { display: inline-flex !important; }\n.row-msg { max-width: 92%; }\n.composer textarea { font-size: 16px; }\n}\n.btn.backbtn { display: none; }\n@media (min-width: 861px) { .btn.backbtn { display: none !important; } }\n@media (max-width: 480px) {\n.side-actions { flex-wrap: wrap; }\n.side-actions .btn { min-width: 44%; }\n.grid2 { grid-template-columns: 1fr; }\n}\n.unlock-note { background: var(--field); border: 1px solid var(--brd); border-radius: var(--r-md);\npadding: 12px 14px; font-size: 13px; line-height: 2; color: var(--txt2); margin-top: 12px; }\n.avatar.online { box-shadow: 0 0 0 2.5px var(--bg0), 0 0 0 5px rgba(34, 197, 94, .55); }\n.chat-sub { display: block; font-size: 12px; color: var(--txt3); }\n.reply-quote {\nborder-inline-start: 3px solid var(--acc1);\nbackground: rgba(99, 102, 241, .10);\nborder-radius: 9px;\npadding: 4px 10px;\nmargin-bottom: 6px;\nfont-size: 12px;\ncolor: var(--txt2);\nmax-width: 100%;\noverflow: hidden;\ntext-overflow: ellipsis;\nwhite-space: nowrap;\n}\n.row-msg.mine .reply-quote { background: rgba(255, 255, 255, .14); color: rgba(255, 255, 255, .85); border-inline-start-color: rgba(255, 255, 255, .6); }\n.reply-strip {\ndisplay: flex; align-items: center; gap: 8px;\nmargin: 8px 14px 0;\npadding: 8px 12px;\nborder-radius: var(--r-sm);\nbackground: var(--field);\nborder: 1px solid var(--brd);\nfont-size: 12.5px;\nanimation: bub-in .18s ease both;\n}\n.reply-strip .hint { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }\n.reacts { display: flex; flex-wrap: wrap; gap: 4px; margin-top: 4px; }\n.react-chip {\nbackground: var(--field); border: 1px solid var(--brd);\nborder-radius: 99px; padding: 2px 10px; font-size: 12.5px;\ncolor: var(--txt); transition: transform var(--t-fast), background var(--t-fast);\nanimation: bub-in .16s ease both;\n}\n.react-chip:hover { transform: scale(1.10); }\n.react-chip.mine { border-color: var(--acc1); background: rgba(99, 102, 241, .16); }\n.imgmsg { max-width: min(260px, 100%); max-height: 320px; border-radius: 13px; display: block; cursor: zoom-in;\ntransition: transform var(--t-fast), box-shadow var(--t-fast); }\n.imgmsg:hover { transform: scale(1.015); box-shadow: var(--shadow); }\n.msg-menu {\nposition: absolute; inset-inline-end: 6px; bottom: 4px;\nbackground: transparent; border: 0; color: inherit; opacity: .4;\ncursor: pointer; padding: 2px; line-height: 0; border-radius: 6px;\ntransition: opacity var(--t-fast), transform var(--t-fast);\n}\n.msg-menu:hover { opacity: 1; transform: scale(1.12); }\n.typing-row {\ndisplay: flex; align-items: center; gap: 8px;\nalign-self: flex-start; color: var(--txt2); font-size: 12.5px;\nbackground: var(--field); border: 1px solid var(--brd);\npadding: 6px 14px; border-radius: 99px; margin-top: 4px;\nanimation: bub-in .18s ease both;\n}\n.tdots { display: inline-flex; gap: 3px; }\n.tdots i { width: 6px; height: 6px; border-radius: 50%; background: var(--acc2); animation: tdot 1s infinite; }\n.tdots i:nth-child(2) { animation-delay: .15s; }\n.tdots i:nth-child(3) { animation-delay: .3s; }\n@keyframes tdot { 0%, 100% { opacity: .25; transform: translateY(0); } 50% { opacity: 1; transform: translateY(-3px); } }\n.fab {\nposition: absolute; bottom: 86px; inset-inline-end: 18px; z-index: 7;\nwidth: 44px; height: 44px; border-radius: 50%;\nbackground: var(--accg); color: #fff; border: 0;\ndisplay: none; align-items: center; justify-content: center;\nbox-shadow: 0 8px 26px rgba(99, 102, 241, .45);\n}\n.fab.show { display: flex; animation: bub-in .2s ease both; }\n.new-chip {\nposition: absolute; bottom: 86px; left: 50%; transform: translateX(-50%);\nz-index: 7; display: none;\nbackground: var(--accg); color: #fff; border: 0;\npadding: 7px 16px; border-radius: 99px; font-size: 12.5px; font-weight: 700;\nbox-shadow: 0 8px 24px rgba(99, 102, 241, .45);\n}\n.new-chip.show { display: block; animation: chip-in .28s cubic-bezier(.3, 1.5, .5, 1) both; }\n@keyframes chip-in { from { opacity: 0; transform: translateX(-50%) translateY(10px) scale(.9); } to { opacity: 1; transform: translateX(-50%); } }\n.older-btn { align-self: center; font-size: 12.5px; padding: 6px 16px; }\n#offline-banner {\nposition: fixed; top: 0; left: 0; right: 0; z-index: 120;\nbackground: rgba(239, 68, 68, .94); color: #fff;\ntext-align: center; padding: 8px 12px; font-size: 13px; font-weight: 700;\nanimation: bub-in .2s ease both;\n}\n.profile-head { display: flex; gap: 14px; align-items: center; margin-top: 10px; }\n.composer .attach { flex: none; width: 42px; height: 42px; border-radius: 13px; }\n.danger-row { color: #f87171; }\n@media (prefers-reduced-motion: reduce) {\n*, *::before, *::after { animation-duration: .01ms !important; animation-iteration-count: 1 !important; transition-duration: .01ms !important; }\n#bgfx i { animation: none !important; }\n}\n</style>\n</head>\n<body>\n<div id=\"bgfx\" aria-hidden=\"true\"><i></i><i></i></div>\n<div id=\"app\"></div>\n<noscript>\n  <div style=\"min-height:100vh;display:flex;align-items:center;justify-content:center;padding:2rem;text-align:center;font-family:Tahoma,sans-serif;color:#e9eefb;background:#0b1020\">\n    \u0628\u0631\u0627\u06cc \u0627\u0633\u062a\u0641\u0627\u062f\u0647 \u0627\u0632 S-Massenger \u0628\u0627\u06cc\u062f \u062c\u0627\u0648\u0627\u0627\u0633\u06a9\u0631\u06cc\u067e\u062a \u0645\u0631\u0648\u0631\u06af\u0631 \u0641\u0639\u0627\u0644 \u0628\u0627\u0634\u062f.\n  </div>\n</noscript>\n<script>\n'use strict';\n\nconst $app = document.getElementById('app');\nfunction h(tag, attrs, ...children) {\nconst e = document.createElement(tag);\nif (attrs) for (const [k, v] of Object.entries(attrs)) {\nif (v === null || v === undefined) continue;\nif (k === 'class') e.className = v;\nelse if (k === 'text') e.textContent = v;\nelse if (k === 'style') e.style.cssText = v;\nelse if (k.startsWith('on')) e.addEventListener(k.slice(2), v);\nelse e.setAttribute(k, v);\n}\nfor (const c of children.flat(9)) {\nif (c === null || c === undefined || c === false) continue;\ne.append(c.nodeType ? c : document.createTextNode(String(c)));\n}\nreturn e;\n}\n\nfunction toast(msg, kind) {\nlet box = document.getElementById('toasts');\nif (!box) { box = h('div', { id: 'toasts' }); document.body.append(box); }\nif (box.children.length >= 3) box.firstChild.remove();\nconst t = h('div', { class: 'toast ' + (kind || ''), text: msg });\nbox.append(t);\nsetTimeout(() => t.classList.add('out'), 2600);\nsetTimeout(() => t.remove(), 2950);\n}\n\nlet _lastGErr = 0;\nwindow.addEventListener('unhandledrejection', (ev) => {\nconst nowT = Date.now();\nif (nowT - _lastGErr < 4000) { ev.preventDefault(); return; }\n_lastGErr = nowT;\nconst m = (ev.reason && ev.reason.message) || '';\nif (m && !/fetch|network|Failed/i.test(m)) { toast('\u062e\u0637\u0627\u06cc \u063a\u06cc\u0631\u0645\u0646\u062a\u0638\u0631\u0647: ' + m, 'err'); ev.preventDefault(); }\n});\n\nlet _overlay = null;\nfunction closeModal() { if (_overlay) { _overlay.remove(); _overlay = null; } }\nfunction modal(title, build) {\ncloseModal();\nconst ov = h('div', { class: 'overlay', onclick: (e) => { if (e.target === ov) closeModal(); } });\nconst m = h('div', { class: 'glass modal' });\nm.append(h('h3', { text: title }));\nbuild(m, closeModal);\nov.append(m);\ndocument.body.append(ov);\n_overlay = ov;\nreturn ov;\n}\ndocument.addEventListener('keydown', (e) => { if (e.key === 'Escape' && _overlay) closeModal(); });\n\nconst Theme = {\nget: () => localStorage.getItem('sm_theme') || (matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark'),\napply() { document.documentElement.setAttribute('data-theme', this.get()); },\ntoggle() { localStorage.setItem('sm_theme', this.get() === 'dark' ? 'light' : 'dark'); this.apply(); }\n};\nTheme.apply();\n\nconst te = new TextEncoder(), td = new TextDecoder();\nfunction b64e(buf) {\nconst b = buf instanceof Uint8Array ? buf : new Uint8Array(buf);\nlet s = '';\nfor (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode.apply(null, b.subarray(i, i + 0x8000));\nreturn btoa(s);\n}\nfunction b64d(s) {\nconst bin = atob(s);\nconst b = new Uint8Array(bin.length);\nfor (let i = 0; i < bin.length; i++) b[i] = bin.charCodeAt(i);\nreturn b;\n}\n\nconst Crypto = {\nasync pbkdf(pw, salt, iters) {\nconst km = await crypto.subtle.importKey('raw', te.encode(pw), 'PBKDF2', false, ['deriveBits']);\nreturn crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: te.encode(salt), iterations: iters || 150000 }, km, 256);\n},\nasync authHash(u, pw) {\nconst b = new Uint8Array(await this.pbkdf(pw, 'sm-auth:' + u, 150000));\nreturn [...b].map(x => x.toString(16).padStart(2, '0')).join('');\n},\nasync wrapBits(u, pw) { return this.pbkdf(pw, 'sm-wrap:' + u, 150000); },\nasync genPair() {\nconst kp = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveKey', 'deriveBits']);\nreturn { pub: await crypto.subtle.exportKey('jwk', kp.publicKey), priv: await crypto.subtle.exportKey('jwk', kp.privateKey) };\n},\nasync importPriv(jwk) { return crypto.subtle.importKey('jwk', jwk, { name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveKey', 'deriveBits']); },\nasync importPub(jwk) { return crypto.subtle.importKey('jwk', jwk, { name: 'ECDH', namedCurve: 'P-256' }, false, []); },\nasync deriveDmKey(myPriv, peerPubJwk) {\nconst pub = await this.importPub(peerPubJwk);\nreturn crypto.subtle.deriveKey({ name: 'ECDH', public: pub }, myPriv, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);\n},\nasync encText(key, text) {\nconst iv = crypto.getRandomValues(new Uint8Array(12));\nconst ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, te.encode(text));\nreturn { iv: b64e(iv), ct: b64e(ct) };\n},\nasync decText(key, iv, ct) {\ntry { return td.decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64d(iv) }, key, b64d(ct))); }\ncatch (e) { return null; }\n},\nasync encBytes(key, bytes) {\nconst iv = crypto.getRandomValues(new Uint8Array(12));\nconst ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, bytes));\nconst out = new Uint8Array(iv.length + ct.length);\nout.set(iv); out.set(ct, iv.length);\nreturn b64e(out);\n},\nasync decBytes(key, payload) {\nconst b = b64d(payload);\nconst raw = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b.slice(0, 12) }, key, b.slice(12));\nreturn new Uint8Array(raw);\n},\nasync newGroupKey() {\nconst k = crypto.getRandomValues(new Uint8Array(32));\nreturn crypto.subtle.importKey('raw', k, 'AES-GCM', true, ['encrypt', 'decrypt']);\n},\nasync wrapGroupKeyFor(myPriv, memberPubJwk, groupKey) {\nconst raw = await crypto.subtle.exportKey('raw', groupKey);\nconst dk = await this.deriveDmKey(myPriv, memberPubJwk);\nreturn this.encBytes(dk, raw);\n},\nasync unwrapGroupKey(myPriv, wrapperPubJwk, payload) {\nconst dk = await this.deriveDmKey(myPriv, wrapperPubJwk);\nconst raw = await this.decBytes(dk, payload);\nreturn crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);\n},\nasync savePrivate(u, pw, privJwk, bitsPre) {\nconst bits = bitsPre || await this.wrapBits(u, pw); // \u062f\u0631 \u0635\u0648\u0631\u062a \u0648\u062c\u0648\u062f \u0628\u06cc\u062a \u0627\u0632 \u067e\u06cc\u0634 \u0645\u062d\u0627\u0633\u0628\u0647\u200c\u0634\u062f\u0647\u060c PBKDF2 \u062a\u06a9\u0631\u0627\u0631 \u0646\u0645\u06cc\u200c\u0634\u0648\u062f\nconst wk = await crypto.subtle.importKey('raw', bits, 'AES-GCM', false, ['encrypt', 'decrypt']);\nconst payload = await this.encBytes(wk, te.encode(JSON.stringify(privJwk)));\nlocalStorage.setItem('sm_priv_' + u, payload);\nsessionStorage.setItem('sm_wk_' + u, b64e(bits));\n},\n\nasync savePrivateWithBits(u, bitsB64, privJwk) {\nconst wk = await crypto.subtle.importKey('raw', b64d(bitsB64), 'AES-GCM', false, ['encrypt', 'decrypt']);\nconst payload = await this.encBytes(wk, te.encode(JSON.stringify(privJwk)));\nlocalStorage.setItem('sm_priv_' + u, payload);\n},\nasync loadPrivate(u, src) {\nconst payload = localStorage.getItem('sm_priv_' + u);\nif (!payload) return null;\nlet bits;\nif (src && src.bits) bits = b64d(src.bits);\nelse if (src && src.pw) bits = await this.wrapBits(u, src.pw);\nelse return null;\nconst wk = await crypto.subtle.importKey('raw', bits, 'AES-GCM', false, ['encrypt', 'decrypt']);\nconst raw = td.decode(await this.decBytes(wk, payload));\nreturn JSON.parse(raw);\n}\n};\n\nfunction skeletonMsgs(n, rev) {\nconst frag = document.createDocumentFragment();\nconst widths = [64, 46, 78, 55, 38];\nfor (let i = 0; i < (n || 5); i++) {\nconst w = widths[i % widths.length];\nfrag.append(h('div', { class: 'skel-msg' + (rev ? ' rev' : ''),\nstyle: 'max-width:' + (34 + (w % 38)) + '%' },\nh('div', { class: 'skel skel-av' }),\nh('div', { class: 'skel skel-bub', style: 'height:' + (34 + (w % 3) * 10) + 'px;width:' + (w + 20) + '%' })));\n}\nreturn frag;\n}\n\nconst S = {\ntoken: localStorage.getItem('sm_token') || '',\nme: null, cfg: { serverName: 'S-Massenger', maxMsgLen: 8000 }, announce: null,\npriv: null, privJwk: null, privBits: null,\nchats: { dms: [], grps: [] },\nactive: null,\nopenChats: new Map(),\npubCache: new Map(), dmKeyCache: new Map(), grpKeyCache: new Map(),\ngrpInfo: new Map(),\nblocked: new Set(),\ndnCache: (() => { try { return new Map(Object.entries(JSON.parse(localStorage.getItem('sm_dn') || '{}'))); } catch (e) { return new Map(); } })(),\nseenMap: new Map(),       // u \u2192 lastSeen ts\neconomy: localStorage.getItem('sm_economy') === '1',\nnotif: localStorage.getItem('sm_notif') === '1',\nsound: localStorage.getItem('sm_sound') === '1',\nimgUrls: new Map()        // msgId \u2192 objectURL (\u067e\u0627\u06a9\u200c\u0633\u0627\u0632\u06cc \u062e\u0648\u062f\u06a9\u0627\u0631)\n};\n\nfunction persistDn() {\ntry {\nif (S.dnCache.size > 500) S.dnCache = new Map([...S.dnCache].slice(-500)); // \u0633\u0642\u0641 \u062d\u0627\u0641\u0638\u0647\nlocalStorage.setItem('sm_dn', JSON.stringify(Object.fromEntries(S.dnCache)));\n} catch (e) {}\n}\nfunction dnOf(u) { return S.dnCache.get(u) || ('@' + u); }\n\nconst API_TIMEOUT = 20000;\nasync function api(path, opts) {\nopts = opts || {};\nconst headers = { 'Content-Type': 'application/json' };\nif (S.token) headers['Authorization'] = 'Bearer ' + S.token;\nconst ctl = typeof AbortController !== 'undefined' ? new AbortController() : null;\nconst tmr = ctl ? setTimeout(() => ctl.abort(), opts.timeout || API_TIMEOUT) : null;\nlet r;\ntry {\nr = await fetch(path, { method: opts.method || 'GET', headers, body: opts.body ? JSON.stringify(opts.body) : undefined, signal: ctl ? ctl.signal : undefined });\n} catch (e) {\nif (ctl && ctl.signal.aborted) throw Object.assign(new Error('\u067e\u0627\u0633\u062e \u0633\u0631\u0648\u0631 \u062f\u06cc\u0631 \u0631\u0633\u06cc\u062f'), { status: 0 });\nthrow new Error('\u0627\u062a\u0635\u0627\u0644 \u0628\u0647 \u0633\u0631\u0648\u0631 \u0628\u0631\u0642\u0631\u0627\u0631 \u0646\u0634\u062f');\n} finally { if (tmr) clearTimeout(tmr); }\nlet v = {};\ntry { v = await r.json(); } catch (e) {}\nif (!r.ok || v.ok === false) {\nconst err = new Error(v.error || ('\u062e\u0637\u0627\u06cc ' + r.status));\nerr.status = r.status;\nthrow err;\n}\nreturn v;\n}\n\nfunction hashHue(s) { let x = 0; for (let i = 0; i < s.length; i++) { x = (x * 31 + s.charCodeAt(i)) >>> 0; } return x % 360; }\nfunction avatar(name, size, u) {\nconst id = u || name || '?';\nconst el = h('div', { class: 'avatar' + (S.seenMap.get(id) && (Date.now() - S.seenMap.get(id) < 180000) ? ' online' : ''),\nstyle: `width:${size}px;height:${size}px;background:hsl(${hashHue(id)} 62% 50%);font-size:${Math.round(size * 0.42)}px` });\nel.textContent = (name || id || '\u061f').trim().charAt(0).toUpperCase() || '\u061f';\nel.title = id;\nreturn el;\n}\nconst fmtTime = (ts) => new Intl.DateTimeFormat('fa-IR', { hour: '2-digit', minute: '2-digit' }).format(ts);\nconst fmtDay = (ts) => new Intl.DateTimeFormat('fa-IR', { weekday: 'long', day: 'numeric', month: 'long' }).format(ts);\nfunction fmtRel(ts) {\nconst d = Date.now() - ts;\nif (d < 60000) return '\u0647\u0645\u06cc\u0646 \u062d\u0627\u0644\u0627';\nif (d < 3600000) return Math.floor(d / 60000) + ' \u062f\u0642\u06cc\u0642\u0647 \u067e\u06cc\u0634';\nif (d < 86400000) return Math.floor(d / 3600000) + ' \u0633\u0627\u0639\u062a \u067e\u06cc\u0634';\nreturn fmtDay(ts);\n}\nfunction fmtSeen(ts) {\nif (!ts) return '\u0628\u062f\u0648\u0646 \u0628\u0627\u0632\u062f\u06cc\u062f \u062b\u0628\u062a\u200c\u0634\u062f\u0647';\nconst d = Date.now() - ts;\nif (d < 180000) return '\u0622\u0646\u0644\u0627\u06cc\u0646 (\u062a\u0642\u0631\u06cc\u0628\u06cc)';\nif (d < 3600000) return '\u0622\u062e\u0631\u06cc\u0646 \u0628\u0627\u0632\u062f\u06cc\u062f ' + Math.max(1, Math.floor(d / 60000)) + ' \u062f\u0642\u06cc\u0642\u0647 \u067e\u06cc\u0634';\nif (d < 86400000) return '\u0622\u062e\u0631\u06cc\u0646 \u0628\u0627\u0632\u062f\u06cc\u062f ' + Math.floor(d / 3600000) + ' \u0633\u0627\u0639\u062a \u067e\u06cc\u0634';\nreturn '\u0622\u062e\u0631\u06cc\u0646 \u0628\u0627\u0632\u062f\u06cc\u062f ' + fmtDay(ts);\n}\n\nasync function getPub(u) {\nif (S.pubCache.has(u)) return S.pubCache.get(u);\nconst r = await api('/api/keys', { method: 'POST', body: { us: [u] } });\nconst pk = r.keys && r.keys[u];\nif (pk) S.pubCache.set(u, pk);\nreturn pk || null;\n}\nasync function getDmKey(partner) {\nif (S.dmKeyCache.has(partner)) return S.dmKeyCache.get(partner);\nconst pk = await getPub(partner);\nif (!pk || !S.priv) return null;\nconst key = await Crypto.deriveDmKey(S.priv, pk);\nS.dmKeyCache.set(partner, key);\nreturn key;\n}\nasync function loadGroupInfo(gid, force) {\nif (!force && S.grpInfo.has(gid)) return S.grpInfo.get(gid);\nconst r = await api('/api/grp/get?gid=' + encodeURIComponent(gid));\nS.grpInfo.set(gid, r.group);\nfor (const m of r.group.members) if (!S.dnCache.has(m.u) && m.u !== S.me.u) { S.dnCache.set(m.u, m.u); }\nreturn r.group;\n}\nasync function getGrpKey(gid) {\nif (S.grpKeyCache.has(gid)) return S.grpKeyCache.get(gid);\nconst g = S.grpInfo.get(gid) || (await loadGroupInfo(gid).catch(() => null));\nconst my = g && g.members.find(m => m.u === S.me.u);\nif (!my || !my.wk || !my.by || !S.priv) return null;\nconst byPub = await getPub(my.by);\nif (!byPub) return null;\nconst key = await Crypto.unwrapGroupKey(S.priv, byPub, my.wk);\nS.grpKeyCache.set(gid, key);\nreturn key;\n}\n\nconst ICONS = {\nlock: '<svg width=\"12\" height=\"12\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2.4\"><rect x=\"4\" y=\"11\" width=\"16\" height=\"10\" rx=\"2.5\"/><path d=\"M8 11V7a4 4 0 0 1 8 0v4\"/></svg>',\nsend: '<svg width=\"20\" height=\"20\" viewBox=\"0 0 24 24\" fill=\"currentColor\"><path d=\"M3.4 20.6L22 12 3.4 3.4 3.4 10l12.4 2-12.4 2z\"/></svg>',\nback: '<svg width=\"20\" height=\"20\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2.4\"><path d=\"M15 5l-7 7 7 7\"/></svg>',\nmoon: '<svg width=\"18\" height=\"18\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2.2\"><path d=\"M20 14.5A8.5 8.5 0 0 1 9.5 4 8.5 8.5 0 1 0 20 14.5z\"/></svg>',\nlogout: '<svg width=\"17\" height=\"17\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2.2\"><path d=\"M15 4h4a1 1 0 0 1 1 1v14a1 1 0 0 1-1 1h-4M10 17l-5-5 5-5M5 12h11\"/></svg>',\nplus: '<svg width=\"16\" height=\"16\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2.6\"><path d=\"M12 5v14M5 12h14\"/></svg>',\nusers: '<svg width=\"16\" height=\"16\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2.2\"><circle cx=\"9\" cy=\"8\" r=\"3.5\"/><path d=\"M2.5 20c.8-3.4 3.4-5 6.5-5s5.7 1.6 6.5 5\"/><circle cx=\"17\" cy=\"9\" r=\"2.6\"/><path d=\"M16.2 15.2c2.9.3 4.8 1.7 5.3 4.3\"/></svg>',\nshield: '<svg width=\"20\" height=\"20\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2.2\"><path d=\"M12 3l7 3v6c0 4.6-3 7.8-7 9-4-1.2-7-4.4-7-9V6z\"/><path d=\"M9 12l2 2 4-4.5\"/></svg>',\nsearch: '<svg width=\"16\" height=\"16\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2.4\"><circle cx=\"11\" cy=\"11\" r=\"6.5\"/><path d=\"M20 20l-4.2-4.2\"/></svg>',\ninfo: '<svg width=\"18\" height=\"18\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2.2\"><circle cx=\"12\" cy=\"12\" r=\"9\"/><path d=\"M12 8h.01M11 12h1v5h1\"/></svg>',\ngear: '<svg width=\"17\" height=\"17\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2.1\"><circle cx=\"12\" cy=\"12\" r=\"3.2\"/><path d=\"M19 12a7 7 0 0 0-.1-1.2l2-1.6-2-3.4-2.4 1a7 7 0 0 0-2-1.2L14 3h-4l-.4 2.6a7 7 0 0 0-2 1.2l-2.5-1-2 3.4 2 1.6a7 7 0 0 0 0 2.4l-2 1.6 2 3.4 2.4-1a7 7 0 0 0 2 1.2L10 21h4l.4-2.6a7 7 0 0 0 2-1.2l2.5 1 2-3.4-2-1.6c.07-.4.1-.8.1-1.2z\"/></svg>',\nimg: '<svg width=\"18\" height=\"18\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\"><rect x=\"3\" y=\"4\" width=\"18\" height=\"16\" rx=\"3\"/><circle cx=\"9\" cy=\"10\" r=\"2\"/><path d=\"M4 19l6-6 4 4 3-3 3 3\"/></svg>',\nreply: '<svg width=\"15\" height=\"15\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2.2\"><path d=\"M9 14L4 9l5-5\"/><path d=\"M4 9h8a8 8 0 0 1 8 8v3\"/></svg>',\ntrash: '<svg width=\"15\" height=\"15\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2.2\"><path d=\"M4 7h16M9 7V4h6v3M6 7l1 14h10l1-14\"/></svg>',\ncopy: '<svg width=\"15\" height=\"15\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2.2\"><rect x=\"9\" y=\"9\" width=\"12\" height=\"12\" rx=\"2\"/><path d=\"M5 15H4a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1h10a1 1 0 0 1 1 1v1\"/></svg>',\nsmile: '<svg width=\"16\" height=\"16\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\"><circle cx=\"12\" cy=\"12\" r=\"9\"/><path d=\"M8.5 14.5c1 1.3 2.2 2 3.5 2s2.5-.7 3.5-2\"/><path d=\"M9 9h.01M15 9h.01\"/></svg>',\narrowdown: '<svg width=\"18\" height=\"18\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2.4\"><path d=\"M12 4v14M6 12l6 6 6-6\"/></svg>',\ndots: '<svg width=\"16\" height=\"16\" viewBox=\"0 0 24 24\" fill=\"currentColor\"><circle cx=\"5\" cy=\"12\" r=\"2\"/><circle cx=\"12\" cy=\"12\" r=\"2\"/><circle cx=\"19\" cy=\"12\" r=\"2\"/></svg>',\nclose: '<svg width=\"16\" height=\"16\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2.6\"><path d=\"M6 6l12 12M18 6L6 18\"/></svg>'\n};\nfunction icon(name, size) {\nconst d = h('span', { style: 'display:inline-flex;line-height:0;color:inherit', 'aria-hidden': 'true' });\nd.innerHTML = ICONS[name] || '';\nif (size) { const s = d.querySelector('svg'); if (s) { s.setAttribute('width', size); s.setAttribute('height', size); } }\nreturn d;\n}\n\nconst LOGO_SVG = '<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 120 120\"><defs><linearGradient id=\"smbg\" x1=\"0\" y1=\"0\" x2=\"1\" y2=\"1\"><stop offset=\"0\" stop-color=\"#6366f1\"/><stop offset=\"1\" stop-color=\"#22d3ee\"/></linearGradient><linearGradient id=\"sms\" x1=\"0\" y1=\"0\" x2=\"1\" y2=\"1\"><stop offset=\"0\" stop-color=\"#4338ca\"/><stop offset=\"1\" stop-color=\"#0e7490\"/></linearGradient><radialGradient id=\"smsh\" cx=\"0.28\" cy=\"0.2\" r=\"0.9\"><stop offset=\"0\" stop-color=\"#fff\" stop-opacity=\"0.22\"/><stop offset=\"0.5\" stop-color=\"#fff\" stop-opacity=\"0\"/></radialGradient></defs><rect x=\"4\" y=\"4\" width=\"112\" height=\"112\" rx=\"30\" fill=\"url(#smbg)\"/><rect x=\"4\" y=\"4\" width=\"112\" height=\"112\" rx=\"30\" fill=\"url(#smsh)\"/><path d=\"M60 25c-20 0-36 12.8-36 28.6 0 9 5.2 17 13.4 22.3-.5 4.8-2.4 8.9-5.9 12.4-.5.5-.2 1.4.5 1.5 7.2.7 13.7-1.7 18.6-5.2 3.3.8 6.8 1.2 9.4 1.2 20 0 36-12.8 36-28.6S80 25 60 25z\" fill=\"#ffffff\"/><path d=\"M71.5 43.5 C 67 39.5, 51.5 39, 48.5 45.5 C 46 51, 51.5 54.5, 60 56 C 68.5 57.5, 74 61.5, 71.5 67 C 68.5 73.5, 53 73, 49 68.5\" fill=\"none\" stroke=\"url(#sms)\" stroke-width=\"9\" stroke-linecap=\"round\"/></svg>';\nfunction logoEl(size) {\nconst d = h('span', { style: 'display:inline-block;line-height:0', role: 'img', 'aria-label': '\u0644\u0648\u06af\u0648\u06cc S-Massenger' });\nd.innerHTML = LOGO_SVG;\nconst sv = d.querySelector('svg');\nif (sv) { sv.setAttribute('width', size); sv.setAttribute('height', size); }\nreturn d;\n}\n\nlet _audioCtx = null;\nfunction beep() {\nif (!S.sound) return;\ntry {\n_audioCtx = _audioCtx || new (window.AudioContext || window.webkitAudioContext)();\nconst o = _audioCtx.createOscillator(), g = _audioCtx.createGain();\no.frequency.value = 660; g.gain.value = 0.07;\no.connect(g); g.connect(_audioCtx.destination);\no.start();\nsetTimeout(() => { o.stop(); o.disconnect(); }, 130);\n} catch (e) {}\n}\n\nasync function notify(title, body) {\nif (!S.notif || document.visibilityState !== 'hidden') return;\ntry {\nif (!('Notification' in window)) return;\nif (Notification.permission === 'granted') new Notification(title, { body, silent: true });\n} catch (e) {}\n}\n\nfunction renderAuth(tab) {\nS.token = '';\nlocalStorage.removeItem('sm_token');\n$app.innerHTML = '';\ntab = tab === 'reg' ? 'reg' : 'log';\n\nconst err = h('div', { class: 'err' });\nconst busy = h('button', { class: 'btn primary', type: 'submit', style: 'width:100%;margin-top:18px' });\n\nconst fU = h('input', { class: 'field', id: 'f-u', autocomplete: 'username', placeholder: '\u0645\u062b\u0644\u0627\u064b ali_2000', dir: 'ltr', style: 'text-align:left' });\nconst fP = h('input', { class: 'field', type: 'password', autocomplete: 'current-password', placeholder: '\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022', dir: 'ltr', style: 'text-align:left' });\nconst fP2 = h('input', { class: 'field', type: 'password', autocomplete: 'new-password', placeholder: '\u062a\u06a9\u0631\u0627\u0631 \u0631\u0645\u0632 \u0639\u0628\u0648\u0631', dir: 'ltr', style: 'text-align:left' });\nconst fN = h('input', { class: 'field', placeholder: '\u0645\u062b\u0644\u0627\u064b \u0639\u0644\u06cc \u0645\u062d\u0645\u062f\u06cc' });\nconst fI = h('input', { class: 'field', placeholder: 'SM-XXXX-XXXX \u06cc\u0627 \u06a9\u062f \u0631\u0627\u0647\u200c\u0627\u0646\u062f\u0627\u0632\u06cc', dir: 'ltr', style: 'text-align:left' });\n\nconst form = h('form', {\nonsubmit: async (ev) => {\nev.preventDefault();\nerr.textContent = '';\nbusy.disabled = true;\nbusy.textContent = tab === 'log' ? '\u062f\u0631 \u062d\u0627\u0644 \u0648\u0631\u0648\u062f\u2026' : '\u062f\u0631 \u062d\u0627\u0644 \u0633\u0627\u062e\u062a \u06a9\u0644\u06cc\u062f\u0647\u0627 \u0648 \u062b\u0628\u062a\u200c\u0646\u0627\u0645\u2026';\ntry {\nif (tab === 'log') {\nconst u = fU.value.trim().toLowerCase();\nconst pw = fP.value;\nif (!u || !pw) throw new Error('\u0646\u0627\u0645 \u06a9\u0627\u0631\u0628\u0631\u06cc \u0648 \u0631\u0645\u0632 \u0631\u0627 \u0648\u0627\u0631\u062f \u06a9\u0646\u06cc\u062f');\nconst ah = await Crypto.authHash(u, pw);\nconst r = await api('/api/login', { method: 'POST', body: { u, ah } });\nS.token = r.token; localStorage.setItem('sm_token', r.token);\nS.me = r.me; S.cfg = r.cfg || S.cfg; S.announce = r.announce || null;\nconst bits = await Crypto.wrapBits(u, pw); // \u06cc\u06a9\u200c\u0628\u0627\u0631 \u0645\u0634\u062a\u0642\u200c\u0633\u0627\u0632\u06cc\u060c \u0645\u0634\u062a\u0631\u06a9 \u0628\u06cc\u0646 \u0631\u0645\u0632\u06af\u0634\u0627\u06cc\u06cc \u0648 \u0630\u062e\u06cc\u0631\u0647\nconst privJwk = await Crypto.loadPrivate(u, { bits: b64e(bits) });\nif (!privJwk) { toast('\u0647\u0634\u062f\u0627\u0631: \u06a9\u0644\u06cc\u062f \u062e\u0635\u0648\u0635\u06cc \u0627\u06cc\u0646 \u062d\u0633\u0627\u0628 \u062f\u0631 \u0627\u06cc\u0646 \u0645\u0631\u0648\u0631\u06af\u0631 \u0646\u06cc\u0633\u062a\u061b \u067e\u06cc\u0627\u0645\u200c\u0647\u0627\u06cc \u0642\u062f\u06cc\u0645\u06cc \u0631\u0645\u0632\u06af\u0634\u0627\u06cc\u06cc \u0646\u0645\u06cc\u200c\u0634\u0648\u0646\u062f', 'err'); S.priv = null; S.privJwk = null; }\nelse { S.priv = await Crypto.importPriv(privJwk); S.privJwk = privJwk; S.privBits = b64e(bits); sessionStorage.setItem('sm_wk_' + u, S.privBits); }\ntoast('\u062e\u0648\u0634 \u0622\u0645\u062f\u06cc\u062f\u060c ' + r.me.dn + '!', 'ok');\nrenderMain();\n} else {\nconst u = fU.value.trim().toLowerCase();\nconst dn = fN.value.trim();\nconst pw = fP.value;\nconst pw2 = fP2.value;\nconst inv = fI.value.trim();\nif (!/^[a-z0-9_]{3,20}$/.test(u)) throw new Error('\u0646\u0627\u0645 \u06a9\u0627\u0631\u0628\u0631\u06cc: \u06f3 \u062a\u0627 \u06f2\u06f0 \u06a9\u0627\u0631\u0627\u06a9\u062a\u0631 \u0627\u0646\u06af\u0644\u06cc\u0633\u06cc \u06a9\u0648\u0686\u06a9\u060c \u0639\u062f\u062f \u06cc\u0627 _');\nif (!dn || dn.length > 30) throw new Error('\u0646\u0627\u0645 \u0646\u0645\u0627\u06cc\u0634\u06cc \u0631\u0627 \u0628\u06cc\u0646 \u06f1 \u062a\u0627 \u06f3\u06f0 \u06a9\u0627\u0631\u0627\u06a9\u062a\u0631 \u0648\u0627\u0631\u062f \u06a9\u0646\u06cc\u062f');\nif (pw.length < 8) throw new Error('\u0631\u0645\u0632 \u0639\u0628\u0648\u0631 \u0628\u0627\u06cc\u062f \u062d\u062f\u0627\u0642\u0644 \u06f8 \u06a9\u0627\u0631\u0627\u06a9\u062a\u0631 \u0628\u0627\u0634\u062f');\nif (pw !== pw2) throw new Error('\u062a\u06a9\u0631\u0627\u0631 \u0631\u0645\u0632 \u0639\u0628\u0648\u0631 \u0645\u0637\u0627\u0628\u0642\u062a \u0646\u062f\u0627\u0631\u062f');\nif (!inv) throw new Error('\u06a9\u062f \u062f\u0639\u0648\u062a \u0627\u0644\u0632\u0627\u0645\u06cc \u0627\u0633\u062a');\nbusy.textContent = '\u062a\u0648\u0644\u06cc\u062f \u06a9\u0644\u06cc\u062f\u0647\u0627\u06cc \u0631\u0645\u0632\u0646\u06af\u0627\u0631\u06cc\u2026';\nconst { pub, priv } = await Crypto.genPair();\nconst ah = await Crypto.authHash(u, pw);\nbusy.textContent = '\u062b\u0628\u062a\u200c\u0646\u0627\u0645\u2026';\nconst r = await api('/api/register', { method: 'POST', body: { u, dn, ah, pk: pub, invite: inv } });\nconst bits = await Crypto.wrapBits(u, pw);\nawait Crypto.savePrivate(u, pw, priv, bits);\nS.privBits = b64e(bits);\nS.token = r.token; localStorage.setItem('sm_token', r.token);\nS.me = r.me; S.cfg = r.cfg || S.cfg; S.announce = r.announce || null;\nS.priv = await Crypto.importPriv(priv); S.privJwk = priv;\ntoast('\u062d\u0633\u0627\u0628 \u0634\u0645\u0627 \u0633\u0627\u062e\u062a\u0647 \u0634\u062f\u061b \u062e\u0648\u0634 \u0622\u0645\u062f\u06cc\u062f!', 'ok');\nrenderMain();\n}\n} catch (e) {\nerr.textContent = e.message || '\u062e\u0637\u0627\u06cc \u0646\u0627\u0645\u0634\u062e\u0635';\nbusy.disabled = false;\nbusy.textContent = tab === 'log' ? '\u0648\u0631\u0648\u062f' : '\u0633\u0627\u062e\u062a \u062d\u0633\u0627\u0628';\n}\n}\n});\n\nfunction buildForm() {\nform.innerHTML = '';\nif (tab === 'log') {\nform.append(h('label', { class: 'lbl', text: '\u0646\u0627\u0645 \u06a9\u0627\u0631\u0628\u0631\u06cc' }), fU,\nh('label', { class: 'lbl', text: '\u0631\u0645\u0632 \u0639\u0628\u0648\u0631' }), fP);\n} else {\nform.append(h('label', { class: 'lbl', text: '\u06a9\u062f \u062f\u0639\u0648\u062a (\u0627\u0644\u0632\u0627\u0645\u06cc)' }), fI,\nh('label', { class: 'lbl', text: '\u0646\u0627\u0645 \u06a9\u0627\u0631\u0628\u0631\u06cc' }), fU,\nh('label', { class: 'lbl', text: '\u0646\u0627\u0645 \u0646\u0645\u0627\u06cc\u0634\u06cc' }), fN,\nh('label', { class: 'lbl', text: '\u0631\u0645\u0632 \u0639\u0628\u0648\u0631 (\u062d\u062f\u0627\u0642\u0644 \u06f8 \u06a9\u0627\u0631\u0627\u06a9\u062a\u0631)' }), fP,\nh('label', { class: 'lbl', text: '\u062a\u06a9\u0631\u0627\u0631 \u0631\u0645\u0632 \u0639\u0628\u0648\u0631' }), fP2,\nh('div', { class: 'hint', style: 'margin-top:8px',\ntext: '\u06a9\u0644\u06cc\u062f\u0647\u0627\u06cc \u0631\u0645\u0632\u0646\u06af\u0627\u0631\u06cc \u0641\u0642\u0637 \u062f\u0631 \u0645\u0631\u0648\u0631\u06af\u0631 \u0634\u0645\u0627 \u0633\u0627\u062e\u062a\u0647 \u0645\u06cc\u200c\u0634\u0648\u0646\u062f \u0648 \u0631\u0645\u0632 \u0639\u0628\u0648\u0631 \u0647\u0631\u06af\u0632 \u0628\u0647 \u0633\u0631\u0648\u0631 \u0627\u0631\u0633\u0627\u0644 \u0646\u0645\u06cc\u200c\u0634\u0648\u062f.' }));\n}\nform.append(err, busy);\nbusy.textContent = tab === 'log' ? '\u0648\u0631\u0648\u062f' : '\u0633\u0627\u062e\u062a \u062d\u0633\u0627\u0628';\nbusy.disabled = false;\n}\n\nconst tLog = h('button', { type: 'button', text: '\u0648\u0631\u0648\u062f', onclick: () => { tab = 'log'; syncTabs(); buildForm(); } });\nconst tReg = h('button', { type: 'button', text: '\u062b\u0628\u062a\u200c\u0646\u0627\u0645', onclick: () => { tab = 'reg'; syncTabs(); buildForm(); } });\nfunction syncTabs() { tLog.classList.toggle('on', tab === 'log'); tReg.classList.toggle('on', tab === 'reg'); }\n\n$app.append(h('div', { class: 'auth-wrap' }, h('div', { class: 'glass auth-card' },\nh('div', { class: 'auth-logo' },\nlogoEl(62),\nh('h1', { text: S.cfg.serverName || 'S-Massenger' }),\nh('div', { class: 'ver-pill', text: 'v1.1 \u2022 E2E' })),\nh('div', { class: 'tabs' }, tLog, tReg),\nform,\nh('div', { class: 'auth-foot' },\nh('div', {}, '\u062a\u0648\u0633\u0639\u0647\u200c\u062f\u0647\u0646\u062f\u0647: ', h('b', { text: 'SeyedZellollahi' })),\nh('div', { text: '\u0631\u0645\u0632\u0646\u06af\u0627\u0631\u06cc ECDH P-256 + AES-256-GCM \u2014 \u06a9\u0644\u06cc\u062f\u0647\u0627 \u0641\u0642\u0637 \u0646\u0632\u062f \u0634\u0645\u0627\u0633\u062a' }))\n)));\nsyncTabs(); buildForm();\nif (tab === 'log') fU.focus(); else fI.focus();\n}\nconst UI = {}; // \u0645\u0631\u0627\u062c\u0639 DOM\nlet lastDayKey = null;\nconst dayKey = (ts) => { const d = new Date(ts); return d.getFullYear() + '-' + d.getMonth() + '-' + d.getDate(); };\nconst REACT_EMOJIS = ['\ud83d\udc4d', '\u2764\ufe0f', '\ud83d\ude02', '\ud83d\ude2e', '\ud83d\ude22', '\ud83c\udf89', '\ud83d\udd25', '\ud83c\udf39'];\nconst MAX_MSGS_IN_MEM = 300;\n\nfunction chatStore(cid) {\nif (!S.openChats.has(cid)) S.openChats.set(cid, { msgs: [], cursor: 0, oldest: 0, hasMore: false, reacts: {} });\nreturn S.openChats.get(cid);\n}\n\nfunction chatCacheKey(cid) { return 'sm_ch_' + cid; }\nfunction saveChatCache(cid, store) {\ntry {\nif (!store || !store.msgs.length || !store.cursor) return;\nlet msgs = store.msgs.slice(-24);\nconst pack = () => JSON.stringify({ msgs, cursor: store.cursor, oldest: msgs[0].ts, hasMore: store.hasMore || msgs.length < store.msgs.length });\nlet body = pack();\nwhile (body.length > 24000 && msgs.length > 6) { msgs = msgs.slice(Math.ceil(msgs.length / 3)); body = pack(); }\nif (body.length > 24000) return; // \u06af\u0641\u062a\u06af\u0648\u06cc \u062e\u06cc\u0644\u06cc \u0633\u0646\u06af\u06cc\u0646 \u2014 \u0628\u062f\u0648\u0646 \u06a9\u0634\nsessionStorage.setItem(chatCacheKey(cid), body);\n} catch (e) {}\n}\nfunction loadChatCache(cid) {\ntry {\nconst raw = sessionStorage.getItem(chatCacheKey(cid));\nif (!raw) return null;\nconst v = JSON.parse(raw);\nif (!v || !Array.isArray(v.msgs) || !v.msgs.length) return null;\nreturn { msgs: v.msgs, cursor: Number(v.cursor) || v.msgs[v.msgs.length - 1].ts, oldest: Number(v.oldest) || v.msgs[0].ts, hasMore: v.hasMore !== false, reacts: {} };\n} catch (e) { return null; }\n}\nfunction dropChatCache(cid) { try { sessionStorage.removeItem(chatCacheKey(cid)); } catch (e) {} }\nlet _cacheTimer = null;\nfunction queueChatCacheSave() {\nclearTimeout(_cacheTimer);\n_cacheTimer = setTimeout(() => { const a = S.active; if (a) saveChatCache(a.cid, chatStore(a.cid)); }, 900);\n}\n\nfunction restoreActiveChat() {\nconst a = S.active;\nif (!a || !UI.chatpaneEl) return;\nUI.chatpaneEl.classList.add('open');\nif (UI.emptyEl) UI.emptyEl.style.display = 'none';\nrenderChatShell();\nconst store = chatStore(a.cid);\nif (store.msgs.length) { renderAllMsgs(store.msgs); renderTyping(); }\nelse loadHistory().catch(() => {});\n}\n\nasync function openChat(kind, id, title) {\ntry {\nconst a = { kind, title: title || id };\nif (kind === 'dm') { a.partner = id; a.cid = 'dm:' + [S.me.u, id].sort().join('|'); a.dn = S.dnCache.get(id) || title || id; }\nelse { a.id = id; a.cid = id; }\nS.active = a;\nS.reply = null;\npollQuiet = 0; // \u0641\u0639\u0627\u0644\u06cc\u062a \u06a9\u0627\u0631\u0628\u0631 \u2192 \u067e\u0648\u0644\u06cc\u0646\u06af \u0641\u0648\u0631\u06cc \u0648 \u0686\u0627\u0628\u06a9\nif (UI.composerEl) renderReplyStrip();\nUI.chatpaneEl.classList.add('open');\nUI.emptyEl.style.display = 'none';\nrenderChatShell();\nif (!chatStore(a.cid).msgs.length) {\nUI.msgs.append(skeletonMsgs(3, false), skeletonMsgs(3, true), skeletonMsgs(2, false)); // \u0627\u0633\u06a9\u0644\u062a \u0632\u06cc\u0628\u0627 \u062a\u0627 \u0631\u0633\u06cc\u062f\u0646 \u067e\u06cc\u0627\u0645\u200c\u0647\u0627\n}\nif (kind === 'grp') {\ntry { await loadGroupInfo(a.id); } catch (e) { toast(e.message, 'err'); }\nconst g = S.grpInfo.get(a.id);\nif (g) { a.title = g.name; renderChatShell(); }\n}\nawait loadHistory();\nmarkRead();\nrequestSeen();\n} catch (e) { toast(e.message || '\u062e\u0637\u0627 \u062f\u0631 \u0628\u0627\u0632 \u06a9\u0631\u062f\u0646 \u06af\u0641\u062a\u06af\u0648', 'err'); }\n}\n\nfunction closeChat() {\nS.active = null;\nUI.chatpaneEl.classList.remove('open');\nUI.emptyEl.style.display = 'flex';\nrenderSideList();\n}\n\nfunction renderChatShell() {\nconst a = S.active;\nif (!a) return;\nUI.chatHead.innerHTML = '';\nUI.msgs.innerHTML = '';\nlastDayKey = null;\nconst sub = a.kind === 'dm'\n? h('span', { class: 'chat-sub', id: 'chat-sub', text: fmtSeen(S.seenMap.get(a.partner) || 0) })\n: h('span', { class: 'chat-sub', text: '\u06af\u0631\u0648\u0647 \u2014 ' + ((S.grpInfo.get(a.id) || { members: [] }).members.length) + ' \u0639\u0636\u0648 \u2022 \u0631\u0645\u0632\u0646\u06af\u0627\u0631\u06cc \u06af\u0631\u0648\u0647\u06cc' });\nUI.chatHead.append(...[\nh('button', { class: 'btn icon backbtn', onclick: closeChat, 'aria-label': '\u0628\u0627\u0632\u06af\u0634\u062a' }, icon('back')),\navatar(a.kind === 'dm' ? a.dn : a.title, 40, a.kind === 'dm' ? a.partner : 'g' + a.id),\nh('div', { class: 'who' }, h('b', { text: a.kind === 'dm' ? a.dn : a.title }), sub),\nh('button', { class: 'btn icon ghost', title: '\u062c\u0633\u062a\u062c\u0648 \u062f\u0631 \u06af\u0641\u062a\u06af\u0648', 'aria-label': '\u062c\u0633\u062a\u062c\u0648 \u062f\u0631 \u06af\u0641\u062a\u06af\u0648', onclick: toggleChatSearch }, icon('search')),\na.kind === 'grp'\n? h('button', { class: 'btn icon ghost', title: '\u0627\u0637\u0644\u0627\u0639\u0627\u062a \u06af\u0631\u0648\u0647', 'aria-label': '\u0627\u0637\u0644\u0627\u0639\u0627\u062a \u06af\u0631\u0648\u0647', onclick: () => groupInfoModal(a.id) }, icon('info'))\n: h('button', { class: 'btn icon ghost', title: '\u0645\u0634\u062e\u0635\u0627\u062a \u06a9\u0627\u0631\u0628\u0631', 'aria-label': '\u0645\u0634\u062e\u0635\u0627\u062a \u06a9\u0627\u0631\u0628\u0631', onclick: () => profileModal(a.partner) }, icon('info')),\nh('div', { class: 'lockbadge', title: '\u0627\u06cc\u0646 \u06af\u0641\u062a\u06af\u0648 \u0633\u0631\u062a\u0627\u0633\u0631\u06cc \u0631\u0645\u0632\u0646\u06af\u0627\u0631\u06cc \u0634\u062f\u0647 \u0627\u0633\u062a' }, icon('lock'), h('span', { text: 'E2E' }))\n].filter(Boolean));\n}\n\nfunction toggleChatSearch() {\nlet box = document.getElementById('chat-search');\nif (box) { box.remove(); filterMsgs(''); return; }\nconst inp = h('input', { class: 'field', placeholder: '\u062c\u0633\u062a\u062c\u0648 \u062f\u0631 \u067e\u06cc\u0627\u0645\u200c\u0647\u0627\u06cc \u0628\u0627\u0631\u06af\u0630\u0627\u0631\u06cc\u200c\u0634\u062f\u0647\u2026', oninput: (e) => filterMsgs(e.target.value) });\nbox = h('div', { id: 'chat-search', class: 'chat-search-bar' }, inp);\nUI.chatpaneEl.insertBefore(box, UI.msgs);\ninp.focus();\n}\nfunction filterMsgs(q) {\nq = (q || '').trim().toLowerCase();\nfor (const row of UI.msgs.querySelectorAll('.row-msg')) {\nconst txt = (row.dataset.txt || '').toLowerCase();\nrow.style.display = (!q || txt.includes(q)) ? '' : 'none';\n}\n}\n\nlet _chatsSig = '';\nasync function refreshChats(render) {\nconst r = await api('/api/chats');\nS.chats = { dms: r.dms || [], grps: r.grps || [] };\nconst sig = S.chats.dms.map(c => c.u + ':' + c.last + ':' + (c.typing ? 't' : '') + ':' + (c.read >= 0 && c.last > c.read ? 'u' : '')).join(',')\n+ '|' + S.chats.grps.map(c => c.id + ':' + c.last + ':' + (c.typing ? 't' : '') + ':' + (c.read >= 0 && c.last > c.read ? 'u' : '')).join(',');\nconst changed = sig !== _chatsSig;\n_chatsSig = sig;\nfor (const c of S.chats.dms) if (c.u && !S.dnCache.has(c.u)) fetchProfileDn(c.u);\nfor (const g of S.chats.grps) if (g.name) S.dnCache.set('g' + g.id, g.name);\nupdateTitleCount();\nrenderTyping(); // \u0646\u0634\u0627\u0646 \u00ab\u062f\u0631 \u062d\u0627\u0644 \u0646\u0648\u0634\u062a\u0646\u00bb \u062f\u0631 \u06af\u0641\u062a\u06af\u0648\u06cc \u0628\u0627\u0632 \u0647\u0645 \u0632\u0646\u062f\u0647 \u0628\u0647\u200c\u0631\u0648\u0632 \u0645\u06cc\u200c\u0634\u0648\u062f\nif (render !== false && (changed || !UI.sideList || !UI.sideList.children.length)) renderSideList();\nreturn changed;\n}\nasync function fetchProfileDn(u) {\ntry {\nconst r = await api('/api/user?u=' + encodeURIComponent(u));\nS.dnCache.set(u, r.user.dn);\nS.seenMap.set(u, r.user.lastSeen || 0);\npersistDn();\nrenderSideList();\n} catch (e) { S.dnCache.set(u, u); }\n}\nasync function refreshPresence() {\nconst partners = [...new Set(S.chats.dms.slice(0, 12).map(c => c.u))];\nif (!partners.length) return;\ntry {\nconst r = await api('/api/presence', { method: 'POST', body: { us: partners } });\nfor (const [u, ts] of Object.entries(r.seen || {})) S.seenMap.set(u, ts || 0);\nrenderSideList();\nconst a = S.active;\nif (a && a.kind === 'dm') {\nconst sub = document.getElementById('chat-sub');\nif (sub) sub.textContent = fmtSeen(S.seenMap.get(a.partner) || 0);\nconst av = document.querySelector('.chat-head .avatar');\nif (av) av.classList.toggle('online', (Date.now() - (S.seenMap.get(a.partner) || 0)) < 180000);\n}\n} catch (e) {}\n}\nasync function requestSeen() {\ntry { await api('/api/seen', { method: 'POST', body: {} }); } catch (e) {}\n}\n\nfunction renderSideList() {\nconst box = UI.sideList;\nif (!box) return;\nconst q = (UI.sideSearch && UI.sideSearch.value || '').trim().toLowerCase();\nbox.innerHTML = '';\nconst mkItem = (title, sub, aid, last, unread, onclick, isOn, typing) => {\nconst item = h('div', { class: 'chat-item' + (isOn ? ' on' : ''), onclick, role: 'button', tabindex: '0' },\navatar(title, 42, aid),\nh('div', { class: 'meta' }, h('b', { text: title }), h('span', { class: typing ? 'typing' : '', text: typing ? '\u270d \u062f\u0631 \u062d\u0627\u0644 \u0646\u0648\u0634\u062a\u0646\u2026' : sub })),\nh('div', { class: 'sub' },\nlast ? h('span', { class: 'time', text: fmtRel(last) }) : null,\nunread ? h('span', { class: 'dot-unread', title: '\u067e\u06cc\u0627\u0645 \u062e\u0648\u0627\u0646\u062f\u0647\u200c\u0646\u0634\u062f\u0647' }) : null));\nreturn item;\n};\nlet shown = 0;\nconst dms = S.chats.dms.filter(c => !q || ((S.dnCache.get(c.u) || c.u) + ' ' + c.u).toLowerCase().includes(q));\nconst grps = S.chats.grps.filter(c => !q || ((S.dnCache.get('g' + c.id) || c.name || '') + '').toLowerCase().includes(q));\nif (dms.length) {\nbox.append(h('div', { class: 'sec-title', text: '\u06af\u0641\u062a\u06af\u0648\u0647\u0627\u06cc \u062e\u0635\u0648\u0635\u06cc' }));\nfor (const c of dms) {\nconst dn = S.dnCache.get(c.u) || c.u;\nbox.append(mkItem(dn, '@' + c.u, c.u, c.last, c.read >= 0 && c.last > c.read, () => openChat('dm', c.u, dn), S.active && S.active.kind === 'dm' && S.active.partner === c.u, c.typing));\nshown++;\n}\n}\nif (grps.length) {\nbox.append(h('div', { class: 'sec-title', text: '\u06af\u0631\u0648\u0647\u200c\u0647\u0627' }));\nfor (const c of grps) {\nconst nm = c.name || S.dnCache.get('g' + c.id) || c.cid;\nconst gInfo = S.grpInfo.get(c.id);\nbox.append(mkItem(nm, gInfo ? gInfo.members.length + ' \u0639\u0636\u0648' : '\u06af\u0631\u0648\u0647', 'g' + c.id, c.last, c.read >= 0 && c.last > c.read, () => openChat('grp', c.id, nm), S.active && S.active.kind === 'grp' && S.active.id === c.id, c.typing));\nshown++;\n}\n}\nif (!shown && !q) {\nbox.append(h('div', { class: 'hint', style: 'text-align:center;padding:26px 10px;white-space:pre-line',\ntext: '\u0647\u0646\u0648\u0632 \u06af\u0641\u062a\u06af\u0648\u06cc\u06cc \u0646\u062f\u0627\u0631\u06cc\u062f.\\n\u0628\u0627 \u062f\u06a9\u0645\u0647 \u00ab\u06af\u0641\u062a\u06af\u0648\u06cc \u062c\u062f\u06cc\u062f\u00bb \u0634\u0631\u0648\u0639 \u06a9\u0646\u06cc\u062f!' }));\n}\nif (q) {\nclearTimeout(UI._searchTimer);\nUI._searchTimer = setTimeout(async () => {\ntry {\nconst r = await api('/api/users?q=' + encodeURIComponent(q));\nif (r.users && r.users.length) {\nbox.append(h('div', { class: 'sec-title', text: '\u06a9\u0627\u0631\u0628\u0631\u0627\u0646 \u06cc\u0627\u0641\u062a\u0647\u200c\u0634\u062f\u0647' }));\nfor (const u of r.users) {\nS.dnCache.set(u.u, u.dn);\nbox.append(mkItem(u.dn, '@' + u.u, u.u, 0, false, () => openChat('dm', u.u, u.dn), false));\n}\n}\n} catch (e) {}\n}, 250);\n}\n}\n\nasync function decMsg(m) {\ntry {\nif (m.k === 'dm') {\nconst key = await getDmKey(m.f === S.me.u ? m.t : m.f);\nif (!key) return null;\nreturn m.mk === 'img' ? { type: 'img', bytes: await Crypto.decBytes(key, m.ct) } : { type: 'txt', text: await Crypto.decText(key, m.iv, m.ct) };\n}\nif (m.k === 'grp') {\nconst key = await getGrpKey(m.cid);\nif (!key) return null;\nreturn m.mk === 'img' ? { type: 'img', bytes: await Crypto.decBytes(key, m.ct) } : { type: 'txt', text: await Crypto.decText(key, m.iv, m.ct) };\n}\n} catch (e) {}\nreturn null;\n}\n\nfunction findMsg(id) { const a = S.active; return a ? chatStore(a.cid).msgs.find(m => m.id === id) : null; }\n\nfunction buildBubble(m) {\nconst mine = m.f === S.me.u;\nconst row = h('div', { class: 'row-msg ' + (mine ? 'mine' : 'theirs') });\nrow.dataset.mid = m.id;\nconst sname = m.k === 'grp' ? dnOf(m.f) : S.me.u === m.f ? S.me.dn : dnOf(m.f);\nrow.append(avatar(sname, 30, m.f));\nconst bub = h('div', { class: 'bub' });\nif (m.k === 'grp' && !mine) bub.append(h('div', { style: 'font-size:11px;font-weight:800;margin-bottom:3px;color:var(--acc2)', text: dnOf(m.f) }));\nif (m.rt) {\nconst rm = findMsg(m.rt);\nbub.append(h('div', { class: 'reply-quote', text: rm ? (rm.mk === 'img' ? '\ud83d\uddbc \u067e\u0627\u0633\u062e \u0628\u0647 \u062a\u0635\u0648\u06cc\u0631' : '\u067e\u0627\u0633\u062e \u0628\u0647: ' + String(rm._txt || '').slice(0, 60)) : '\u067e\u0627\u0633\u062e \u0628\u0647 \u067e\u06cc\u0627\u0645' }));\n}\nrow.append(bub);\nreturn { row, bub };\n}\n\nfunction msgMenu(m) {\nconst mine = m.f === S.me.u;\nmodal('\u0639\u0645\u0644\u06cc\u0627\u062a \u067e\u06cc\u0627\u0645', (mm, close) => {\nconst txt = m._txt || (m.mk === 'img' ? '\ud83d\uddbc \u062a\u0635\u0648\u06cc\u0631' : '');\nconst mkRow = (label, ic, fn, cls) => h('div', { class: 'mrow ' + (cls || ''), onclick: () => { close(); fn(); } },\nicon(ic), h('div', { style: 'flex:1', text: label }));\nmm.append(\nmkRow('\u067e\u0627\u0633\u062e \u0628\u0647 \u0627\u06cc\u0646 \u067e\u06cc\u0627\u0645', 'reply', () => { setReply(m); }),\nmkRow('\u0648\u0627\u06a9\u0646\u0634 \ud83d\udc4d', 'smile', async () => { await toggleReact(m, '\ud83d\udc4d'); }),\nmkRow('\u0648\u0627\u06a9\u0646\u0634 \u2764\ufe0f', 'smile', async () => { await toggleReact(m, '\u2764\ufe0f'); }),\ntxt && m.mk !== 'img' ? mkRow('\u06a9\u067e\u06cc \u0645\u062a\u0646', 'copy', async () => { try { await navigator.clipboard.writeText(txt); toast('\u06a9\u067e\u06cc \u0634\u062f', 'ok'); } catch (e) { toast('\u06a9\u067e\u06cc \u0646\u0634\u062f', 'err'); } }) : null,\n(mine || S.me.admin) && m.mk !== 'img' ? mkRow('\u062d\u0630\u0641 \u067e\u06cc\u0627\u0645' + (mine ? '' : ' (\u0645\u062f\u06cc\u0631)'), 'trash', async () => {\nif (!confirm('\u0627\u06cc\u0646 \u067e\u06cc\u0627\u0645 \u062d\u0630\u0641 \u0634\u0648\u062f\u061f')) return;\ntry { await api('/api/msg/delete', { method: 'POST', body: { cid: S.active.cid, id: m.id } }); await removeMsgLocal(m.id); toast('\u067e\u06cc\u0627\u0645 \u062d\u0630\u0641 \u0634\u062f', 'ok'); } catch (e) { toast(e.message, 'err'); }\n}, 'danger-row') : null,\n(mine || S.me.admin) && m.mk === 'img' ? mkRow('\u062d\u0630\u0641 \u067e\u06cc\u0627\u0645', 'trash', async () => {\nif (!confirm('\u0627\u06cc\u0646 \u067e\u06cc\u0627\u0645 \u062d\u0630\u0641 \u0634\u0648\u062f\u061f')) return;\ntry { await api('/api/msg/delete', { method: 'POST', body: { cid: S.active.cid, id: m.id } }); await removeMsgLocal(m.id); toast('\u067e\u06cc\u0627\u0645 \u062d\u0630\u0641 \u0634\u062f', 'ok'); } catch (e) { toast(e.message, 'err'); }\n}, 'danger-row') : null\n);\n});\n}\n\nasync function toggleReact(m, emoji) {\ntry {\nconst r = await api('/api/react', { method: 'POST', body: { cid: S.active.cid, id: m.id, emoji } });\nconst store = chatStore(S.active.cid);\nstore.reacts[m.id] = r.reacts || {};\nrenderReacts(m);\n} catch (e) { toast(e.message, 'err'); }\n}\n\nfunction renderReacts(m) {\nconst store = chatStore(S.active.cid);\nconst reacts = store.reacts[m.id] || {};\nconst row = UI.msgs.querySelector('[data-mid=\"' + m.id + '\"]');\nif (!row) return;\nlet holder = row.querySelector('.reacts');\nconst entries = Object.entries(reacts).filter(([, users]) => users && users.length);\nif (!entries.length) { if (holder) holder.remove(); return; } // \u067e\u0627\u06a9\u200c\u0633\u0627\u0632\u06cc \u062a\u0645\u06cc\u0632\nif (!holder) { holder = h('div', { class: 'reacts' }); row.querySelector('.bub').after(holder); }\nholder.innerHTML = '';\nfor (const [e, users] of entries) {\nholder.append(h('button', { class: 'react-chip' + (users.includes(S.me.u) ? ' mine' : ''), title: users.map(u => dnOf(u)).join('\u060c '),\nonclick: () => toggleReact(m, e) }, e + ' ' + users.length));\n}\n}\n\nasync function removeMsgLocal(id) {\nconst a = S.active;\nconst store = chatStore(a.cid);\nstore.msgs = store.msgs.filter(x => x.id !== id);\ndelete store.reacts[id];\nconst row = UI.msgs.querySelector('[data-mid=\"' + id + '\"]');\nif (row) row.remove();\n}\n\nasync function makeRow(m) {\nconst mine = m.f === S.me.u;\nconst dk = dayKey(m.ts);\nconst frag = document.createDocumentFragment();\nif (dk !== lastDayKey) { lastDayKey = dk; frag.append(h('div', { class: 'date-sep', text: fmtDay(m.ts) })); }\nconst { row, bub } = buildBubble(m);\nconst dec = await decMsg(m);\nif (!dec) {\nrow.classList.add('encrypted');\nbub.append(h('span', { text: '\ud83d\udd12 \u067e\u06cc\u0627\u0645 \u0631\u0645\u0632\u0646\u06af\u0627\u0631\u06cc\u200c\u0634\u062f\u0647 \u2014 \u06a9\u0644\u06cc\u062f \u0622\u0646 \u0646\u0632\u062f \u0634\u0645\u0627 \u0646\u06cc\u0633\u062a' }));\n} else if (dec.type === 'img') {\nrow.dataset.txt = '[\u062a\u0635\u0648\u06cc\u0631]';\nconst url = await bytesToUrl(m.id, dec.bytes);\nconst img = h('img', { class: 'imgmsg', src: url, alt: '\u062a\u0635\u0648\u06cc\u0631 \u0631\u0645\u0632\u0646\u06af\u0627\u0631\u06cc\u200c\u0634\u062f\u0647', onclick: () => lightbox(url) });\nbub.append(img);\n} else {\nconst txt = dec.text === null || dec.text === undefined ? null : dec.text;\nif (txt === null) {\nrow.classList.add('encrypted');\nbub.append(h('span', { text: '\ud83d\udd12 \u067e\u06cc\u0627\u0645 \u0631\u0645\u0632\u0646\u06af\u0627\u0631\u06cc\u200c\u0634\u062f\u0647 \u2014 \u06a9\u0644\u06cc\u062f \u0622\u0646 \u0646\u0632\u062f \u0634\u0645\u0627 \u0646\u06cc\u0633\u062a' }));\n} else {\nrow.dataset.txt = txt;\nm._txt = txt;\nbub.append(h('span', { text: txt }));\n}\n}\nbub.append(h('span', { class: 't' }, fmtTime(m.ts), mine ? h('span', { class: 'tick', text: ' \u2713' }) : null));\nconst menuBtn = h('button', { class: 'msg-menu', title: '\u0639\u0645\u0644\u06cc\u0627\u062a', 'aria-label': '\u0639\u0645\u0644\u06cc\u0627\u062a \u067e\u06cc\u0627\u0645', onclick: (e) => { e.stopPropagation(); msgMenu(m); } }, icon('dots'));\nbub.append(menuBtn);\nfrag.append(row);\nreturn frag;\n}\n\nasync function appendMsg(m, opts) {\nopts = opts || {};\nconst box = UI.msgs;\nconst a = S.active;\nif (!box || !a) return;\nif (box.querySelector('[data-mid=\"' + m.id + '\"]')) return;\nif (!chatStore(a.cid).msgs.some(x => x.id === m.id)) chatStore(a.cid).msgs.push(m);\nconst mine = m.f === S.me.u;\nconst frag = await makeRow(m);\nconst stick = box.scrollHeight - box.scrollTop - box.clientHeight < 160;\nbox.append(frag);\nrenderReacts(m);\nif (opts.scroll || stick) box.scrollTop = box.scrollHeight;\nelse if (!mine && opts.incoming) showNewChip();\nqueueChatCacheSave(); // \u06a9\u0634 \u06af\u0641\u062a\u06af\u0648 \u0628\u0647\u200c\u0631\u0648\u0632 \u0645\u06cc\u200c\u0634\u0648\u062f (\u0628\u0627 \u062a\u0627\u062e\u06cc\u0631 \u0636\u062f\u0644\u0631\u0632\u0634)\nreturn frag;\n}\n\nconst _urlCache = S.imgUrls;\nasync function bytesToUrl(id, bytes) {\nif (_urlCache.has(id)) return _urlCache.get(id);\nconst url = URL.createObjectURL(new Blob([bytes], { type: 'image/webp' }));\n_urlCache.set(id, url);\nif (_urlCache.size > 40) {\nfor (const [k, u] of _urlCache) {\nif (_urlCache.size <= 25) break;\nif (document.querySelector('img[src=\"' + u + '\"]')) continue; // \u062f\u0631 \u062d\u0627\u0644 \u0646\u0645\u0627\u06cc\u0634 \u0627\u0633\u062a\nURL.revokeObjectURL(u);\n_urlCache.delete(k);\n}\n}\nreturn url;\n}\n\nfunction lightbox(url) {\nmodal('\u062a\u0635\u0648\u06cc\u0631 \u0631\u0645\u0632\u0646\u06af\u0627\u0631\u06cc\u200c\u0634\u062f\u0647', (m, close) => {\nm.append(h('div', { style: 'text-align:center' }, h('img', { src: url, style: 'max-width:100%;max-height:70vh;border-radius:12px', alt: '\u062a\u0635\u0648\u06cc\u0631' })));\nm.append(h('div', { class: 'modal-actions' }, h('button', { class: 'btn', text: '\u0628\u0633\u062a\u0646', onclick: close })));\n});\n}\n\nfunction renderAllMsgs(msgs) {\nconst box = UI.msgs;\nbox.innerHTML = '';\nlastDayKey = null;\nconst a = S.active;\nbox.append(h('div', { class: 'sysmsg', text: a.kind === 'dm' ? '\u0627\u06cc\u0646 \u06af\u0641\u062a\u06af\u0648 \u0628\u0627 ECDH P-256 \u0628\u06cc\u0646 \u0634\u0645\u0627 \u0648 @' + a.partner + ' \u0631\u0645\u0632\u0646\u06af\u0627\u0631\u06cc \u0645\u06cc\u200c\u0634\u0648\u062f' : '\u0627\u06cc\u0646 \u06af\u0631\u0648\u0647 \u0628\u0627 \u06a9\u0644\u06cc\u062f \u0645\u0634\u062a\u0631\u06a9 AES-256-GCM \u0631\u0645\u0632\u0646\u06af\u0627\u0631\u06cc \u0645\u06cc\u200c\u0634\u0648\u062f' }));\nconst older = chatStore(a.cid).hasMore ? h('button', { class: 'btn older-btn', text: '\u0628\u0627\u0631\u06af\u0630\u0627\u0631\u06cc \u067e\u06cc\u0627\u0645\u200c\u0647\u0627\u06cc \u0642\u062f\u06cc\u0645\u06cc\u200c\u062a\u0631', onclick: loadOlder }) : null;\nif (older) box.append(older);\n(async () => {\nconst myBox = box; // \u0645\u062d\u0627\u0641\u0638\u062a \u0627\u0632 race \u062a\u0639\u0648\u06cc\u0636 \u06af\u0641\u062a\u06af\u0648\nconst CH = 8; // \u0631\u0645\u0632\u06af\u0634\u0627\u06cc\u06cc \u0645\u0648\u0627\u0632\u06cc \u062f\u0633\u062a\u0647\u200c\u0627\u06cc \u2014 \u0631\u0646\u062f\u0631 \u0686\u0646\u062f \u0628\u0631\u0627\u0628\u0631 \u0633\u0631\u06cc\u0639\u200c\u062a\u0631\nfor (let i = 0; i < msgs.length; i += CH) {\nif (S.active !== a || UI.msgs !== myBox) return;\nconst chunk = msgs.slice(i, i + CH);\nconst frags = await Promise.all(chunk.map(m => makeRow(m)));\nif (S.active !== a || UI.msgs !== myBox) return;\nconst frag = document.createDocumentFragment();\nfor (const f of frags) if (f) frag.append(f);\nbox.append(frag);\nfor (const m of chunk) renderReacts(m);\n}\nif (S.active === a && UI.msgs === myBox) box.scrollTop = box.scrollHeight;\n})();\n}\n\nasync function loadHistory() {\nconst a = S.active;\nif (!a) return;\nconst store = chatStore(a.cid);\nlet msgs;\nif (store.msgs.length) {\nmsgs = store.msgs;\na.cursor = store.cursor;\n} else {\nconst cached = loadChatCache(a.cid);\nif (cached) {\n// \u0628\u0627\u0632\u0634\u062f\u0646 \u0641\u0648\u0631\u06cc \u0627\u0632 \u062d\u0627\u0641\u0638\u0647\u0654 \u0645\u0648\u0642\u062a (\u0628\u062f\u0648\u0646 \u062f\u0631\u062e\u0648\u0627\u0633\u062a \u0633\u0631\u0648\u0631) + \u0647\u0645\u06af\u0627\u0645\u200c\u0633\u0627\u0632\u06cc \u062f\u0644\u062a\u0627\nstore.msgs = cached.msgs; store.cursor = cached.cursor; store.oldest = cached.oldest;\nstore.hasMore = cached.hasMore; store.reacts = cached.reacts || {};\nstore.lastFetch = Date.now();\na.cursor = store.cursor;\nmsgs = store.msgs;\nif (S.active === a) { renderAllMsgs(msgs); renderTyping(); }\nfetchNew().catch(() => {});\nreturn;\n}\nconst r = a.kind === 'dm'\n? await api('/api/dm/messages?with=' + encodeURIComponent(a.partner) + '&after=0&limit=40')\n: await api('/api/grp/messages?gid=' + encodeURIComponent(a.id) + '&after=0&limit=40');\nstore.msgs = r.msgs || [];\nstore.reacts = r.reacts || {};\nstore.reactSig = typeof r.reactSig === 'string' ? r.reactSig : undefined;\nstore.cursor = store.msgs.length ? store.msgs[store.msgs.length - 1].ts : 0;\nstore.oldest = store.msgs.length ? store.msgs[0].ts : 0;\nstore.hasMore = !!r.hasMore;\nstore.lastFetch = Date.now();\na.cursor = store.cursor;\nmsgs = store.msgs;\nsaveChatCache(a.cid, store);\n}\nif (S.active === a) { renderAllMsgs(msgs); renderTyping(); }\n}\n\nasync function loadOlder() {\nconst a = S.active;\nif (!a) return;\nconst store = chatStore(a.cid);\nconst btn = UI.msgs.querySelector('.older-btn');\nif (btn) { btn.disabled = true; btn.textContent = '\u062f\u0631 \u062d\u0627\u0644 \u062f\u0631\u06cc\u0627\u0641\u062a\u2026'; }\ntry {\nconst before = store.oldest;\nconst r = a.kind === 'dm'\n? await api('/api/dm/messages?with=' + encodeURIComponent(a.partner) + '&before=' + before + '&limit=40')\n: await api('/api/grp/messages?gid=' + encodeURIComponent(a.id) + '&before=' + before + '&limit=40');\nconst old = r.msgs || [];\nstore.hasMore = !!r.hasMore && old.length > 0; // \u062f\u0633\u062a\u0647\u0654 \u062e\u0627\u0644\u06cc \u06cc\u0639\u0646\u06cc \u0627\u062f\u0627\u0645\u0647\u200c\u0627\u06cc \u0646\u06cc\u0633\u062a\nstore.reacts = Object.assign({}, r.reacts || {}, store.reacts);\nconst box = UI.msgs;\nif (btn) btn.remove();\nif (old.length) {\nstore.oldest = old[0].ts;\nstore.msgs = old.concat(store.msgs);\n// \u062f\u0631\u062c \u06cc\u06a9\u200c\u062c\u0627\u06cc \u062f\u0633\u062a\u0647\u0654 \u0642\u062f\u06cc\u0645 \u0628\u0627 \u062d\u0641\u0638 \u0627\u0633\u06a9\u0631\u0648\u0644 \u0648 \u062a\u0631\u062a\u06cc\u0628 \u062f\u0631\u0633\u062a \u062c\u062f\u0627\u06a9\u0646\u0646\u062f\u0647\u200c\u0647\u0627\u06cc \u062a\u0627\u0631\u06cc\u062e\nconst prevH = box.scrollHeight, prevTop = box.scrollTop;\nconst firstExisting = box.querySelector('.row-msg');\nconst frag = document.createDocumentFragment();\nlet prevDay = null;\nfor (const m of old) {\nconst dk = dayKey(m.ts);\nif (dk !== prevDay) { prevDay = dk; frag.append(h('div', { class: 'date-sep', text: fmtDay(m.ts) })); }\nconst mine = m.f === S.me.u;\nconst { row, bub } = buildBubble(m);\nconst dec = await decMsg(m);\nif (!dec) { row.classList.add('encrypted'); bub.append(h('span', { text: '\ud83d\udd12 \u067e\u06cc\u0627\u0645 \u0631\u0645\u0632\u0646\u06af\u0627\u0631\u06cc\u200c\u0634\u062f\u0647 \u2014 \u06a9\u0644\u06cc\u062f \u0622\u0646 \u0646\u0632\u062f \u0634\u0645\u0627 \u0646\u06cc\u0633\u062a' })); }\nelse if (dec.type === 'img') {\nrow.dataset.txt = '[\u062a\u0635\u0648\u06cc\u0631]';\nconst url = await bytesToUrl(m.id, dec.bytes);\nbub.append(h('img', { class: 'imgmsg', src: url, alt: '\u062a\u0635\u0648\u06cc\u0631', onclick: () => lightbox(url) }));\n} else {\nrow.dataset.txt = dec.text || '';\nm._txt = dec.text || '';\nbub.append(h('span', { text: dec.text || '' }));\n}\nbub.append(h('span', { class: 't', text: fmtTime(m.ts) + (mine ? '  \u2713' : '') }));\nbub.append(h('button', { class: 'msg-menu', onclick: (e) => { e.stopPropagation(); msgMenu(m); } }, icon('dots')));\nfrag.append(row);\nrenderReacts(m);\n}\n// \u062c\u062f\u0627\u06a9\u0646\u0646\u062f\u0647\u0654 \u0645\u0631\u0632 \u0628\u06cc\u0646 \u062f\u0633\u062a\u0647\u0654 \u0642\u062f\u06cc\u0645 \u0648 \u0627\u0648\u0644\u06cc\u0646 \u0631\u062f\u06cc\u0641 \u0645\u0648\u062c\u0648\u062f (\u062f\u0631 \u0635\u0648\u0631\u062a \u062a\u063a\u06cc\u06cc\u0631 \u0631\u0648\u0632)\nconst boundaryMsg = store.msgs[old.length];\nif (boundaryMsg && prevDay && dayKey(boundaryMsg.ts) !== prevDay) {\nfrag.append(h('div', { class: 'date-sep', text: fmtDay(boundaryMsg.ts) }));\n}\nbox.insertBefore(frag, firstExisting || null);\n// \u062d\u0630\u0641 \u062c\u062f\u0627\u06a9\u0646\u0646\u062f\u0647\u200c\u0647\u0627\u06cc \u062a\u06a9\u0631\u0627\u0631\u06cc \u0645\u062a\u0648\u0627\u0644\u06cc\nlet lastWasSep = false;\nfor (const el of [...box.children]) {\nconst isSep = el.classList && el.classList.contains('date-sep');\nif (isSep && lastWasSep) el.remove();\nlastWasSep = isSep;\n}\nbox.scrollTop = prevTop + (box.scrollHeight - prevH);\n}\nif (store.hasMore) {\nconst nb = h('button', { class: 'btn older-btn', text: '\u0628\u0627\u0631\u06af\u0630\u0627\u0631\u06cc \u067e\u06cc\u0627\u0645\u200c\u0647\u0627\u06cc \u0642\u062f\u06cc\u0645\u06cc\u200c\u062a\u0631', onclick: loadOlder });\nbox.insertBefore(nb, box.children[1] || null);\n}\n} catch (e) { toast(e.message, 'err'); if (btn) { btn.disabled = false; btn.textContent = '\u0628\u0627\u0631\u06af\u0630\u0627\u0631\u06cc \u067e\u06cc\u0627\u0645\u200c\u0647\u0627\u06cc \u0642\u062f\u06cc\u0645\u06cc\u200c\u062a\u0631'; } }\n}\n\nasync function fetchNew() {\nconst a = S.active;\nif (!a) return false;\nconst url = a.kind === 'dm'\n? '/api/dm/messages?with=' + encodeURIComponent(a.partner) + '&after='\n: '/api/grp/messages?gid=' + encodeURIComponent(a.id) + '&after=';\nconst r = await api(url + a.cursor + '&limit=40');\nconst store = chatStore(a.cid);\nstore.reacts = Object.assign({}, store.reacts, r.reacts || {});\nlet added = 0;\nfor (const m of (r.msgs || [])) {\nif (m.ts <= a.cursor) continue;\nawait appendMsg(m, { scroll: true, incoming: m.f !== S.me.u });\na.cursor = Math.max(a.cursor, m.ts);\nstore.cursor = a.cursor;\nadded++;\nif (m.f !== S.me.u) {\nbeep();\nnotify(dnOf(m.f), m.mk === 'img' ? '\ud83d\uddbc \u062a\u0635\u0648\u06cc\u0631 \u0627\u0631\u0633\u0627\u0644 \u06a9\u0631\u062f' : String(m._txt || '').slice(0, 60));\n}\n}\n\nif (typeof r.reactSig === 'string' && r.reactSig !== store.reactSig) {\nstore.reactSig = r.reactSig;\nif (!(r.msgs || []).length) {\ntry {\nconst r2 = await api(url + '0&limit=40');\nstore.reacts = r2.reacts || {};\nif (typeof r2.reactSig === 'string') store.reactSig = r2.reactSig;\nfor (const mid of Object.keys(store.reacts)) renderReactsById(mid);\n} catch (e) {}\n}\n}\nfor (const mid of Object.keys(r.reacts || {})) renderReactsById(mid);\nstore.lastFetch = Date.now();\nif (added) {\nqueueChatCacheSave();\nif (!document.hidden) markRead();\n}\nreturn added > 0;\n}\nfunction renderReactsById(mid) {\nconst m = findMsg(mid);\nif (m) renderReacts(m);\n}\n\nlet readTimer = null;\nfunction markRead(force) {\nconst a = S.active;\nif (!a) return;\nconst list = S.chats[a.kind === 'dm' ? 'dms' : 'grps'];\nconst c = list && list.find(x => (a.kind === 'dm' ? x.u === a.partner : x.id === a.id));\nif (!force && c && c.read >= 0 && c.read >= Math.max(c.last || 0, a.cursor || 0)) return; // \u0647\u0645\u0647\u200c\u0686\u06cc\u0632 \u062e\u0648\u0627\u0646\u062f\u0647 \u0634\u062f\u0647 \u2014 \u0628\u062f\u0648\u0646 \u0647\u0632\u06cc\u0646\u0647\u0654 \u0646\u0648\u0634\u062a\u0646\nclearTimeout(readTimer);\nreadTimer = setTimeout(async () => {\ntry {\nawait api('/api/read', { method: 'POST', body: { cid: a.cid, ts: Date.now() } });\nconst c2 = S.chats[a.kind === 'dm' ? 'dms' : 'grps'].find(x => (a.kind === 'dm' ? x.u === a.partner : x.id === a.id));\nif (c2) c2.read = Math.max(c2.read || 0, a.cursor || 0) || Date.now();\nrenderSideList();\nupdateTitleCount();\n} catch (e) {}\n}, 350);\n}\n\nlet pollTimer = null, failStreak = 0, tickN = 0, pollBusy = false, pollQuiet = 0;\nfunction schedulePoll() {\nclearTimeout(pollTimer);\nlet base = S.active ? 3000 : 7000;\nif (S.economy) base = Math.max(base, 15000);\nif (document.hidden) base = Math.max(base, 30000);\n\nconst maxQ = S.active ? 1 : 6;\nconst stretch = 1 + Math.min(pollQuiet, maxQ) * 0.5;\nconst ms = Math.min(base * stretch * Math.pow(1.6, failStreak), 120000);\npollTimer = setTimeout(pollTick, ms);\n}\nasync function pollTick() {\nif (!S.token || !S.me) return;\nif (pollBusy) { schedulePoll(); return; } // \u06af\u0627\u0631\u062f \u0647\u0645\u200c\u067e\u0648\u0634\u0627\u0646\u06cc\npollBusy = true;\ntickN++;\ntry {\nif (document.hidden) { schedulePoll(); return; }\nlet activity = false;\nif (S.active) activity = await fetchNew() || activity;\nconst cadence = pollQuiet >= 3 ? 6 : 3; // \u062f\u0631 \u0633\u06a9\u0648\u062a\u060c \u0641\u0647\u0631\u0633\u062a \u06af\u0641\u062a\u06af\u0648\u0647\u0627 \u06a9\u0645\u062a\u0631 \u0628\u0647\u200c\u0631\u0648\u0632\u0631\u0633\u0627\u0646\u06cc \u0645\u06cc\u200c\u0634\u0648\u062f\nif (tickN % cadence === 0 || !S.active) { if (await refreshChats()) activity = true; }\nif (tickN % 15 === 0) refreshPresence();\nif (tickN % 60 === 0) requestSeen();\npollQuiet = activity ? 0 : Math.min(pollQuiet + 1, 8);\nfailStreak = 0;\nsetOffline(false);\n} catch (e) {\nif (e.status === 401) { pollBusy = false; boot(true); return; }\nif (e.status === 403 || e.status === 404) {\n// \u06af\u0641\u062a\u06af\u0648 \u062d\u0630\u0641 \u0634\u062f\u0647 \u06cc\u0627 \u062f\u0633\u062a\u0631\u0633\u06cc \u0646\u06cc\u0633\u062a \u2014 \u0627\u06cc\u0646 \u062e\u0637\u0627\u06cc \u0627\u062a\u0635\u0627\u0644 \u0646\u06cc\u0633\u062a\ntoast(e.message || '\u0627\u06cc\u0646 \u06af\u0641\u062a\u06af\u0648 \u062f\u06cc\u06af\u0631 \u062f\u0631 \u062f\u0633\u062a\u0631\u0633 \u0646\u06cc\u0633\u062a', 'err');\ndropChatCache(S.active ? S.active.cid : '');\ncloseChat();\nfailStreak = 0;\npollQuiet = 0;\nsetOffline(false);\nschedulePoll();\nreturn;\n}\nif (e.status === 429) {\nfailStreak = Math.min(failStreak + 1, 4); // \u0641\u0634\u0627\u0631 \u0646\u0631\u062e \u2014 \u0639\u0642\u0628\u200c\u0646\u0634\u06cc\u0646\u06cc \u0628\u062f\u0648\u0646 \u0628\u0646\u0631 \u0622\u0641\u0644\u0627\u06cc\u0646\n} else {\nfailStreak = Math.min(failStreak + 1, 4);\nif (failStreak >= 2) setOffline(true);\n}\n} finally {\npollBusy = false;\n}\nschedulePoll();\n}\nfunction setOffline(on) {\nlet b = document.getElementById('offline-banner');\nif (on && !b) {\nb = h('div', { id: 'offline-banner', text: '\u26a0 \u0627\u062a\u0635\u0627\u0644 \u0628\u0647 \u0633\u0631\u0648\u0631 \u0628\u0631\u0642\u0631\u0627\u0631 \u0646\u06cc\u0633\u062a \u2014 \u0628\u0647\u200c\u0635\u0648\u0631\u062a \u062e\u0648\u062f\u06a9\u0627\u0631 \u062a\u0644\u0627\u0634 \u0645\u06cc\u200c\u06a9\u0646\u06cc\u0645\u2026' });\ndocument.body.append(b);\n} else if (!on && b) b.remove();\n}\ndocument.addEventListener('visibilitychange', () => {\nif (!document.hidden && S.me) {\nfailStreak = 0; pollQuiet = 0; setOffline(false);\nconst a = S.active;\nif (a) {\nconst store = chatStore(a.cid);\nif (store.cursor && Date.now() - (store.lastFetch || Date.now()) > 120000) {\n// \u067e\u0633 \u0627\u0632 \u063a\u06cc\u0628\u062a \u0637\u0648\u0644\u0627\u0646\u06cc: \u062f\u0631\u06cc\u0627\u0641\u062a \u06a9\u0627\u0645\u0644 \u0628\u0631\u0627\u06cc \u0627\u0637\u0645\u06cc\u0646\u0627\u0646 (\u06a9\u0634 \u0645\u062d\u0644\u06cc \u0647\u0645 \u0628\u0647\u200c\u0631\u0648\u0632 \u0645\u06cc\u200c\u0634\u0648\u062f)\nstore.msgs = []; store.cursor = 0; store.oldest = 0; store.hasMore = false;\nloadHistory();\n}\n}\nclearTimeout(pollTimer);\npollTick();\nrequestSeen();\n}\n});\ndocument.addEventListener('online', () => { if (S.me) { failStreak = 0; pollQuiet = 0; setOffline(false); clearTimeout(pollTimer); pollTick(); } });\ndocument.addEventListener('offline', () => setOffline(true));\nfunction setReply(m) {\nS.reply = { id: m.id, f: m.f };\nrenderReplyStrip();\nUI.ta && UI.ta.focus();\n}\nfunction renderReplyStrip() {\nlet strip = document.getElementById('reply-strip');\nif (strip) strip.remove();\nif (!S.reply || !S.active) return;\nconst rm = findMsg(S.reply.id);\nconst who = rm ? (rm.f === S.me.u ? '\u0634\u0645\u0627' : dnOf(rm.f)) : '\u2014';\nconst what = rm ? (rm.mk === 'img' ? '\ud83d\uddbc \u062a\u0635\u0648\u06cc\u0631' : String(rm._txt || '').slice(0, 70)) : '\u067e\u06cc\u0627\u0645';\nstrip = h('div', { id: 'reply-strip', class: 'reply-strip' },\nicon('reply'),\nh('div', { style: 'flex:1;min-width:0' },\nh('b', { text: '\u067e\u0627\u0633\u062e \u0628\u0647 ' + who }),\nh('div', { class: 'hint', text: what })),\nh('button', { class: 'btn icon ghost', onclick: () => { S.reply = null; renderReplyStrip(); }, 'aria-label': '\u0644\u063a\u0648 \u067e\u0627\u0633\u062e' }, icon('close')));\nUI.composerEl.insertBefore(strip, UI.composerEl.firstChild);\n}\n\nlet typingLast = 0, typingTimer = null;\nfunction imTyping() {\nconst a = S.active;\nif (!a) return;\npollQuiet = 0; // \u0641\u0639\u0627\u0644\u06cc\u062a \u06a9\u0627\u0631\u0628\u0631 \u2192 \u067e\u0648\u0644\u06cc\u0646\u06af \u0686\u0627\u0628\u06a9\nconst t = Date.now();\nif (t - typingLast < 2500) return;\ntypingLast = t;\napi('/api/typing', { method: 'POST', body: { cid: a.cid } }).catch(() => {});\nclearTimeout(typingTimer);\ntypingTimer = setTimeout(() => { typingLast = 0; }, 5000);\n}\nfunction renderTyping() {\nlet el = document.getElementById('typing-row');\nif (el) el.remove();\nconst a = S.active;\nif (!a) return;\nconst c = S.chats[a.kind === 'dm' ? 'dms' : 'grps'].find(x => (a.kind === 'dm' ? x.u === a.partner : x.id === a.id));\nconst who = c && c.typing && c.typing.length;\nif (!who) return;\nel = h('div', { id: 'typing-row', class: 'typing-row' }, icon('smile'), h('span', { text: (a.kind === 'dm' ? dnOf(a.partner) : dnOf(who[0])) + ' \u062f\u0631 \u062d\u0627\u0644 \u0646\u0648\u0634\u062a\u0646' }), h('span', { class: 'tdots' }, h('i'), h('i'), h('i')));\nUI.msgs.append(el);\nUI.msgs.scrollTop = UI.msgs.scrollHeight;\n}\n\nlet _sending = false;\nasync function sendMessage(text) {\nconst a = S.active;\nconst t = (text || '').trim();\nif (!a || !t) return false;\nif (_sending) return false; // \u062f\u0631\u062e\u0648\u0627\u0633\u062a \u0645\u0639\u0644\u0642 \u2014 \u062f\u0648\u0628\u0627\u0631 \u0627\u0631\u0633\u0627\u0644 \u0645\u0645\u0646\u0648\u0639\nif (t.length > 6000) { toast('\u0645\u062a\u0646 \u067e\u06cc\u0627\u0645 \u062e\u06cc\u0644\u06cc \u0637\u0648\u0644\u0627\u0646\u06cc \u0627\u0633\u062a (\u062d\u062f\u0627\u06a9\u062b\u0631 \u06f6\u06f0\u06f0\u06f0 \u06a9\u0627\u0631\u0627\u06a9\u062a\u0631)', 'err'); return false; }\n_sending = true;\nconst sbtn = document.querySelector('.composer .send');\nif (sbtn) sbtn.classList.add('sending');\ntry {\nlet key = null;\ntry {\nif (a.kind === 'dm') key = await getDmKey(a.partner);\nelse { await loadGroupInfo(a.id); key = await getGrpKey(a.id); }\n} catch (e) {}\nif (!key) { toast('\u06a9\u0644\u06cc\u062f \u0631\u0645\u0632\u0646\u06af\u0627\u0631\u06cc \u062f\u0631 \u062f\u0633\u062a\u0631\u0633 \u0646\u06cc\u0633\u062a\u061b \u0635\u0641\u062d\u0647 \u0631\u0627 \u062f\u0648\u0628\u0627\u0631\u0647 \u0628\u0627\u0632 \u06a9\u0646\u06cc\u062f', 'err'); return false; }\nconst payload = await Crypto.encText(key, t);\nconst r = a.kind === 'dm'\n? await api('/api/dm/send', { method: 'POST', body: { to: a.partner, iv: payload.iv, ct: payload.ct, rt: S.reply ? S.reply.id : undefined } })\n: await api('/api/grp/msg', { method: 'POST', body: { gid: a.id, iv: payload.iv, ct: payload.ct, rt: S.reply ? S.reply.id : undefined } });\nconst m = { id: r.id, cid: a.cid, k: a.kind, f: S.me.u, t: a.kind === 'dm' ? a.partner : undefined, ts: r.ts, iv: payload.iv, ct: payload.ct, mk: 'txt', rt: S.reply ? S.reply.id : undefined, _txt: t };\nconst store = chatStore(a.cid);\nif (store) { store.msgs.push(m); store.cursor = Math.max(store.cursor, m.ts); }\na.cursor = Math.max(a.cursor, m.ts);\nS.reply = null; renderReplyStrip();\nawait appendMsg(m, { scroll: true });\nupdateTitleCount();\npollQuiet = 0; // \u0641\u0639\u0627\u0644\u06cc\u062a \u2192 \u067e\u0648\u0644\u06cc\u0646\u06af \u0686\u0627\u0628\u06a9\nqueueChatCacheSave();\n} catch (e) { toast('\u0627\u0631\u0633\u0627\u0644 \u0646\u0634\u062f: ' + e.message, 'err'); return false; }\nfinally { _sending = false; if (sbtn) sbtn.classList.remove('sending'); }\nreturn true;\n}\n\nasync function sendImage(file) {\nconst a = S.active;\nif (!a) return;\nif (!file || !/^image\\//.test(file.type)) { toast('\u0641\u0642\u0637 \u0641\u0627\u06cc\u0644 \u062a\u0635\u0648\u06cc\u0631\u06cc \u0645\u062c\u0627\u0632 \u0627\u0633\u062a', 'err'); return; }\ntoast('\u062f\u0631 \u062d\u0627\u0644 \u0622\u0645\u0627\u062f\u0647\u200c\u0633\u0627\u0632\u06cc \u062a\u0635\u0648\u06cc\u0631\u2026');\nlet key = null;\ntry {\nif (a.kind === 'dm') key = await getDmKey(a.partner);\nelse { await loadGroupInfo(a.id); key = await getGrpKey(a.id); }\n} catch (e) {}\nif (!key) { toast('\u06a9\u0644\u06cc\u062f \u0631\u0645\u0632\u0646\u06af\u0627\u0631\u06cc \u062f\u0631 \u062f\u0633\u062a\u0631\u0633 \u0646\u06cc\u0633\u062a', 'err'); return; }\ntry {\nlet bmp;\ntry { bmp = await createImageBitmap(file); }\ncatch (e) {\n// \u0645\u0631\u0648\u0631\u06af\u0631\u0647\u0627\u06cc \u0642\u062f\u06cc\u0645\u06cc\u200c\u062a\u0631: \u0628\u0627\u0631\u06af\u0630\u0627\u0631\u06cc \u0628\u0627 \u062a\u06af img\nbmp = await new Promise((res, rej) => {\nconst im = new Image();\nim.onload = () => res(im);\nim.onerror = () => rej(new Error('\u062a\u0635\u0648\u06cc\u0631 \u0642\u0627\u0628\u0644 \u062e\u0648\u0627\u0646\u062f\u0646 \u0646\u06cc\u0633\u062a'));\nim.src = URL.createObjectURL(file);\n});\n}\nlet scale = Math.min(1, 1024 / Math.max(bmp.width, bmp.height));\nlet bytes = null, blob = null;\nfor (let i = 0; i < 3; i++) {\nconst c = document.createElement('canvas');\nc.width = Math.max(1, Math.round(bmp.width * scale));\nc.height = Math.max(1, Math.round(bmp.height * scale));\nc.getContext('2d').drawImage(bmp, 0, 0, c.width, c.height);\nblob = await new Promise(res => c.toBlob(res, 'image/webp', 0.82));\nif (!blob || blob.type !== 'image/webp') blob = await new Promise(res => c.toBlob(res, 'image/jpeg', 0.82));\nbytes = new Uint8Array(await blob.arrayBuffer());\nif (bytes.length <= 110000) break;\nscale *= 0.7;\n}\nif (!bytes || bytes.length > 120000) { toast('\u062a\u0635\u0648\u06cc\u0631 \u062e\u06cc\u0644\u06cc \u0628\u0632\u0631\u06af \u0627\u0633\u062a\u061b \u0627\u0646\u062f\u0627\u0632\u0647 \u0622\u0646 \u0631\u0627 \u06a9\u0645 \u06a9\u0646\u06cc\u062f', 'err'); return; }\nconst ct = await Crypto.encBytes(key, bytes);\nconst r = a.kind === 'dm'\n? await api('/api/dm/send', { method: 'POST', body: { to: a.partner, iv: 'EMB', ct, mk: 'img', rt: S.reply ? S.reply.id : undefined } })\n: await api('/api/grp/msg', { method: 'POST', body: { gid: a.id, iv: 'EMB', ct, mk: 'img', rt: S.reply ? S.reply.id : undefined } });\nconst m = { id: r.id, cid: a.cid, k: a.kind, f: S.me.u, t: a.kind === 'dm' ? a.partner : undefined, ts: r.ts, iv: 'EMB', ct, mk: 'img', rt: S.reply ? S.reply.id : undefined };\nconst store = chatStore(a.cid);\nstore.msgs.push(m); store.cursor = Math.max(store.cursor, m.ts);\na.cursor = Math.max(a.cursor, m.ts);\nS.reply = null; renderReplyStrip();\nawait appendMsg(m, { scroll: true });\nqueueChatCacheSave();\npollQuiet = 0;\ntoast('\u062a\u0635\u0648\u06cc\u0631 \u0631\u0645\u0632\u0646\u06af\u0627\u0631\u06cc\u200c\u0634\u062f\u0647 \u0627\u0631\u0633\u0627\u0644 \u0634\u062f', 'ok');\n} catch (e) {\ntoast('\u0627\u0631\u0633\u0627\u0644 \u062a\u0635\u0648\u06cc\u0631 \u0646\u0634\u062f: ' + (e.message || '\u062e\u0637\u0627\u06cc \u0646\u0627\u0634\u0646\u0627\u062e\u062a\u0647'), 'err');\n}\n}\n\nfunction updateTitleCount() {\nlet n = 0;\nfor (const c of S.chats.dms) if (c.read >= 0 && c.last > c.read) n++;\nfor (const c of S.chats.grps) if (c.read >= 0 && c.last > c.read) n++;\nconst base = S.cfg.serverName || 'S-Massenger';\ndocument.title = n ? '(' + n + ') ' + base : base;\n}\n\nfunction renderMain() {\ndocument.title = S.cfg.serverName || 'S-Massenger';\n$app.innerHTML = '';\nconst sideSearch = h('input', { class: 'field', placeholder: '\u062c\u0633\u062a\u062c\u0648\u06cc \u06af\u0641\u062a\u06af\u0648 \u06cc\u0627 \u06a9\u0627\u0631\u0628\u0631\u2026' });\nsideSearch.addEventListener('input', () => renderSideList());\nUI.sideSearch = sideSearch;\n\nconst sideList = h('div', { class: 'chatlist' });\nUI.sideList = sideList;\n\nconst chatHead = h('div', { class: 'chat-head' });\nUI.chatHead = chatHead;\nconst msgs = h('div', { class: 'msgs' });\nUI.msgs = msgs;\n\nlet chipCount = 0;\nconst fab = h('button', { class: 'fab', 'aria-label': '\u0631\u0641\u062a\u0646 \u0628\u0647 \u067e\u0627\u06cc\u06cc\u0646', onclick: () => { msgs.scrollTop = msgs.scrollHeight; chipCount = 0; fab.classList.remove('show'); hideChip(); } }, icon('arrowdown'));\nconst chip = h('button', { class: 'new-chip', onclick: () => { msgs.scrollTop = msgs.scrollHeight; hideChip(); } });\nfunction showNewChip() { chipCount++; chip.textContent = '\u067e\u06cc\u0627\u0645 \u062c\u062f\u06cc\u062f \u2193' + (chipCount > 1 ? ' (' + chipCount + ')' : ''); chip.classList.add('show'); }\nfunction hideChip() { chipCount = 0; chip.classList.remove('show'); }\nmsgs.addEventListener('scroll', () => {\nconst atBottom = msgs.scrollHeight - msgs.scrollTop - msgs.clientHeight < 160;\nfab.classList.toggle('show', !atBottom);\nif (atBottom) hideChip();\n});\n\nconst ta = h('textarea', { placeholder: '\u067e\u06cc\u0627\u0645 \u062e\u0648\u062f \u0631\u0627 \u0628\u0646\u0648\u06cc\u0633\u06cc\u062f\u2026 (Enter \u0627\u0631\u0633\u0627\u0644\u060c Shift+Enter \u062e\u0637 \u062c\u062f\u06cc\u062f)', rows: '1', 'aria-label': '\u0645\u062a\u0646 \u067e\u06cc\u0627\u0645' });\nUI.ta = ta;\nta.addEventListener('input', () => { ta.style.height = 'auto'; ta.style.height = Math.min(ta.scrollHeight, 140) + 'px'; imTyping(); });\nta.addEventListener('keydown', async (e) => {\nif (e.key === 'Enter' && !e.shiftKey) {\ne.preventDefault();\nconst v = ta.value;\nif (await sendMessage(v) !== false) { ta.value = ''; ta.style.height = 'auto'; }\nelse { ta.value = v; ta.focus(); } // \u0645\u062a\u0646 \u062f\u0631 \u062e\u0637\u0627\u06cc \u0634\u0628\u06a9\u0647 \u062d\u0641\u0638 \u0645\u06cc\u200c\u0634\u0648\u062f\n}\n});\nta.addEventListener('paste', (e) => {\nconst items = (e.clipboardData || {}).items || [];\nfor (const it of items) {\nif (it.type && it.type.startsWith('image/')) { e.preventDefault(); sendImage(it.getAsFile()); return; }\n}\n});\nconst fileInp = h('input', { type: 'file', accept: 'image/*', style: 'display:none', onchange: (e) => { if (e.target.files[0]) sendImage(e.target.files[0]); e.target.value = ''; } });\nconst sendBtn = h('button', { class: 'send', 'aria-label': '\u0627\u0631\u0633\u0627\u0644 \u067e\u06cc\u0627\u0645', onclick: async () => {\nconst v = ta.value;\nif (await sendMessage(v) !== false) { ta.value = ''; ta.style.height = 'auto'; }\nelse { ta.value = v; ta.focus(); }\n} }, icon('send'));\nconst composer = h('div', { class: 'composer' }, fileInp,\nh('button', { class: 'btn icon attach', title: '\u0627\u0631\u0633\u0627\u0644 \u062a\u0635\u0648\u06cc\u0631 \u0631\u0645\u0632\u0646\u06af\u0627\u0631\u06cc\u200c\u0634\u062f\u0647', 'aria-label': '\u0627\u0631\u0633\u0627\u0644 \u062a\u0635\u0648\u06cc\u0631', onclick: () => fileInp.click() }, icon('img')),\nta, sendBtn);\nUI.composerEl = composer;\n\nconst chatpane = h('div', { class: 'chatpane' }, chatHead, msgs, composer);\nUI.chatpaneEl = chatpane;\nconst empty = h('div', { class: 'empty-chat' },\nh('div', { class: 'big' }, logoEl(64)),\nh('div', { class: 'empty-hero', text: '\u0628\u0647 ' + (S.cfg.serverName || 'S-Massenger') + ' \u062e\u0648\u0634 \u0622\u0645\u062f\u06cc\u062f' }),\nh('div', { class: 'hint', style: 'text-align:center;max-width:340px;white-space:pre-line;line-height:2.2',\ntext: '\u0627\u0632 \u0641\u0647\u0631\u0633\u062a \u06a9\u0646\u0627\u0631 \u06cc\u06a9 \u06af\u0641\u062a\u06af\u0648 \u0631\u0627 \u0628\u0627\u0632 \u06a9\u0646\u06cc\u062f \u06cc\u0627 \u06af\u0641\u062a\u06af\u0648\u06cc \u062c\u062f\u06cc\u062f\u06cc \u0634\u0631\u0648\u0639 \u06a9\u0646\u06cc\u062f.\\n\u0647\u0645\u0647 \u067e\u06cc\u0627\u0645\u200c\u0647\u0627 \u0648 \u062a\u0635\u0627\u0648\u06cc\u0631 \u0642\u0628\u0644 \u0627\u0632 \u062a\u0631\u06a9 \u062f\u0633\u062a\u06af\u0627\u0647 \u0634\u0645\u0627 \u0631\u0645\u0632\u0646\u06af\u0627\u0631\u06cc \u0645\u06cc\u200c\u0634\u0648\u0646\u062f.' }));\n\nconst main = h('div', { class: 'main' },\nh('div', { class: 'sidebar' },\nh('div', { class: 'side-head' },\navatar(S.me.dn, 44, S.me.u),\nh('div', { class: 'who' }, h('b', { text: S.me.dn }), h('span', { text: '@' + S.me.u })),\nh('button', { class: 'btn icon', title: '\u062a\u0646\u0638\u06cc\u0645\u0627\u062a', 'aria-label': '\u062a\u0646\u0638\u06cc\u0645\u0627\u062a', onclick: settingsModal }, icon('gear'))),\nh('div', { class: 'srv-name' }, icon('lock', 13), h('span', { text: '\u0633\u0631\u0648\u0631: ' }), h('b', { text: S.cfg.serverName || 'S-Massenger' })),\nS.announce && S.announce.text ? h('div', { class: 'announce' }, h('b', { text: '\ud83d\udce3 \u0627\u0639\u0644\u0627\u0646 \u0645\u062f\u06cc\u0631: ' }), h('span', { text: S.announce.text })) : null,\nh('div', { class: 'searchbox' }, icon('search'), sideSearch),\nsideList,\nh('div', { class: 'side-actions' },\nh('button', { class: 'btn', onclick: newChatModal }, icon('plus'), h('span', { text: '\u06af\u0641\u062a\u06af\u0648\u06cc \u062c\u062f\u06cc\u062f' })),\nh('button', { class: 'btn', onclick: newGroupModal }, icon('users'), h('span', { text: '\u06af\u0631\u0648\u0647 \u062c\u062f\u06cc\u062f' }))),\nh('div', { class: 'side-foot' },\nh('button', { class: 'btn ghost', style: 'font-size:12px', title: '\u062d\u0627\u0644\u062a \u0627\u0642\u062a\u0635\u0627\u062f\u06cc \u067e\u0648\u0644\u06cc\u0646\u06af', onclick: () => {\nS.economy = !S.economy;\nlocalStorage.setItem('sm_economy', S.economy ? '1' : '0');\ntoast(S.economy ? '\u062d\u0627\u0644\u062a \u0627\u0642\u062a\u0635\u0627\u062f\u06cc \u0641\u0639\u0627\u0644 \u0634\u062f' : '\u062d\u0627\u0644\u062a \u0627\u0642\u062a\u0635\u0627\u062f\u06cc \u062e\u0627\u0645\u0648\u0634 \u0634\u062f', 'ok');\nrenderMain();\n} }, h('span', { text: S.economy ? '\ud83d\udd0b \u0627\u0642\u062a\u0635\u0627\u062f\u06cc' : '\u26a1 \u0639\u0627\u062f\u06cc' })),\nh('span', { class: 'spacer' }),\nS.me.admin ? h('button', { class: 'btn', style: 'font-size:12px', onclick: () => { location.assign('/admin'); } }, h('span', { text: '\ud83d\udee1 \u0645\u062f\u06cc\u0631\u06cc\u062a' })) : null,\nh('button', { class: 'btn danger', style: 'font-size:12px', title: '\u062e\u0631\u0648\u062c', 'aria-label': '\u062e\u0631\u0648\u062c', onclick: doLogout }, icon('logout')))),\nh('div', { style: 'position:relative;display:flex;min-width:0;min-height:0' },\nempty, chatpane, fab, chip));\nUI.mainEl = main;\nUI.emptyEl = empty;\n$app.append(main);\n\nrestoreActiveChat();\nrefreshChats().catch(e => toast(e.message, 'err'));\nrefreshPresence().catch(() => {});\nrequestSeen();\nif (S.blocked.size) renderSideList();\npollQuiet = 0;\nclearTimeout(pollTimer);\nschedulePoll();\n}\n\nasync function doLogout() {\ntry { await api('/api/logout', { method: 'POST' }); } catch (e) {}\nlocalStorage.removeItem('sm_token');\nObject.keys(sessionStorage).filter(k => k.startsWith('sm_')).forEach(k => sessionStorage.removeItem(k));\nlocation.reload();\n}\n\nfunction userPickerList(box, onPick, exclude) {\nconst inp = h('input', { class: 'field', placeholder: '\u062c\u0633\u062a\u062c\u0648\u06cc \u0646\u0627\u0645 \u06a9\u0627\u0631\u0628\u0631\u06cc \u06cc\u0627 \u0646\u0627\u0645\u2026' });\nconst list = h('div', { style: 'margin-top:10px;display:flex;flex-direction:column;gap:2px;max-height:300px;overflow-y:auto' });\nconst run = async () => {\nlist.innerHTML = '';\nlist.append(h('div', { class: 'hint', text: '\u062f\u0631 \u062d\u0627\u0644 \u062c\u0633\u062a\u062c\u0648\u2026' }));\ntry {\nconst r = await api('/api/users?q=' + encodeURIComponent(inp.value.trim()));\nlist.innerHTML = '';\nif (!r.users.length) list.append(h('div', { class: 'hint', text: '\u06a9\u0627\u0631\u0628\u0631\u06cc \u06cc\u0627\u0641\u062a \u0646\u0634\u062f' }));\nfor (const u of r.users) {\nif (exclude && exclude.has(u.u)) continue;\nS.dnCache.set(u.u, u.dn);\nlist.append(h('div', { class: 'mrow', onclick: () => onPick(u) },\navatar(u.dn, 36, u.u),\nh('div', { style: 'flex:1;min-width:0' }, h('b', { text: u.dn }), h('div', { class: 'hint', text: '@' + u.u, style: 'direction:ltr;text-align:right' }))));\n}\n} catch (e) { list.innerHTML = ''; list.append(h('div', { class: 'err', text: e.message })); }\n};\ninp.addEventListener('input', () => { clearTimeout(UI._up); UI._up = setTimeout(run, 250); });\nbox.append(inp, list);\nrun();\n}\n\nfunction newChatModal() {\nmodal('\u0634\u0631\u0648\u0639 \u06af\u0641\u062a\u06af\u0648\u06cc \u062e\u0635\u0648\u0635\u06cc', (m, close) => {\nm.append(h('div', { class: 'hint', text: '\u06cc\u06a9 \u06a9\u0627\u0631\u0628\u0631 \u0631\u0627 \u062c\u0633\u062a\u062c\u0648 \u0648 \u0627\u0646\u062a\u062e\u0627\u0628 \u06a9\u0646\u06cc\u062f \u062a\u0627 \u06af\u0641\u062a\u06af\u0648\u06cc \u0631\u0645\u0632\u0646\u06af\u0627\u0631\u06cc\u200c\u0634\u062f\u0647 \u0622\u063a\u0627\u0632 \u0634\u0648\u062f.' }));\nconst holder = h('div');\nuserPickerList(holder, (u) => { close(); openChat('dm', u.u, u.dn); });\nm.append(holder);\n});\n}\n\nfunction newGroupModal() {\nmodal('\u06af\u0631\u0648\u0647 \u062c\u062f\u06cc\u062f', (m, close) => {\nm.append(h('div', { class: 'hint', text: '\u06a9\u0644\u06cc\u062f \u06af\u0631\u0648\u0647 \u062f\u0631 \u0645\u0631\u0648\u0631\u06af\u0631 \u0634\u0645\u0627 \u0633\u0627\u062e\u062a\u0647 \u0648 \u0628\u0631\u0627\u06cc \u0647\u0631 \u0639\u0636\u0648 \u062c\u062f\u0627\u06af\u0627\u0646\u0647 \u0631\u0645\u0632\u0646\u06af\u0627\u0631\u06cc \u0645\u06cc\u200c\u0634\u0648\u062f\u061b \u0633\u0631\u0648\u0631 \u0647\u0631\u06af\u0632 \u0622\u0646 \u0631\u0627 \u0646\u0645\u06cc\u200c\u0628\u06cc\u0646\u062f. \u062d\u062f\u0627\u06a9\u062b\u0631 \u06f2\u06f0 \u0639\u0636\u0648.' }));\nconst name = h('input', { class: 'field', placeholder: '\u0646\u0627\u0645 \u06af\u0631\u0648\u0647 (\u062d\u062f\u0627\u06a9\u062b\u0631 \u06f4\u06f0 \u06a9\u0627\u0631\u0627\u06a9\u062a\u0631)', style: 'margin-top:10px' });\nconst chips = h('div', { class: 'chips' });\nconst picked = new Map();\nconst picker = h('div');\nuserPickerList(picker, (u) => {\nif (picked.has(u.u)) return;\npicked.set(u.u, u);\nconst chip = h('span', { class: 'chip' }, h('span', { text: u.dn }), h('span', { text: '@' + u.u, class: 'muted' }),\nh('span', { class: 'x', text: '\u00d7', onclick: () => { picked.delete(u.u); chip.remove(); } }));\nchips.append(chip);\n});\nconst err = h('div', { class: 'err' });\nconst go = h('button', { class: 'btn primary', text: '\u0633\u0627\u062e\u062a \u06af\u0631\u0648\u0647', style: 'width:100%' });\ngo.onclick = async () => {\nerr.textContent = '';\nif (!name.value.trim()) { err.textContent = '\u0646\u0627\u0645 \u06af\u0631\u0648\u0647 \u0631\u0627 \u0648\u0627\u0631\u062f \u06a9\u0646\u06cc\u062f'; return; }\ngo.disabled = true; go.textContent = '\u062f\u0631 \u062d\u0627\u0644 \u0633\u0627\u062e\u062a \u06a9\u0644\u06cc\u062f \u06af\u0631\u0648\u0647\u2026';\ntry {\nconst gk = await Crypto.newGroupKey();\nconst members = [];\nfor (const [uu] of picked) {\nconst pk = await getPub(uu);\nif (!pk) throw new Error('\u06a9\u0644\u06cc\u062f \u0639\u0645\u0648\u0645\u06cc \u00ab' + uu + '\u00bb \u06cc\u0627\u0641\u062a \u0646\u0634\u062f');\nmembers.push({ u: uu, wk: await Crypto.wrapGroupKeyFor(S.priv, pk, gk) });\n}\nconst myPk = (await api('/api/keys', { method: 'POST', body: { us: [S.me.u] } })).keys[S.me.u];\nconst myWk = await Crypto.wrapGroupKeyFor(S.priv, myPk, gk);\ngo.textContent = '\u062f\u0631 \u062d\u0627\u0644 \u062b\u0628\u062a \u06af\u0631\u0648\u0647\u2026';\nconst r = await api('/api/grp/create', { method: 'POST', body: { name: name.value.trim(), members, myWk } });\nS.grpKeyCache.set(r.id, gk);\nS.dnCache.set('g' + r.id, name.value.trim());\nclose();\ntoast('\u06af\u0631\u0648\u0647 \u0633\u0627\u062e\u062a\u0647 \u0634\u062f', 'ok');\nawait refreshChats(false);\nopenChat('grp', r.id, name.value.trim());\n} catch (e) { err.textContent = e.message; go.disabled = false; go.textContent = '\u0633\u0627\u062e\u062a \u06af\u0631\u0648\u0647'; }\n};\nm.append(name, chips, picker, err, go);\n});\n}\n\nasync function groupInfoModal(gid) {\nlet g;\ntry { g = await loadGroupInfo(gid, true); } catch (e) { toast(e.message, 'err'); return; }\nmodal('\u0627\u0637\u0644\u0627\u0639\u0627\u062a \u06af\u0631\u0648\u0647', (m, close) => {\nconst nameRow = h('div', { style: 'display:flex;gap:8px;margin-top:8px' },\nh('input', { class: 'field', value: g.name, style: 'flex:1', disabled: S.me.u === g.creator ? null : '', placeholder: S.me.u === g.creator ? null : '\u0641\u0642\u0637 \u0633\u0627\u0632\u0646\u062f\u0647 \u0645\u06cc\u200c\u062a\u0648\u0627\u0646\u062f \u0646\u0627\u0645 \u0631\u0627 \u062a\u063a\u06cc\u06cc\u0631 \u062f\u0647\u062f' }),\nS.me.u === g.creator ? h('button', { class: 'btn primary', text: '\u0630\u062e\u06cc\u0631\u0647 \u0646\u0627\u0645', onclick: async () => {\ntry {\nconst r = await api('/api/grp/rename', { method: 'POST', body: { gid, name: nameRow.querySelector('input').value } });\nawait loadGroupInfo(gid, true);\nS.dnCache.set('g' + gid, r.name);\nif (S.active && S.active.id === gid) { S.active.title = r.name; renderChatShell(); }\ntoast('\u0646\u0627\u0645 \u06af\u0631\u0648\u0647 \u062a\u063a\u06cc\u06cc\u0631 \u06a9\u0631\u062f', 'ok');\n} catch (e) { toast(e.message, 'err'); }\n} }) : null);\nconst list = h('div', { style: 'display:flex;flex-direction:column;gap:2px;margin-top:10px' });\nconst renderMembers = () => {\nlist.innerHTML = '';\nfor (const mem of g.members) {\nconst isCreator = mem.u === g.creator;\nlist.append(h('div', { class: 'member-row', onclick: () => { if (mem.u !== S.me.u) profileModal(mem.u); } },\navatar(mem.u, 38, mem.u),\nh('div', { class: 'who' },\nh('b', {}, mem.u === S.me.u ? '\u0634\u0645\u0627' : dnOf(mem.u), isCreator ? h('span', { class: 'badge b', style: 'margin-inline-start:6px', text: '\u0645\u062f\u06cc\u0631' }) : null),\nh('span', { text: '@' + mem.u + ' \u2022 \u0627\u0641\u0632\u0648\u062f\u0647 \u062a\u0648\u0633\u0637 @' + mem.by })),\nS.me.u === g.creator && mem.u !== S.me.u ? h('button', { class: 'btn danger', style: 'padding:5px 12px;font-size:12px', text: '\u0627\u062e\u0631\u0627\u062c', onclick: async (e) => {\ne.stopPropagation();\ntry { await api('/api/grp/kick', { method: 'POST', body: { gid, u: mem.u } }); await loadGroupInfo(gid, true); g = S.grpInfo.get(gid); renderMembers(); renderChatShell(); toast('\u0639\u0636\u0648 \u0627\u062e\u0631\u0627\u062c \u0634\u062f', 'ok'); } catch (e2) { toast(e2.message, 'err'); }\n} }) : null));\n}\n};\nrenderMembers();\nm.append(nameRow, h('div', { class: 'hint', style: 'margin-top:8px', text: '\u0633\u0627\u0632\u0646\u062f\u0647: @' + g.creator + ' \u2014 \u067e\u06cc\u0627\u0645\u200c\u0647\u0627\u06cc \u0627\u06cc\u0646 \u06af\u0631\u0648\u0647 \u0628\u0627 \u06a9\u0644\u06cc\u062f \u0645\u0634\u062a\u0631\u06a9 \u0631\u0645\u0632\u0646\u06af\u0627\u0631\u06cc \u0645\u06cc\u200c\u0634\u0648\u062f. \u0628\u0631\u0627\u06cc \u0645\u0634\u062e\u0635\u0627\u062a \u0647\u0631 \u0639\u0636\u0648 \u0631\u0648\u06cc \u0622\u0646 \u0628\u0632\u0646\u06cc\u062f.' }), list);\nconst addBox = h('div', { style: 'margin-top:12px' });\nuserPickerList(addBox, async (u) => {\ntry {\nconst key = await getGrpKey(gid);\nif (!key) throw new Error('\u06a9\u0644\u06cc\u062f \u06af\u0631\u0648\u0647 \u062f\u0631 \u062f\u0633\u062a\u0631\u0633 \u0646\u06cc\u0633\u062a');\nconst pk = await getPub(u.u);\nif (!pk) throw new Error('\u06a9\u0644\u06cc\u062f \u0639\u0645\u0648\u0645\u06cc \u06a9\u0627\u0631\u0628\u0631 \u06cc\u0627\u0641\u062a \u0646\u0634\u062f');\nconst wk = await Crypto.wrapGroupKeyFor(S.priv, pk, key);\nawait api('/api/grp/add', { method: 'POST', body: { gid, u: u.u, wk } });\nawait loadGroupInfo(gid, true); g = S.grpInfo.get(gid);\nrenderMembers(); renderChatShell();\ntoast('@' + u.u + ' \u0628\u0647 \u06af\u0631\u0648\u0647 \u0627\u0636\u0627\u0641\u0647 \u0634\u062f', 'ok');\n} catch (e) { toast(e.message, 'err'); }\n}, new Set(g.members.map(x => x.u)));\nconst actions = h('div', { class: 'modal-actions' });\nactions.append(h('button', { class: 'btn', text: '\u0628\u0633\u062a\u0646', onclick: () => { close(); if (S.active && S.active.id === gid) renderChatShell(); } }));\nif (S.me.u === g.creator) {\nactions.append(h('button', { class: 'btn danger', text: '\u062d\u0630\u0641 \u06a9\u0627\u0645\u0644 \u06af\u0631\u0648\u0647', onclick: async () => {\nif (!confirm('\u06af\u0631\u0648\u0647 \u0648 \u0647\u0645\u0647 \u067e\u06cc\u0627\u0645\u200c\u0647\u0627\u06cc \u0622\u0646 \u0628\u0631\u0627\u06cc \u0647\u0645\u06cc\u0634\u0647 \u062d\u0630\u0641 \u0634\u0648\u062f\u061f')) return;\ntry {\nlet total = 0, more = true;\nwhile (more) { const r = await api('/api/grp/delete', { method: 'POST', body: { gid } }); total += (r.deleted || 0); more = !!r.hasMore; }\nclose(); S.grpInfo.delete(gid); S.grpKeyCache.delete(gid); dropChatCache(gid); await refreshChats(); closeChat(); toast('\u06af\u0631\u0648\u0647 \u062d\u0630\u0641 \u0634\u062f (' + total + ' \u067e\u06cc\u0627\u0645)', 'ok');\n} catch (e) { toast(e.message, 'err'); }\n} }));\n} else {\nactions.append(h('button', { class: 'btn danger', text: '\u062e\u0631\u0648\u062c \u0627\u0632 \u06af\u0631\u0648\u0647', onclick: async () => {\nif (!confirm('\u0627\u0632 \u06af\u0631\u0648\u0647 \u062e\u0627\u0631\u062c \u0645\u06cc\u200c\u0634\u0648\u06cc\u062f\u061f \u062f\u06cc\u06af\u0631 \u067e\u06cc\u0627\u0645\u200c\u0647\u0627\u06cc \u0622\u0646 \u0631\u0627 \u0646\u062e\u0648\u0627\u0647\u06cc\u062f \u062f\u06cc\u062f.')) return;\ntry { await api('/api/grp/leave', { method: 'POST', body: { gid } }); close(); S.grpInfo.delete(gid); S.grpKeyCache.delete(gid); dropChatCache(gid); await refreshChats(); closeChat(); toast('\u0627\u0632 \u06af\u0631\u0648\u0647 \u062e\u0627\u0631\u062c \u0634\u062f\u06cc\u062f', 'ok'); } catch (e) { toast(e.message, 'err'); }\n} }));\n}\nm.append(h('div', { class: 'sec-title', text: '\u0627\u0641\u0632\u0648\u062f\u0646 \u0639\u0636\u0648 \u062c\u062f\u06cc\u062f (\u0647\u0631 \u0639\u0636\u0648 \u0645\u06cc\u200c\u062a\u0648\u0627\u0646\u062f \u0627\u0636\u0627\u0641\u0647 \u06a9\u0646\u062f)' }), addBox, actions);\n});\n}\n\nasync function profileModal(u) {\nlet p;\ntry { p = (await api('/api/user?u=' + encodeURIComponent(u))).user; } catch (e) { toast(e.message, 'err'); return; }\nS.dnCache.set(u, p.dn); S.seenMap.set(u, p.lastSeen || 0); persistDn();\nmodal('\u0645\u0634\u062e\u0635\u0627\u062a \u06a9\u0627\u0631\u0628\u0631', (m, close) => {\nm.append(h('div', { class: 'profile-head' },\navatar(p.dn, 64, p.u),\nh('div', { style: 'flex:1;min-width:0' },\nh('b', { style: 'font-size:17px', text: p.dn }),\nh('div', { class: 'hint', text: '@' + p.u, style: 'direction:ltr;text-align:right' }),\nh('div', { class: 'hint', text: fmtSeen(p.lastSeen) }))));\nif (p.bio) m.append(h('div', { class: 'unlock-note', text: p.bio }));\nm.append(h('div', { class: 'hint', style: 'margin-top:8px', text: '\u0639\u0636\u0648\u06cc\u062a: ' + fmtDay(p.created) }));\nconst actions = h('div', { class: 'modal-actions' });\nactions.append(h('button', { class: 'btn primary', text: '\u06af\u0641\u062a\u06af\u0648\u06cc \u062e\u0635\u0648\u0635\u06cc', onclick: () => { close(); openChat('dm', p.u, p.dn); } }));\nconst blocked = S.blocked.has(p.u);\nactions.append(h('button', { class: 'btn danger', text: blocked ? '\u0631\u0641\u0639 \u0645\u0633\u062f\u0648\u062f\u06cc' : '\u0645\u0633\u062f\u0648\u062f\u0633\u0627\u0632\u06cc', onclick: async () => {\ntry {\nawait api('/api/block', { method: 'POST', body: { u: p.u, on: !blocked } });\nif (blocked) S.blocked.delete(p.u); else S.blocked.add(p.u);\nclose();\ntoast(blocked ? '@' + p.u + ' \u0627\u0632 \u0645\u0633\u062f\u0648\u062f\u06cc \u062e\u0627\u0631\u062c \u0634\u062f' : '@' + p.u + ' \u0645\u0633\u062f\u0648\u062f \u0634\u062f\u061b \u067e\u06cc\u0627\u0645\u200c\u0647\u0627\u06cc \u0627\u0648 \u062f\u06cc\u06af\u0631 \u0628\u0647 \u0634\u0645\u0627 \u0646\u0645\u06cc\u200c\u0631\u0633\u062f', 'ok');\n} catch (e) { toast(e.message, 'err'); }\n} }));\nm.append(actions);\n});\n}\n\nfunction settingsModal() {\nmodal('\u062a\u0646\u0638\u06cc\u0645\u0627\u062a', (m, close) => {\n\nconst dn = h('input', { class: 'field', value: S.me.dn, placeholder: '\u0646\u0627\u0645 \u0646\u0645\u0627\u06cc\u0634\u06cc' });\nconst bio = h('input', { class: 'field', value: S.me.bio || '', placeholder: '\u062f\u0631\u0628\u0627\u0631\u0647 \u0645\u0646 (\u0627\u062e\u062a\u06cc\u0627\u0631\u06cc\u060c \u062d\u062f\u0627\u06a9\u062b\u0631 \u06f1\u06f4\u06f0 \u06a9\u0627\u0631\u0627\u06a9\u062a\u0631)' });\nm.append(h('div', { class: 'sec-title', text: '\u067e\u0631\u0648\u0641\u0627\u06cc\u0644 \u0645\u0646' }), dn, bio,\nh('button', { class: 'btn primary', style: 'margin-top:10px', text: '\u0630\u062e\u06cc\u0631\u0647 \u067e\u0631\u0648\u0641\u0627\u06cc\u0644', onclick: async () => {\ntry {\nconst r = await api('/api/profile', { method: 'POST', body: { dn: dn.value, bio: bio.value } });\nS.me = r.me; S.dnCache.set(S.me.u, S.me.dn); persistDn();\ntoast('\u067e\u0631\u0648\u0641\u0627\u06cc\u0644 \u0630\u062e\u06cc\u0631\u0647 \u0634\u062f', 'ok'); renderMain();\n} catch (e) { toast(e.message, 'err'); }\n} }));\n\nconst mkToggle = (label, val, onch) => {\nconst b = h('button', { class: 'btn', style: 'flex:1;font-size:12.5px', text: (val ? '\u2713 ' : '\u2717 ') + label, onclick: () => { onch(!val); mkToggle.update(); } });\nmkToggle.update = () => { b.textContent = (val ? '\u2713 ' : '\u2717 ') + label; };\nb._toggle = () => { val = !val; onch(val); mkToggle.update(); };\nb.addEventListener('click', () => mkToggle.update());\nreturn b;\n};\nconst rowT = h('div', { style: 'display:flex;gap:8px;margin-top:12px;flex-wrap:wrap' });\nconst mkTog = (label, get, set) => {\nconst b = h('button', { class: 'btn', style: 'flex:1;font-size:12.5px;min-width:130px' });\nconst paint = () => { b.textContent = (get() ? '\u2713 ' : '\u2717 ') + label; };\nb.onclick = () => { set(!get()); paint(); };\npaint();\nreturn b;\n};\nrowT.append(\nmkTog('\u0627\u0639\u0644\u0627\u0646 \u0645\u0631\u0648\u0631\u06af\u0631', () => S.notif, async (v) => {\nif (v && 'Notification' in window && Notification.permission !== 'granted') {\ntry { const p = await Notification.requestPermission(); if (p !== 'granted') { toast('\u0627\u062c\u0627\u0632\u0647 \u0627\u0639\u0644\u0627\u0646 \u062f\u0627\u062f\u0647 \u0646\u0634\u062f', 'err'); return; } } catch (e) {}\n}\nS.notif = v; localStorage.setItem('sm_notif', v ? '1' : '0');\ntoast(v ? '\u0627\u0639\u0644\u0627\u0646 \u0645\u0631\u0648\u0631\u06af\u0631 \u0641\u0639\u0627\u0644 \u0634\u062f' : '\u0627\u0639\u0644\u0627\u0646 \u0645\u0631\u0648\u0631\u06af\u0631 \u062e\u0627\u0645\u0648\u0634 \u0634\u062f', 'ok');\n}),\nmkTog('\u0635\u062f\u0627\u06cc \u067e\u06cc\u0627\u0645', () => S.sound, (v) => { S.sound = v; localStorage.setItem('sm_sound', v ? '1' : '0'); if (v) beep(); }),\nmkTog('\u062d\u0627\u0644\u062a \u0627\u0642\u062a\u0635\u0627\u062f\u06cc', () => S.economy, (v) => { S.economy = v; localStorage.setItem('sm_economy', v ? '1' : '0'); })\n);\nm.append(h('div', { class: 'sec-title', text: '\u062a\u0631\u062c\u06cc\u062d\u0627\u062a' }), rowT);\n\nconst oP = h('input', { class: 'field', type: 'password', placeholder: '\u0631\u0645\u0632 \u0641\u0639\u0644\u06cc', dir: 'ltr', style: 'text-align:left' });\nconst nP = h('input', { class: 'field', type: 'password', placeholder: '\u0631\u0645\u0632 \u062c\u062f\u06cc\u062f (\u062d\u062f\u0627\u0642\u0644 \u06f8 \u06a9\u0627\u0631\u0627\u06a9\u062a\u0631)', dir: 'ltr', style: 'text-align:left' });\nconst nP2 = h('input', { class: 'field', type: 'password', placeholder: '\u062a\u06a9\u0631\u0627\u0631 \u0631\u0645\u0632 \u062c\u062f\u06cc\u062f', dir: 'ltr', style: 'text-align:left' });\nm.append(h('div', { class: 'sec-title', text: '\u062a\u063a\u06cc\u06cc\u0631 \u0631\u0645\u0632 \u0639\u0628\u0648\u0631' }), oP, nP, nP2,\nh('button', { class: 'btn primary', style: 'margin-top:10px', text: '\u062a\u063a\u06cc\u06cc\u0631 \u0631\u0645\u0632', onclick: async () => {\ntry {\nif (nP.value.length < 8) throw new Error('\u0631\u0645\u0632 \u062c\u062f\u06cc\u062f \u0628\u0627\u06cc\u062f \u062d\u062f\u0627\u0642\u0644 \u06f8 \u06a9\u0627\u0631\u0627\u06a9\u062a\u0631 \u0628\u0627\u0634\u062f');\nif (nP.value !== nP2.value) throw new Error('\u062a\u06a9\u0631\u0627\u0631 \u0631\u0645\u0632 \u0645\u0637\u0627\u0628\u0642\u062a \u0646\u062f\u0627\u0631\u062f');\nif (!S.privJwk) throw new Error('\u06a9\u0644\u06cc\u062f \u062e\u0635\u0648\u0635\u06cc \u0628\u0627\u0632\u06af\u0634\u0627\u06cc\u06cc \u0646\u0634\u062f\u0647\u061b \u0627\u0628\u062a\u062f\u0627 \u0628\u0627 \u0631\u0645\u0632 \u0648\u0627\u0631\u062f \u0634\u0648\u06cc\u062f');\nconst oldAh = await Crypto.authHash(S.me.u, oP.value);\nconst newAh = await Crypto.authHash(S.me.u, nP.value);\nawait api('/api/password', { method: 'POST', body: { oldAh, newAh } });\nawait Crypto.savePrivateWithBits(S.me.u, S.privBits, S.privJwk);\noP.value = nP.value = nP2.value = '';\ntoast('\u0631\u0645\u0632 \u062a\u063a\u06cc\u06cc\u0631 \u06a9\u0631\u062f \u0648 \u0646\u0634\u0633\u062a\u200c\u0647\u0627\u06cc \u062f\u06cc\u06af\u0631 \u062f\u0633\u062a\u06af\u0627\u0647\u200c\u0647\u0627 \u0628\u0627\u0637\u0644 \u0634\u062f', 'ok');\n} catch (e) { toast(e.message, 'err'); }\n} }));\n\nconst danger = h('div', { class: 'modal-actions' });\ndanger.append(h('button', { class: 'btn', text: '\u062e\u0631\u0648\u062c \u0627\u0632 \u0647\u0645\u0647 \u062f\u0633\u062a\u06af\u0627\u0647\u200c\u0647\u0627', onclick: async () => {\ntry { await api('/api/logout-all', { method: 'POST', body: {} }); toast('\u0646\u0634\u0633\u062a\u200c\u0647\u0627\u06cc \u062f\u06cc\u06af\u0631 \u0628\u0627\u0637\u0644 \u0634\u062f', 'ok'); } catch (e) { toast(e.message, 'err'); }\n} }));\ndanger.append(h('button', { class: 'btn danger', text: '\u062d\u0630\u0641 \u06a9\u0627\u0645\u0644 \u062d\u0633\u0627\u0628 \u0645\u0646', onclick: async () => {\nconst pw = prompt('\u0628\u0631\u0627\u06cc \u062d\u0630\u0641 \u06a9\u0627\u0645\u0644 \u062d\u0633\u0627\u0628\u060c \u0631\u0645\u0632 \u0639\u0628\u0648\u0631 \u062e\u0648\u062f \u0631\u0627 \u0648\u0627\u0631\u062f \u06a9\u0646\u06cc\u062f:');\nif (pw === null) return;\ntry {\nconst ah = await Crypto.authHash(S.me.u, pw);\nawait api('/api/account/delete', { method: 'POST', body: { ah } });\nlocalStorage.removeItem('sm_token');\nlocation.reload();\n} catch (e) { toast(e.message, 'err'); }\n} }));\nm.append(h('div', { class: 'sec-title', text: '\u062d\u0633\u0627\u0628 \u0648 \u0627\u0645\u0646\u06cc\u062a' }), danger);\nm.append(h('div', { class: 'modal-actions' }, h('button', { class: 'btn', text: '\u0628\u0633\u062a\u0646', onclick: close })));\n});\n}\nasync function renderAdmin() {\n$app.innerHTML = '';\nconst wrap = h('div', { class: 'admin-wrap' });\nconst inner = h('div', { class: 'admin-inner' });\nwrap.append(inner);\n$app.append(wrap);\n\nconst backBtn = h('button', { class: 'btn', onclick: () => { location.assign('/'); } }, icon('back'), h('span', { text: '\u0628\u0627\u0632\u06af\u0634\u062a \u0628\u0647 \u067e\u06cc\u0627\u0645\u200c\u0631\u0633\u0627\u0646' }));\nconst head = h('div', { class: 'glass admin-head' },\nlogoEl(44),\nh('div', { style: 'flex:1' },\nh('h2', { text: '\u067e\u0646\u0644 \u0645\u062f\u06cc\u0631\u06cc\u062a \u2014 ' + (S.cfg.serverName || 'S-Massenger') }),\nh('div', { class: 'hint', text: '\u0627\u0645\u0646\u06cc\u062a: \u0645\u062f\u06cc\u0631 \u0641\u0642\u0637 \u00ab\u0645\u062a\u0627\u062f\u06cc\u062a\u0627 \u0648 \u0645\u062a\u0646 \u0631\u0645\u0632\u0634\u062f\u0647\u00bb \u0631\u0627 \u0645\u06cc\u200c\u0628\u06cc\u0646\u062f\u061b \u0645\u062d\u062a\u0648\u0627\u06cc \u067e\u06cc\u0627\u0645\u200c\u0647\u0627 \u0647\u06cc\u0686\u200c\u0648\u0642\u062a \u0642\u0627\u0628\u0644 \u062e\u0648\u0627\u0646\u062f\u0646 \u0646\u06cc\u0633\u062a.' })),\nbackBtn);\ninner.append(head);\n\ntry {\n\nconst st = (await api('/api/admin/stats')).stats;\nconst card = (n, l) => h('div', { class: 'glass card' }, h('div', { class: 'num', text: String(n) }), h('div', { class: 'lbl2', text: l }));\ninner.append(h('div', { class: 'cards' },\ncard(st.users, '\u06a9\u0627\u0631\u0628\u0631 \u062b\u0628\u062a\u200c\u0634\u062f\u0647'), card(st.admins, '\u0645\u062f\u06cc\u0631 \u0633\u06cc\u0633\u062a\u0645'),\ncard(st.groups, '\u06af\u0631\u0648\u0647'), card(st.msgs, '\u067e\u06cc\u0627\u0645 \u0630\u062e\u06cc\u0631\u0647\u200c\u0634\u062f\u0647'),\ncard(st.invites, '\u06a9\u062f \u062f\u0639\u0648\u062a'), card(st.sessions, '\u0646\u0634\u0633\u062a \u0641\u0639\u0627\u0644')));\ninner.append(h('div', { class: 'glass panel', style: 'display:flex;gap:14px;flex-wrap:wrap;align-items:center;font-size:13px' },\nh('span', { class: 'badge b', text: '\u0646\u0633\u062e\u0647 ' + st.ver }),\nh('span', { class: 'badge g', text: '\u062a\u0648\u0633\u0639\u0647\u200c\u062f\u0647\u0646\u062f\u0647: ' + st.dev }),\nh('span', { class: 'badge y', text: '\u0630\u062e\u06cc\u0631\u0647\u200c\u0633\u0627\u0632\u06cc: Cloudflare KV (\u067e\u0644\u0646 \u0631\u0627\u06cc\u06af\u0627\u0646)' })));\n\nconst cfg = (await api('/api/admin/config')).cfg;\nconst anText = h('textarea', { class: 'field', rows: '2', placeholder: '\u0645\u062a\u0646 \u0627\u0639\u0644\u0627\u0646 \u0628\u0631\u0627\u06cc \u0647\u0645\u0647 \u06a9\u0627\u0631\u0628\u0631\u0627\u0646 (\u062e\u0627\u0644\u06cc = \u062d\u0630\u0641 \u0627\u0639\u0644\u0627\u0646)' });\nanText.value = cfg.announce || '';\nconst srvName = h('input', { class: 'field', value: cfg.serverName || '' });\nconst maxLen = h('input', { class: 'field', type: 'number', value: String(cfg.maxMsgLen || 8000), min: '200', max: '16384' });\nconst cfgMsg = h('div', { class: 'hint' });\ninner.append(h('div', { class: 'glass panel' },\nh('h3', {}, icon('info'), '\u0627\u0639\u0644\u0627\u0646 \u0633\u0631\u0627\u0633\u0631\u06cc \u0648 \u062a\u0646\u0638\u06cc\u0645\u0627\u062a \u0633\u0631\u0648\u0631'),\nh('label', { class: 'lbl', text: '\u0627\u0639\u0644\u0627\u0646 \u0645\u062f\u06cc\u0631 (\u0628\u0631\u0627\u06cc \u0647\u0645\u0647 \u06a9\u0627\u0631\u0628\u0631\u0627\u0646 \u0646\u0645\u0627\u06cc\u0634 \u062f\u0627\u062f\u0647 \u0645\u06cc\u200c\u0634\u0648\u062f)' }), anText,\nh('div', { class: 'grid2', style: 'margin-top:4px' },\nh('div', {}, h('label', { class: 'lbl', text: '\u0646\u0627\u0645 \u0633\u0631\u0648\u0631' }), srvName),\nh('div', {}, h('label', { class: 'lbl', text: '\u062d\u062f\u0627\u06a9\u062b\u0631 \u0637\u0648\u0644 \u067e\u06cc\u0627\u0645 \u0645\u062a\u0646\u06cc \u0631\u0645\u0632 (\u06a9\u0627\u0631\u0627\u06a9\u062a\u0631 base64)' }), maxLen)),\nh('div', { style: 'margin-top:12px;display:flex;gap:8px' },\nh('button', { class: 'btn primary', text: '\u0630\u062e\u06cc\u0631\u0647 \u062a\u0646\u0638\u06cc\u0645\u0627\u062a', onclick: async () => {\ntry {\nawait api('/api/admin/config', { method: 'POST', body: { announce: anText.value, serverName: srvName.value, maxMsgLen: Number(maxLen.value) } });\ncfgMsg.textContent = '\u0630\u062e\u06cc\u0631\u0647 \u0634\u062f \u2713'; cfgMsg.style.color = '#4ade80';\n} catch (e) { cfgMsg.textContent = e.message; cfgMsg.style.color = '#f87171'; }\n} }),\nh('button', { class: 'btn danger', text: '\u062d\u0630\u0641 \u0627\u0639\u0644\u0627\u0646', onclick: async () => {\ntry { anText.value = ''; await api('/api/admin/config', { method: 'POST', body: { announce: '' } }); cfgMsg.textContent = '\u0627\u0639\u0644\u0627\u0646 \u062d\u0630\u0641 \u0634\u062f \u2713'; cfgMsg.style.color = '#4ade80'; } catch (e) { cfgMsg.textContent = e.message; }\n} }),\ncfgMsg)));\n\nconst invTable = h('tbody');\nconst invUses = h('input', { class: 'field', type: 'number', value: '1', min: '1', max: '100', style: 'width:90px' });\nconst invDays = h('input', { class: 'field', type: 'number', value: '7', min: '0', max: '365', style: 'width:90px' });\nasync function loadInvites() {\ninvTable.innerHTML = '';\nconst list = (await api('/api/admin/invites')).invites;\nif (!list.length) invTable.append(h('tr', {}, h('td', { colspan: '6', class: 'muted', text: '\u0647\u0646\u0648\u0632 \u06a9\u062f\u06cc \u0633\u0627\u062e\u062a\u0647 \u0646\u0634\u062f\u0647 \u2014 \u0628\u0627 \u0641\u0631\u0645 \u0628\u0627\u0644\u0627 \u0627\u0648\u0644\u06cc\u0646 \u06a9\u062f \u0631\u0627 \u0628\u0633\u0627\u0632\u06cc\u062f.' })));\nfor (const v of list) {\nconst usedUp = v.uses < 1;\ninvTable.append(h('tr', {},\nh('td', {}, h('code', { text: v.code })),\nh('td', { text: String(v.uses) + ' \u0628\u0627\u0642\u06cc\u200c\u0645\u0627\u0646\u062f\u0647' }),\nh('td', { text: v.exp ? fmtDay(v.exp) : '\u0628\u062f\u0648\u0646 \u0627\u0646\u0642\u0636\u0627' }),\nh('td', { text: v.usedBy ? '@' + v.usedBy : '\u2014' }),\nh('td', {}, usedUp ? h('span', { class: 'badge r', text: '\u062a\u0645\u0627\u0645/\u0628\u0627\u0637\u0644' }) : h('span', { class: 'badge g', text: '\u0641\u0639\u0627\u0644' })),\nh('td', {}, h('button', { class: 'btn danger', style: 'padding:4px 12px;font-size:12px', text: '\u0627\u0628\u0637\u0627\u0644', disabled: usedUp ? '' : null, onclick: async () => {\ntry { await api('/api/admin/invites/revoke', { method: 'POST', body: { code: v.code } }); loadInvites(); } catch (e) { toast(e.message, 'err'); }\n} }))));\n}\n}\ninner.append(h('div', { class: 'glass panel' },\nh('h3', {}, icon('plus'), '\u06a9\u062f\u0647\u0627\u06cc \u062f\u0639\u0648\u062a (\u062b\u0628\u062a\u200c\u0646\u0627\u0645 \u0641\u0642\u0637 \u0628\u0627 \u06a9\u062f \u0645\u0645\u06a9\u0646 \u0627\u0633\u062a)'),\nh('div', { class: 'codebar' },\nh('span', { class: 'muted', text: '\u0638\u0631\u0641\u06cc\u062a:' }), invUses,\nh('span', { class: 'muted', text: '\u0627\u0646\u0642\u0636\u0627 (\u0631\u0648\u0632\u060c \u06f0=\u0628\u06cc\u200c\u0646\u0647\u0627\u06cc\u062a):' }), invDays,\nh('button', { class: 'btn primary', text: '\u0633\u0627\u062e\u062a \u06a9\u062f \u062c\u062f\u06cc\u062f', onclick: async () => {\ntry {\nconst r = await api('/api/admin/invites/create', { method: 'POST', body: { uses: Number(invUses.value), days: Number(invDays.value) } });\nawait navigator.clipboard.writeText(r.invite.code).catch(() => {});\ntoast('\u06a9\u062f \u0633\u0627\u062e\u062a\u0647 \u0634\u062f: ' + r.invite.code, 'ok');\nloadInvites();\n} catch (e) { toast(e.message, 'err'); }\n} })),\nh('div', { class: 'hint', style: 'margin-top:8px', text: '\u06a9\u062f \u0633\u0627\u062e\u062a\u0647\u200c\u0634\u062f\u0647 \u062f\u0631 \u06a9\u0644\u06cc\u067e\u200c\u0628\u0648\u0631\u062f \u0647\u0645 \u06a9\u067e\u06cc \u0645\u06cc\u200c\u0634\u0648\u062f. \u0647\u0631 \u06a9\u062f \u0628\u0647 \u062a\u0639\u062f\u0627\u062f \u00ab\u0638\u0631\u0641\u06cc\u062a\u00bb \u0642\u0627\u0628\u0644 \u0627\u0633\u062a\u0641\u0627\u062f\u0647 \u0627\u0633\u062a.' }),\nh('div', { class: 'tbl-wrap', style: 'margin-top:12px' },\nh('table', { class: 'tbl' },\nh('thead', {}, h('tr', {}, h('th', { text: '\u06a9\u062f' }), h('th', { text: '\u0638\u0631\u0641\u06cc\u062a' }), h('th', { text: '\u0627\u0646\u0642\u0636\u0627' }), h('th', { text: '\u0627\u0633\u062a\u0641\u0627\u062f\u0647\u200c\u06a9\u0646\u0646\u062f\u0647' }), h('th', { text: '\u0648\u0636\u0639\u06cc\u062a' }), h('th', { text: '' }))),\ninvTable))));\nloadInvites();\n\nlet userPage = 0;\nconst usersBody = h('tbody');\nconst pageInfo = h('span', { class: 'hint' });\nasync function loadUsers() {\nusersBody.innerHTML = '';\nconst r = (await api('/api/admin/users?page=' + userPage));\npageInfo.textContent = '\u0635\u0641\u062d\u0647 ' + (userPage + 1) + ' \u0627\u0632 \u06a9\u0627\u0631\u0628\u0631\u0627\u0646 \u2014 ' + r.total + ' \u062d\u0633\u0627\u0628';\nfor (const u of r.users) {\nusersBody.append(h('tr', {},\nh('td', {}, h('b', { text: u.dn }), h('span', { class: 'muted', text: '  @' + u.u })),\nh('td', { text: fmtDay(u.created) }),\nh('td', { text: fmtSeen(u.lastSeen) }),\nh('td', {}, u.admin ? h('span', { class: 'badge b', text: '\u0645\u062f\u06cc\u0631' }) : h('span', { class: 'badge y', text: '\u06a9\u0627\u0631\u0628\u0631' })),\nh('td', {}, u.banned ? h('span', { class: 'badge r', text: '\u0645\u0633\u062f\u0648\u062f' }) : h('span', { class: 'badge g', text: '\u0633\u0627\u0644\u0645' })),\nh('td', { style: 'display:flex;gap:6px;flex-wrap:wrap' },\nh('button', { class: 'btn', style: 'padding:4px 10px;font-size:12px', text: u.banned ? '\u0631\u0641\u0639 \u0645\u0633\u062f\u0648\u062f\u06cc' : '\u0645\u0633\u062f\u0648\u062f\u0633\u0627\u0632\u06cc', onclick: async () => {\ntry { await api('/api/admin/user/update', { method: 'POST', body: { u: u.u, banned: !u.banned } }); loadUsers(); } catch (e) { toast(e.message, 'err'); }\n} }),\nh('button', { class: 'btn', style: 'padding:4px 10px;font-size:12px', text: u.admin ? '\u0633\u0644\u0628 \u0645\u062f\u06cc\u0631\u06cc\u062a' : '\u0627\u0631\u062a\u0642\u0627 \u0628\u0647 \u0645\u062f\u06cc\u0631', onclick: async () => {\ntry { await api('/api/admin/user/update', { method: 'POST', body: { u: u.u, admin: !u.admin } }); loadUsers(); } catch (e) { toast(e.message, 'err'); }\n} }),\nh('button', { class: 'btn', style: 'padding:4px 10px;font-size:12px', text: '\u067e\u0627\u06a9\u0633\u0627\u0632\u06cc \u067e\u06cc\u0627\u0645\u200c\u0647\u0627', title: '\u062d\u0630\u0641 \u0647\u0645\u0647 \u067e\u06cc\u0627\u0645\u200c\u0647\u0627\u06cc \u0627\u06cc\u0646 \u06a9\u0627\u0631\u0628\u0631', onclick: async () => {\nif (!confirm('\u0647\u0645\u0647 \u067e\u06cc\u0627\u0645\u200c\u0647\u0627\u06cc \u0631\u0645\u0632\u0634\u062f\u0647 @' + u.u + ' \u0627\u0632 \u0647\u0645\u0647 \u06af\u0641\u062a\u06af\u0648\u0647\u0627 \u062d\u0630\u0641 \u0634\u0648\u062f\u061f (\u0686\u0646\u062f \u062b\u0627\u0646\u06cc\u0647 \u0637\u0648\u0644 \u0645\u06cc\u200c\u06a9\u0634\u062f)')) return;\ntry {\nlet total = 0, more = true, cursor = '';\nwhile (more) { const rr = await api('/api/admin/user/purge', { method: 'POST', body: { u: u.u, after: cursor } }); total += rr.deleted; cursor = rr.next || ''; more = !!rr.hasMore; }\ntoast(total + ' \u067e\u06cc\u0627\u0645 \u0627\u06cc\u0646 \u06a9\u0627\u0631\u0628\u0631 \u067e\u0627\u06a9\u0633\u0627\u0632\u06cc \u0634\u062f', 'ok');\n} catch (e) { toast(e.message, 'err'); }\n} }),\nh('button', { class: 'btn danger', style: 'padding:4px 10px;font-size:12px', text: '\u062d\u0630\u0641', onclick: async () => {\nif (!confirm('\u062d\u0633\u0627\u0628 @' + u.u + ' \u062d\u0630\u0641 \u0634\u0648\u062f\u061f \u067e\u06cc\u0627\u0645\u200c\u0647\u0627\u06cc \u0627\u0648 \u062d\u0630\u0641 \u0646\u0645\u06cc\u200c\u0634\u0648\u0646\u062f \u0648\u0644\u06cc \u062f\u06cc\u06af\u0631 \u0648\u0627\u0631\u062f \u0646\u0645\u06cc\u200c\u0634\u0648\u062f.')) return;\ntry { await api('/api/admin/user/delete', { method: 'POST', body: { u: u.u } }); loadUsers(); } catch (e) { toast(e.message, 'err'); }\n} }))));\n}\nprevBtn.disabled = userPage === 0;\nnextBtn.disabled = !r.hasMore;\n}\nconst prevBtn = h('button', { class: 'btn', style: 'padding:4px 12px;font-size:12px', text: '\u0635\u0641\u062d\u0647 \u0642\u0628\u0644', onclick: () => { userPage = Math.max(0, userPage - 1); loadUsers(); } });\nconst nextBtn = h('button', { class: 'btn', style: 'padding:4px 12px;font-size:12px', text: '\u0635\u0641\u062d\u0647 \u0628\u0639\u062f', onclick: () => { userPage++; loadUsers(); } });\ninner.append(h('div', { class: 'glass panel' },\nh('h3', {}, icon('users'), '\u06a9\u0627\u0631\u0628\u0631\u0627\u0646'),\nh('div', { style: 'display:flex;gap:10px;align-items:center;margin-bottom:10px' }, pageInfo, h('span', { style: 'flex:1' }), prevBtn, nextBtn),\nh('div', { class: 'tbl-wrap' },\nh('table', { class: 'tbl' },\nh('thead', {}, h('tr', {}, h('th', { text: '\u06a9\u0627\u0631\u0628\u0631' }), h('th', { text: '\u0639\u0636\u0648\u06cc\u062a' }), h('th', { text: '\u062d\u0636\u0648\u0631' }), h('th', { text: '\u0646\u0642\u0634' }), h('th', { text: '\u0648\u0636\u0639\u06cc\u062a' }), h('th', { text: '\u0639\u0645\u0644\u06cc\u0627\u062a' }))),\nusersBody))));\nloadUsers();\n\nconst chatsBody = h('tbody');\nasync function loadChats() {\nchatsBody.innerHTML = '';\nconst r = (await api('/api/admin/chats'));\nconst list = r.chats || [];\nif (!list.length) chatsBody.append(h('tr', {}, h('td', { colspan: '4', class: 'muted', text: '\u0647\u0646\u0648\u0632 \u06af\u0641\u062a\u06af\u0648\u06cc\u06cc \u0648\u062c\u0648\u062f \u0646\u062f\u0627\u0631\u062f.' })));\nif (r.countedCapped) chatsBody.append(h('tr', {}, h('td', { colspan: '4', class: 'muted', text: '\u26a0 \u0628\u06cc\u0634 \u0627\u0632 \u06f2\u06f0\u06f0\u06f0 \u067e\u06cc\u0627\u0645 \u0648\u062c\u0648\u062f \u062f\u0627\u0631\u062f\u061b \u0622\u0645\u0627\u0631 \u062a\u0627 \u0633\u0642\u0641 \u0634\u0645\u0627\u0631\u0634 \u0634\u062f\u0647 \u0627\u0633\u062a.' })));\nfor (const c of list) {\nconst label = c.cid.startsWith('dm:') ? '\u062e\u0635\u0648\u0635\u06cc \u2014 ' + c.cid.slice(3).split('|').map(x => dnOf(x)).join(' \u21c4 ')\n: '\u06af\u0631\u0648\u0647 \u2014 ' + (c.name || c.cid);\nchatsBody.append(h('tr', {},\nh('td', { text: label }),\nh('td', { text: String(c.n) }),\nh('td', { text: fmtRel(c.last) }),\nh('td', { style: 'display:flex;gap:6px' },\nh('button', { class: 'btn', style: 'padding:4px 10px;font-size:12px', text: '\u0645\u0634\u0627\u0647\u062f\u0647 \u0631\u0645\u0632\u0646\u06af\u0627\u0631\u06cc', onclick: async () => {\nconst rr = await api('/api/admin/chat?cid=' + encodeURIComponent(c.cid));\nmodal('\u0645\u062a\u0627\u062f\u06cc\u062a\u0627\u06cc \u06af\u0641\u062a\u06af\u0648 \u2014 ' + c.cid, (mm, close) => {\nmm.append(h('div', { class: 'hint', text: '\u0645\u062d\u062a\u0648\u0627 \u0628\u0647 \u062f\u0644\u06cc\u0644 \u0631\u0645\u0632\u0646\u06af\u0627\u0631\u06cc \u0633\u0631\u062a\u0627\u0633\u0631\u06cc \u0642\u0627\u0628\u0644 \u062e\u0648\u0627\u0646\u062f\u0646 \u0646\u06cc\u0633\u062a\u061b \u0641\u0642\u0637 \u0641\u0631\u0633\u062a\u0646\u062f\u0647\u060c \u0632\u0645\u0627\u0646 \u0648 \u0645\u062a\u0646 \u0631\u0645\u0632 \u0646\u0645\u0627\u06cc\u0634 \u062f\u0627\u062f\u0647 \u0645\u06cc\u200c\u0634\u0648\u062f.' }));\nconst b = h('tbody');\nfor (const mm2 of rr.msgs.slice(-40)) {\nb.append(h('tr', {}, h('td', { text: '@' + mm2.f }), h('td', { text: fmtTime(mm2.ts) }),\nh('td', { class: 'wrapy' }, h('code', { text: (mm2.ct || '').slice(0, 46) + '\u2026' }))));\n}\nmm.append(h('div', { class: 'tbl-wrap' }, h('table', { class: 'tbl' },\nh('thead', {}, h('tr', {}, h('th', { text: '\u0641\u0631\u0633\u062a\u0646\u062f\u0647' }), h('th', { text: '\u0632\u0645\u0627\u0646' }), h('th', { text: '\u0645\u062a\u0646 \u0631\u0645\u0632 (\u0646\u0645\u0648\u0646\u0647)' }))), b)));\nmm.append(h('div', { class: 'modal-actions' }, h('button', { class: 'btn', text: '\u0628\u0633\u062a\u0646', onclick: close })));\n});\n} }),\nh('button', { class: 'btn danger', style: 'padding:4px 10px;font-size:12px', text: '\u062d\u0630\u0641 \u06af\u0641\u062a\u06af\u0648', onclick: async () => {\nif (!confirm('\u0647\u0645\u0647 \u067e\u06cc\u0627\u0645\u200c\u0647\u0627\u06cc \u0627\u06cc\u0646 \u06af\u0641\u062a\u06af\u0648 \u062d\u0630\u0641 \u0634\u0648\u0646\u062f\u061f')) return;\ntry {\nlet total = 0, more = true;\nwhile (more) { const rr = await api('/api/admin/chat/delete', { method: 'POST', body: { cid: c.cid } }); total += rr.deleted; more = !!rr.hasMore; }\ntoast(total + ' \u067e\u06cc\u0627\u0645 \u062d\u0630\u0641 \u0634\u062f', 'ok'); loadChats();\n} catch (e) { toast(e.message, 'err'); }\n} }))));\n}\n}\ninner.append(h('div', { class: 'glass panel' },\nh('h3', {}, icon('lock'), '\u06af\u0641\u062a\u06af\u0648\u0647\u0627 (\u0645\u062a\u0627\u062f\u06cc\u062a\u0627)'),\nh('div', { class: 'tbl-wrap' },\nh('table', { class: 'tbl' },\nh('thead', {}, h('tr', {}, h('th', { text: '\u06af\u0641\u062a\u06af\u0648' }), h('th', { text: '\u062a\u0639\u062f\u0627\u062f \u067e\u06cc\u0627\u0645' }), h('th', { text: '\u0622\u062e\u0631\u06cc\u0646 \u0641\u0639\u0627\u0644\u06cc\u062a' }), h('th', { text: '\u0639\u0645\u0644\u06cc\u0627\u062a' }))),\nchatsBody))));\nloadChats();\n\nconst wipeInput = h('input', { class: 'field', placeholder: '\u0628\u0631\u0627\u06cc \u062a\u0623\u06cc\u06cc\u062f \u0628\u0646\u0648\u06cc\u0633\u06cc\u062f: YES-DELETE-ALL', dir: 'ltr', style: 'text-align:left;max-width:320px' });\ninner.append(h('div', { class: 'glass panel danger-zone' },\nh('h3', { style: 'color:#f87171' }, icon('info'), '\u26a0 \u0645\u0646\u0637\u0642\u0647 \u062e\u0637\u0631'),\nh('div', { class: 'hint', text: '\u067e\u0627\u06a9\u200c\u0633\u0627\u0632\u06cc \u06a9\u0627\u0645\u0644: \u0647\u0645\u0647 \u06a9\u0627\u0631\u0628\u0631\u0627\u0646\u060c \u06af\u0631\u0648\u0647\u200c\u0647\u0627\u060c \u067e\u06cc\u0627\u0645\u200c\u0647\u0627 \u0648 \u06a9\u062f\u0647\u0627\u06cc \u062f\u0639\u0648\u062a \u0628\u0631\u0627\u06cc \u0647\u0645\u06cc\u0634\u0647 \u062d\u0630\u0641 \u0645\u06cc\u200c\u0634\u0648\u0646\u062f \u0648 \u0642\u0627\u0628\u0644 \u0628\u0627\u0632\u06af\u0634\u062a \u0646\u06cc\u0633\u062a\u0646\u062f. \u0641\u0631\u0627\u06cc\u0646\u062f \u0628\u0647\u200c\u0635\u0648\u0631\u062a \u062f\u0633\u062a\u0647\u200c\u0627\u06cc \u062a\u0627 \u0627\u062a\u0645\u0627\u0645 \u062a\u06a9\u0631\u0627\u0631 \u0645\u06cc\u200c\u0634\u0648\u062f.' }),\nh('div', { class: 'codebar', style: 'margin-top:12px' }, wipeInput,\nh('button', { class: 'btn danger', text: '\u067e\u0627\u06a9\u200c\u0633\u0627\u0632\u06cc \u06a9\u0627\u0645\u0644 \u0633\u0631\u0648\u0631', onclick: async () => {\nif (!confirm('\u0645\u0637\u0645\u0626\u0646 \u0647\u0633\u062a\u06cc\u062f\u061f \u0647\u0645\u0647\u200c\u0686\u06cc\u0632 \u062d\u0630\u0641 \u062e\u0648\u0627\u0647\u062f \u0634\u062f!')) return;\ntry {\nlet total = 0, more = true;\nwhile (more) { const r = await api('/api/admin/wipe', { method: 'POST', body: { confirm: wipeInput.value } }); total += r.deleted; more = !!r.hasMore; }\ntoast(total + ' \u06a9\u0644\u06cc\u062f \u062d\u0630\u0641 \u0634\u062f\u061b \u0635\u0641\u062d\u0647 \u062f\u0648\u0628\u0627\u0631\u0647 \u0628\u0627\u0631\u06af\u0630\u0627\u0631\u06cc \u0645\u06cc\u200c\u0634\u0648\u062f', 'ok');\nsetTimeout(() => location.reload(), 1200);\n} catch (e) { toast(e.message, 'err'); }\n} }))));\n} catch (e) {\ninner.append(h('div', { class: 'glass panel' }, h('div', { class: 'err', text: '\u062e\u0637\u0627 \u062f\u0631 \u0628\u0627\u0631\u06af\u0630\u0627\u0631\u06cc \u067e\u0646\u0644: ' + e.message })));\n}\n}\n\nfunction unlockModal(onDone) {\nmodal('\u0648\u0631\u0648\u062f \u0631\u0645\u0632 \u0628\u0631\u0627\u06cc \u0631\u0645\u0632\u06af\u0634\u0627\u06cc\u06cc \u067e\u06cc\u0627\u0645\u200c\u0647\u0627', (m, close) => {\nm.append(h('div', { style: 'text-align:center;margin-top:6px' }, logoEl(52)));\nm.append(h('div', { class: 'unlock-note',\ntext: '\u06a9\u0644\u06cc\u062f \u062e\u0635\u0648\u0635\u06cc\u0650 \u0631\u0645\u0632\u0646\u06af\u0627\u0631\u06cc \u0628\u0627 \u0631\u0645\u0632 \u0639\u0628\u0648\u0631 \u0634\u0645\u0627 \u0642\u0641\u0644 \u0634\u062f\u0647 \u0627\u0633\u062a. \u0628\u0631\u0627\u06cc \u062e\u0648\u0627\u0646\u062f\u0646 \u067e\u06cc\u0627\u0645\u200c\u0647\u0627 \u0631\u0645\u0632\u062a\u0627\u0646 \u0631\u0627 \u0648\u0627\u0631\u062f \u06a9\u0646\u06cc\u062f. (\u0627\u06cc\u0646 \u0645\u0631\u062d\u0644\u0647 \u0628\u0639\u062f \u0627\u0632 \u0628\u0633\u062a\u0646 \u06a9\u0627\u0645\u0644 \u0645\u0631\u0648\u0631\u06af\u0631 \u0644\u0627\u0632\u0645 \u0645\u06cc\u200c\u0634\u0648\u062f)' }));\nconst pw = h('input', { class: 'field', type: 'password', placeholder: '\u0631\u0645\u0632 \u0639\u0628\u0648\u0631', dir: 'ltr', style: 'text-align:left', autocomplete: 'current-password' });\nconst err = h('div', { class: 'err' });\nconst go = h('button', { class: 'btn primary', text: '\u0628\u0627\u0632\u06a9\u0631\u062f\u0646 \u0642\u0641\u0644', style: 'width:100%;margin-top:6px' });\nconst submit = async () => {\nerr.textContent = '';\ngo.disabled = true; go.textContent = '\u062f\u0631 \u062d\u0627\u0644 \u0628\u0627\u0632\u06af\u0634\u0627\u06cc\u06cc\u2026';\ntry {\nconst privJwk = await Crypto.loadPrivate(S.me.u, { pw: pw.value });\nif (!privJwk) throw new Error('\u06a9\u0644\u06cc\u062f \u062e\u0635\u0648\u0635\u06cc \u0627\u06cc\u0646 \u062d\u0633\u0627\u0628 \u062f\u0631 \u0627\u06cc\u0646 \u0645\u0631\u0648\u0631\u06af\u0631 \u0630\u062e\u06cc\u0631\u0647 \u0646\u0634\u062f\u0647 \u0627\u0633\u062a\u061b \u062f\u0631 \u0647\u0645\u0627\u0646 \u0645\u0631\u0648\u0631\u06af\u0631\u0650 \u062b\u0628\u062a\u200c\u0646\u0627\u0645 \u0648\u0627\u0631\u062f \u0634\u0648\u06cc\u062f.');\nS.priv = await Crypto.importPriv(privJwk);\nS.privJwk = privJwk;\nS.privBits = b64e(await Crypto.wrapBits(S.me.u, pw.value));\nsessionStorage.setItem('sm_wk_' + S.me.u, S.privBits);\nclose();\ntoast('\u067e\u06cc\u0627\u0645\u200c\u0647\u0627 \u0642\u0627\u0628\u0644 \u0631\u0645\u0632\u06af\u0634\u0627\u06cc\u06cc \u0647\u0633\u062a\u0646\u062f \u2713', 'ok');\nonDone();\n} catch (e) {\nerr.textContent = e.message || '\u0631\u0645\u0632 \u0639\u0628\u0648\u0631 \u0627\u0634\u062a\u0628\u0627\u0647 \u0627\u0633\u062a';\ngo.disabled = false; go.textContent = '\u0628\u0627\u0632\u06a9\u0631\u062f\u0646 \u0642\u0641\u0644';\n}\n};\ngo.onclick = submit;\npw.addEventListener('keydown', (e) => { if (e.key === 'Enter') submit(); });\nm.append(pw, err, go);\npw.focus();\n});\n}\n\nlet _booting = false;\nasync function boot(fromPoll) {\nif (_booting) return;\n_booting = true;\ntry {\nclearTimeout(pollTimer);\nS.token = localStorage.getItem('sm_token') || '';\nconst onAdmin = location.pathname === '/admin';\n\nif (!S.token) {\ntry { const info = await api('/api/info'); S.cfg.serverName = info.name || S.cfg.serverName; } catch (e) {}\nrenderAuth();\nreturn;\n}\ntry {\nconst r = await api('/api/me');\nS.me = r.me;\nS.cfg = r.cfg || S.cfg;\nS.announce = r.announce || null;\ndocument.title = S.cfg.serverName || 'S-Massenger';\n} catch (e) {\nlocalStorage.removeItem('sm_token');\nrenderAuth();\nif (e.status !== 401) toast(e.message, 'err');\nreturn;\n}\n\n// \u0628\u0627\u0631\u06af\u0630\u0627\u0631\u06cc \u0645\u0633\u062f\u0648\u062f\u06cc\u200c\u0647\u0627\ntry { const b = await api('/api/blocks'); S.blocked = new Set(b.blocked || []); } catch (e) { S.blocked = new Set(); }\n\nif (onAdmin) {\nif (!S.me.admin) {\n$app.innerHTML = '';\n$app.append(h('div', { class: 'auth-wrap' }, h('div', { class: 'glass auth-card', style: 'text-align:center' },\nh('div', { class: 'auth-logo' }, h('div', { class: 'mark' }, icon('shield', 30))),\nh('h2', { text: '\u062f\u0633\u062a\u0631\u0633\u06cc \u063a\u06cc\u0631\u0645\u062c\u0627\u0632' }),\nh('div', { class: 'hint', style: 'margin-top:10px', text: '\u0627\u06cc\u0646 \u0628\u062e\u0634 \u0641\u0642\u0637 \u0628\u0631\u0627\u06cc \u0645\u062f\u06cc\u0631\u0627\u0646 \u0633\u06cc\u0633\u062a\u0645 \u0627\u0633\u062a.' }),\nh('button', { class: 'btn primary', style: 'margin-top:16px', text: '\u0628\u0627\u0632\u06af\u0634\u062a \u0628\u0647 \u067e\u06cc\u0627\u0645\u200c\u0631\u0633\u0627\u0646', onclick: () => location.assign('/') }))));\nreturn;\n}\nawait renderAdmin();\nreturn;\n}\n\n// \u0628\u0627\u0632\u06af\u0634\u0627\u06cc\u06cc \u06a9\u0644\u06cc\u062f \u062e\u0635\u0648\u0635\u06cc \u0627\u0632 sessionStorage\nlet unlocked = false;\nconst bits = sessionStorage.getItem('sm_wk_' + S.me.u);\nif (bits) {\ntry {\nconst privJwk = await Crypto.loadPrivate(S.me.u, { bits });\nif (privJwk) { S.priv = await Crypto.importPriv(privJwk); S.privJwk = privJwk; S.privBits = bits; unlocked = true; }\n} catch (e) {}\n}\nrenderMain();\nif (!unlocked) {\nunlockModal(() => {\nif (S.active) { const a = S.active; S.openChats.delete(a.cid); loadHistory(); }\n});\n}\n} finally {\n_booting = false;\n}\n}\n\nboot();\n</script>\n</body>\n</html>\n";

/* ---------- لوگوی رسمی S-Massenger (حباب گفتگو + S گرادیانی) ---------- */
const LOGO_BODY = '<defs><linearGradient id="smbg" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#6366f1"/><stop offset="1" stop-color="#22d3ee"/></linearGradient><linearGradient id="sms" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#4338ca"/><stop offset="1" stop-color="#0e7490"/></linearGradient><radialGradient id="smsh" cx="0.28" cy="0.2" r="0.9"><stop offset="0" stop-color="#ffffff" stop-opacity="0.22"/><stop offset="0.5" stop-color="#ffffff" stop-opacity="0"/></radialGradient></defs>' +
  '<rect x="4" y="4" width="112" height="112" rx="30" fill="url(#smbg)"/><rect x="4" y="4" width="112" height="112" rx="30" fill="url(#smsh)"/>' +
  '<path d="M60 25c-20 0-36 12.8-36 28.6 0 9 5.2 17 13.4 22.3-.5 4.8-2.4 8.9-5.9 12.4-.5.5-.2 1.4.5 1.5 7.2.7 13.7-1.7 18.6-5.2 3.3.8 6.8 1.2 9.4 1.2 20 0 36-12.8 36-28.6S80 25 60 25z" fill="#ffffff"/>' +
  '<path d="M71.5 43.5 C 67 39.5, 51.5 39, 48.5 45.5 C 46 51, 51.5 54.5, 60 56 C 68.5 57.5, 74 61.5, 71.5 67 C 68.5 73.5, 53 73, 49 68.5" fill="none" stroke="url(#sms)" stroke-width="9" stroke-linecap="round"/>';
const FAVICON_SVG = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 120 120">' + LOGO_BODY + '</svg>';

function htmlResponse() {
  // حافظهٔ نهان مرورگر (۲ دقیقه): بارگیری‌های مکرر دیگر به Worker نمی‌رسند
  // → کاهش مستقیم بار سرور. داده‌های API همچنان no-store هستند.
  return new Response(APP_HTML, {
    status: 200,
    headers: {
      'Content-Type': 'text/html; charset=utf-8',
      'Cache-Control': 'public, max-age=120',
      'X-Frame-Options': 'DENY',
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'no-referrer'
    }
  });
}

/* ============================================================
 * بخش ۲ — احراز هویت، کاربران، پروفایل، امنیت حساب
 * ============================================================ */

/* ثبت نشست در فهرست نشست‌های کاربر (برای «خروج از همه دستگاه‌ها» و تغییر رمز) */
async function rememberSession(env, u, token) {
  const arr = (await env.KV.get(K.sessidx(u), 'json')) || [];
  arr.push(token);
  const trimmed = arr.slice(-12);
  await env.KV.put(K.sessidx(u), JSON.stringify(trimmed));
}

async function handleAuth(path, url, method, req, env, au, body) {

  /* ---------- ثبت‌نام ---------- */
  if (path === '/api/register' && method === 'POST') {
    if (rateLimited('reg:' + ipOf(req), RATE.reg)) return bad('تعداد تلاش‌ها زیاد است؛ کمی بعد دوباره امتحان کنید', 429);
    const u  = String(body.u || '').trim().toLowerCase();
    const dn = cleanText(body.dn, 30);
    const ah = String(body.ah || '');
    const pk = body.pk || null;
    const invite = String(body.invite || '').trim();
    if (!okUser(u)) return bad('نام کاربری باید ۳ تا ۲۰ کاراکتر و فقط شامل حروف انگلیسی کوچک، عدد یا زیرخط (_) باشد');
    if (!dn) return bad('نام نمایشی را بین ۱ تا ۳۰ کاراکتر وارد کنید');
    if (!/^[A-Fa-f0-9]{64}$/.test(ah)) return bad('اثر انگشت رمز عبور نامعتبر است');
    if (!pk || pk.kty !== 'EC' || pk.crv !== 'P-256' || !pk.x || !pk.y) return bad('کلید عمومی نامعتبر است');

    const sc = setupCode(env);
    let isAdmin = false, inv = null, consumed = false;
    if (invite === sc) {
      const meta = (await env.KV.get(K.meta('admins'), 'json')) || { n: 0 };
      if (meta.n >= 3) return bad('کد راه‌اندازی غیرفعال شده است (حداکثر ۳ مدیر)', 403);
      isAdmin = true;
    } else {
      inv = await env.KV.get(K.inv(invite), 'json');
      if (!inv || inv.uses < 1 || (inv.exp && inv.exp < now())) return bad('کد دعوت نامعتبر است یا ظرفیت آن تمام شده', 403);
    }
    if (await env.KV.get(K.user(u))) return bad('این نام کاربری قبلاً ثبت شده است', 409);

    // مصرف فوری ظرفیت کد برای بستن پنجرهٔ race؛ در صورت خطا برگردانده می‌شود
    if (inv) {
      inv.uses -= 1;
      inv.usedBy = u;
      inv.usedAt = now();
      await env.KV.put(K.inv(invite), JSON.stringify(inv));
      consumed = true;
    }
    try {
      const user = { u, dn, bio: '', ah: await sha256hex(ah), pk, admin: isAdmin, banned: false, created: now() };
      await env.KV.put(K.user(u), JSON.stringify(user));
      if (isAdmin) {
        const meta = (await env.KV.get(K.meta('admins'), 'json')) || { n: 0 };
        await env.KV.put(K.meta('admins'), JSON.stringify({ n: meta.n + 1 }));
      }
      const token = rnd(24);
      await env.KV.put(K.sess(token), JSON.stringify({ u, exp: now() + SESSION_TTL * 1000 }), { expirationTtl: SESSION_TTL });
      await rememberSession(env, u, token);
      const cfg = await getConfig(env);
      return ok({ token, me: publicMe(user), cfg: pubCfg(cfg), announce: cfg.announce ? { text: cfg.announce, ts: cfg.announceTs } : null });
    } catch (e) {
      if (consumed && inv) { inv.uses += 1; await env.KV.put(K.inv(invite), JSON.stringify(inv)); }
      throw e;
    }
  }

  /* ---------- ورود (با قفل ضد Brute-Force) ---------- */
  if (path === '/api/login' && method === 'POST') {
    if (rateLimited('log:' + ipOf(req), RATE.login)) return bad('تعداد تلاش‌ها زیاد است؛ کمی بعد دوباره امتحان کنید', 429);
    const u  = String(body.u || '').trim().toLowerCase();
    const ah = String(body.ah || '');
    const user = await env.KV.get(K.user(u), 'json');
    if (!user || user.banned) return bad('نام کاربری یا رمز عبور اشتباه است', 403);
    const lk = await env.KV.get(K.lock(u), 'json');
    const locked = lk && lk.n >= 5 && (now() - lk.t) < 600000;
    if (locked) return bad('به دلیل تلاش‌های ناموفق، حساب موقتاً قفل شده است؛ حدود ۱۰ دقیقه بعد دوباره امتحان کنید', 429);
    const h = await sha256hex(ah);
    if (h !== user.ah) {
      const n = (lk && (now() - lk.t) < 600000) ? lk.n + 1 : 1;
      await env.KV.put(K.lock(u), JSON.stringify({ n, t: now() }), { expirationTtl: 600 });
      return bad('نام کاربری یا رمز عبور اشتباه است', 403);
    }
    await env.KV.delete(K.lock(u));
    const token = rnd(24);
    await env.KV.put(K.sess(token), JSON.stringify({ u, exp: now() + SESSION_TTL * 1000 }), { expirationTtl: SESSION_TTL });
    await rememberSession(env, u, token);
    const cfg = await getConfig(env);
    return ok({ token, me: publicMe(user), cfg: pubCfg(cfg), announce: cfg.announce ? { text: cfg.announce, ts: cfg.announceTs } : null });
  }

  if (!au) return null; // بقیه مسیرها نیاز به ورود دارند

  /* ---------- خروج ---------- */
  if (path === '/api/logout' && method === 'POST') {
    await env.KV.delete(K.sess(au.token));
    const arr = (await env.KV.get(K.sessidx(au.u.u), 'json')) || [];
    const rest = arr.filter(t => t !== au.token);
    await env.KV.put(K.sessidx(au.u.u), JSON.stringify(rest));
    return ok({});
  }

  /* ---------- خروج از همه دستگاه‌ها ---------- */
  if (path === '/api/logout-all' && method === 'POST') {
    const arr = (await env.KV.get(K.sessidx(au.u.u), 'json')) || [];
    for (const t of arr.slice(0, DELETE_BUDGET)) { if (t !== au.token) await env.KV.delete(K.sess(t)); }
    await env.KV.put(K.sessidx(au.u.u), JSON.stringify([au.token]));
    return ok({});
  }

  /* ---------- من / اعلان ---------- */
  if (path === '/api/me' && method === 'GET') {
    const cfg = await getConfig(env);
    return ok({ me: publicMe(au.u), cfg: pubCfg(cfg), announce: cfg.announce ? { text: cfg.announce, ts: cfg.announceTs } : null });
  }

  /* ---------- جستجوی کاربران (اسکن prefix — بدون شاخص و بدون race) ---------- */
  if (path === '/api/users' && method === 'GET') {
    if (rateLimited('usr:' + au.u.u, RATE.misc)) return bad('سرعت جستجو زیاد است', 429);
    const q = String(url.searchParams.get('q') || '').trim().toLowerCase().slice(0, 30);
    const names = await listKeys(env, 'user:', 400);
    const res = [];
    for (const n of names) {
      const un = n.slice(5);
      if (un === au.u.u) continue;
      if (!q || un.includes(q)) res.push(un);
      if (res.length >= 20) break;
    }
    if (q && res.length < 20) {
      for (const n of names) {
        const un = n.slice(5);
        if (un === au.u.u || res.includes(un)) continue;
        const uu = await env.KV.get(n, 'json');
        if (uu && !uu.banned && String(uu.dn || '').toLowerCase().includes(q)) {
          res.push(un);
          if (res.length >= 20) break;
        }
      }
    }
    const users = [];
    for (const un of res.slice(0, 20)) {
      const uu = await env.KV.get(K.user(un), 'json');
      if (uu && !uu.banned) users.push({ u: uu.u, dn: uu.dn });
    }
    return ok({ users });
  }

  /* ---------- کلیدهای عمومی (دسته‌ای) ---------- */
  if (path === '/api/keys' && method === 'POST') {
    const us = Array.isArray(body.us) ? body.us.slice(0, 40).map(x => String(x).toLowerCase()).filter(okUser) : [];
    const keys = {};
    for (const un of us) {
      const uu = await env.KV.get(K.user(un), 'json');
      keys[un] = uu ? uu.pk : null;
    }
    return ok({ keys });
  }

  /* ---------- پروفایل عمومی ---------- */
  if (path === '/api/user' && method === 'GET') {
    const un = String(url.searchParams.get('u') || '').toLowerCase();
    if (!okUser(un)) return bad('نام کاربری نامعتبر است');
    const uu = await env.KV.get(K.user(un), 'json');
    if (!uu) return bad('کاربر یافت نشد', 404);
    const seen = await env.KV.get(K.lastseen(un), 'json');
    return ok({ user: { u: uu.u, dn: uu.dn, bio: uu.bio || '', created: uu.created, lastSeen: Number(seen) || 0 } });
  }

  /* ---------- ویرایش پروفایل من ---------- */
  if (path === '/api/profile' && method === 'POST') {
    if (rateLimited('prf:' + au.u.u, RATE.misc)) return bad('سرعت عملیات زیاد است', 429);
    const user = au.u;
    if (body.dn !== undefined) {
      const dn = cleanText(body.dn, 30);
      if (!dn) return bad('نام نمایشی نمی‌تواند خالی باشد');
      user.dn = dn;
    }
    if (body.bio !== undefined) user.bio = cleanText(body.bio, 140);
    await env.KV.put(K.user(user.u), JSON.stringify(user));
    return ok({ me: publicMe(user) });
  }

  /* ---------- تغییر رمز عبور (با ابطال نشست‌های دیگر) ---------- */
  if (path === '/api/password' && method === 'POST') {
    if (rateLimited('pwd:' + au.u.u, RATE.misc)) return bad('سرعت عملیات زیاد است', 429);
    const oldAh = String(body.oldAh || '');
    const newAh = String(body.newAh || '');
    if (!/^[A-Fa-f0-9]{64}$/.test(oldAh) || !/^[A-Fa-f0-9]{64}$/.test(newAh)) return bad('اثر انگشت رمز نامعتبر است');
    if (await sha256hex(oldAh) !== au.u.ah) return bad('رمز فعلی اشتباه است', 403);
    if (oldAh === newAh) return bad('رمز جدید باید با رمز فعلی متفاوت باشد');
    const user = au.u;
    user.ah = await sha256hex(newAh);
    await env.KV.put(K.user(user.u), JSON.stringify(user));
    const arr = (await env.KV.get(K.sessidx(user.u), 'json')) || [];
    for (const t of arr.slice(0, DELETE_BUDGET)) { if (t !== au.token) await env.KV.delete(K.sess(t)); }
    await env.KV.put(K.sessidx(user.u), JSON.stringify([au.token]));
    return ok({});
  }

  /* ---------- حذف حساب من ---------- */
  if (path === '/api/account/delete' && method === 'POST') {
    const ah = String(body.ah || '');
    if (await sha256hex(ah) !== au.u.ah) return bad('رمز عبور اشتباه است', 403);
    const arr = (await env.KV.get(K.sessidx(au.u.u), 'json')) || [];
    for (const t of arr.slice(0, DELETE_BUDGET)) await env.KV.delete(K.sess(t));
    await env.KV.delete(K.sessidx(au.u.u));
    await env.KV.delete(K.lastseen(au.u.u));
    await env.KV.delete(K.user(au.u.u));
    return ok({});
  }

  /* ---------- «آخرین بازدید» من (بدون هزینه نوشتن اضافه) ---------- */
  if (path === '/api/seen' && method === 'POST') {
    if (rateLimited('seen:' + au.u.u, RATE.seen)) return ok({});
    const ts = Number(await env.KV.get(K.lastseen(au.u.u), 'json')) || 0;
    if (now() - ts > SEEN_MIN_INTERVAL) await env.KV.put(K.lastseen(au.u.u), JSON.stringify(now()));
    return ok({});
  }

  /* ---------- «آخرین بازدید» دسته‌ای (برای حضور تقریبی) ---------- */
  if (path === '/api/presence' && method === 'POST') {
    const us = Array.isArray(body.us) ? body.us.slice(0, 30).map(x => String(x).toLowerCase()).filter(okUser) : [];
    const seen = {};
    for (const un of us) {
      const v = await env.KV.get(K.lastseen(un), 'json');
      seen[un] = Number(v) || 0;
    }
    return ok({ seen });
  }

  /* ---------- فهرست مسدودی‌های من ---------- */
  if (path === '/api/blocks' && method === 'GET') {
    const names = await listKeys(env, 'block:' + au.u.u + ':', 200);
    const blocked = [];
    for (const n of names) {
      const un = n.slice(('block:' + au.u.u + ':').length);
      if (okUser(un)) blocked.push(un);
    }
    return ok({ blocked });
  }

  /* ---------- مسدودسازی / رفع مسدودی ---------- */
  if (path === '/api/block' && method === 'POST') {
    if (rateLimited('blk:' + au.u.u, RATE.misc)) return bad('سرعت عملیات زیاد است', 429);
    const tu = String(body.u || '').toLowerCase();
    if (!okUser(tu) || tu === au.u.u) return bad('کاربر نامعتبر است');
    if (body.on) await env.KV.put(K.block(au.u.u, tu), JSON.stringify(now()));
    else await env.KV.delete(K.block(au.u.u, tu));
    return ok({});
  }

  return null;
}

/* ============================================================
 * بخش ۳ — گفتگوها، پیام‌های خصوصی و گروهی، تعاملات
 * ساختار کلید پیام:  m:<chatId>:<ts16رقمی>:<rand>   (ts مونوتیک)
 * اعضای گروه: gmem:{gid}:{u} = { by, wk }
 * ============================================================ */

const MSG_READ_CAP  = 15;  // حداکثر خواندن وضعیت «خوانده‌شده» در هر درخواست (بودجه subrequest)
const GROUP_CAP     = 6;   // حداکثر گروه کاملاً بررسی‌شده در فهرست گفتگوها
const EMPTY_GRP_CAP = 3;   // حداکثر گروه بدون پیام که در هر درخواست بررسی می‌شود
const TYPING_CAP    = 8;   // حداکثر کلید «در حال نوشتن» بررسی‌شده

/* فهرست پیام‌ها با صفحه‌بندی دوطرفه + واکنش‌ها */
async function listMsgs(env, cid, q) {
  const after  = Number(q.get('after'))  || 0;
  const before = Number(q.get('before')) || 0;
  let limit = Number(q.get('limit')) || 40;
  limit = Math.max(1, Math.min(limit, MAX_MSGS_FETCH));
  const p = 'm:' + cid + ':';
  const names = await listKeys(env, p, 1000);
  let sel = names;
  if (after)  sel = sel.filter(n => msgKeyTs(n, p.length) > after);
  if (before) sel = sel.filter(n => msgKeyTs(n, p.length) < before);
  const window = sel.slice(-limit); // نزدیک‌ترین به نقطه موردنظر
  const msgs = [];
  for (const n of window) {
    const v = await env.KV.get(n, 'json');
    if (v) msgs.push(v);
  }
  msgs.sort((a, b) => a.ts - b.ts || (a.id < b.id ? -1 : 1));
  // واکنش‌های پیام‌های همین صفحه — با بودجه subrequest (سقف ۵۰ عملیات در هر درخواست)
  const reacts = {};
  let reactBudget = Math.max(0, 44 - window.length);
  const rp = 'react:' + cid + ':';
  const rnames = await listKeys(env, rp, 100);
  for (const n of rnames) {
    if (reactBudget <= 0) break;
    const mid = n.slice(rp.length);
    if (!msgs.some(m => m.id === mid)) continue;
    const v = await env.KV.get(n, 'json');
    reactBudget--;
    if (v) reacts[mid] = v;
  }
  /* امضای ارزان واکنش‌ها (فقط از نام کلیدها — بدون خواندن اضافه):
   * کلاینت با مقایسهٔ آن، تغییر واکنش‌ها را می‌فهمد و در صورت نیاز یک همگام‌سازی کامل می‌کند */
  const reactSig = rnames.map(n => n.slice(rp.length)).join(',');
  return ok({
    msgs,
    reacts,
    reactSig,
    hasMore: before ? sel.length > window.length : (names.length > limit || sel.length > window.length),
    nextBefore: window.length ? window[0].slice(p.length, p.length + 16) * 1 : 0
  });
}

/* بررسی عضویت در گروه (۱ خواندن) */
async function isGrpMember(env, gid, me) {
  const m = await env.KV.get(K.gmem(gid, me), 'json');
  return !!m;
}

async function isMember(env, cid, me) {
  if (cid.startsWith('dm:')) return !!dmPartner(cid, me);
  return isGrpMember(env, cid, me);
}

/* نوشتن پیام با زمان مونوتیک + به‌روزرسانی نشانگر فعالیت */
async function putMessage(env, cid, msg) {
  const lastV = Number(await env.KV.get(K.last(cid), 'json')) || 0;
  const ts = Math.max(now(), lastV + 1); // ترتیب قطعی حتی برای پیام‌های هم‌میلی‌ثانیه
  const id = pad(ts) + ':' + rnd(4);
  msg.id = id; msg.ts = ts;
  await env.KV.put(K.msg(cid, id), JSON.stringify(msg));
  await env.KV.put(K.last(cid), JSON.stringify(ts));
  return { id, ts };
}

/* پاک‌سازی پیام‌های یک گفتگو (دسته‌ای — محدود به بودجه subrequest) */
async function purgeChatMessages(env, cid, budget) {
  const names = (await listKeys(env, 'm:' + cid + ':', 1000)).slice(0, budget);
  for (const n of names) await env.KV.delete(n);
  return names.length;
}

async function handleChat(path, url, method, req, env, au, body) {
  const me = au.u.u;
  const cfg = await getConfig(env);

  /* ---------- فهرست گفتگوها (اسکن نام کلیدها؛ بودجه دقیق subrequest) ---------- */
  if (path === '/api/chats' && method === 'GET') {
    const chatMap = new Map();
    for (const n of await listKeys(env, 'm:', 2000)) {
      const rest = n.slice(2);
      const l1 = rest.lastIndexOf(':');
      const l2 = rest.lastIndexOf(':', l1 - 1);
      if (l2 <= 0) continue;
      const cid = rest.slice(0, l2);
      const ts = msgKeyTs(rest, l2 + 1);
      if (ts > (chatMap.get(cid) || 0)) chatMap.set(cid, ts);
    }
    // وضعیت «خوانده‌شده» فقط برای ۱۸ گفتگوی اخیر (بودجه subrequest)
    const readNames = await listKeys(env, 'read:' + me + ':', 200);
    const readSet = new Set(readNames.map(n => n.slice(('read:' + me + ':').length)));
    const readMap = {};
    const sortedCids = [...chatMap.entries()].sort((a, b) => b[1] - a[1]).map(x => x[0]);
    for (const cid of sortedCids.slice(0, MSG_READ_CAP)) {
      readMap[cid] = readSet.has(cid) ? (Number(await env.KV.get(K.read(cid, me), 'json')) || 0) : 0;
    }
    // نشان «در حال نوشتن» (کلیدها TTL ۶ ثانیه دارند)
    const typingOut = {};
    for (const n of (await listKeys(env, 'typing:', 50)).slice(0, TYPING_CAP)) {
      const cid = n.slice(7);
      if (!cid.startsWith('dm:') && !cid.startsWith('g')) continue;
      const mine = cid.startsWith('dm:') ? !!dmPartner(cid, me) : !!(await isGrpMember(env, cid, me));
      if (!mine) continue;
      const v = await env.KV.get(n, 'json');
      if (!v) continue;
      const who = Object.keys(v).filter(x => x !== me && now() - (v[x] || 0) < TYPING_TTL * 1000 + 1000);
      if (who.length) typingOut[cid] = who;
    }
    const dms = [], grps = [];
    let groupsChecked = 0;
    for (const cid of sortedCids) {
      if (cid.startsWith('dm:')) {
        const partner = dmPartner(cid, me);
        if (!partner) continue;
        dms.push({ cid, u: partner, last: chatMap.get(cid), read: readMap[cid] !== undefined ? readMap[cid] : -1, typing: typingOut[cid] || null });
      } else if (groupsChecked < GROUP_CAP) {
        groupsChecked++;
        if (!(await isGrpMember(env, cid, me))) continue;
        const g = await env.KV.get(K.grp(cid), 'json');
        grps.push({ cid, id: cid, name: g ? g.name : null, last: chatMap.get(cid), read: readMap[cid] !== undefined ? readMap[cid] : -1, typing: typingOut[cid] || null });
      }
    }
    // گروه‌های بدون پیام هم باید دیده شوند (با بودجه محدود)
    let emptyAdded = 0;
    for (const n of (await listKeys(env, 'grp:', 20))) {
      if (emptyAdded >= EMPTY_GRP_CAP) break;
      const gid = n.slice(4);
      if (grps.some(g => g.id === gid)) continue;
      if (!(await isGrpMember(env, gid, me))) continue;
      const g = await env.KV.get(n, 'json') || {};
      emptyAdded++;
      grps.push({ cid: gid, id: gid, name: g.name || null, last: chatMap.get(gid) || 0, read: readMap[gid] || 0, typing: typingOut[gid] || null });
    }
    dms.sort((a, b) => b.last - a.last);
    grps.sort((a, b) => b.last - a.last);
    return ok({ dms, grps });
  }

  /* ---------- ارسال پیام خصوصی ---------- */
  if (path === '/api/dm/send' && method === 'POST') {
    if (rateLimited('msg:' + me, RATE.msg)) return bad('سرعت ارسال بیش از حد مجاز است؛ کمی صبر کنید', 429);
    const to = String(body.to || '').toLowerCase();
    if (!okUser(to) || to === me) return bad('گیرنده نامعتبر است');
    const mk = body.mk === 'img' ? 'img' : 'txt';
    const maxLen = mk === 'img' ? MAX_CT_IMG : (cfg.maxMsgLen || DEF_CFG.maxMsgLen);
    const err = mk === 'img' ? okCipherImg(body.ct, maxLen) : okCipher(body.iv, body.ct, maxLen);
    if (err) return bad(err);
    if (body.rt !== undefined && !(typeof body.rt === 'string' && MSGID_RE.test(body.rt))) return bad('شناسه پاسخ نامعتبر است');
    const tu = await env.KV.get(K.user(to), 'json');
    if (!tu || tu.banned) return bad('کاربر مقصد یافت نشد');
    if (await env.KV.get(K.block(me, to))) return bad('این کاربر مسدود است؛ برای ارسال ابتدا مسدودی را بردارید', 403);
    if (await env.KV.get(K.block(to, me))) return bad('ارسال پیام به این کاربر ممکن نیست', 403);
    const cid = chatIdFor(me, to);
    const { id, ts } = await putMessage(env, cid, { cid, k: 'dm', f: me, t: to, iv: body.iv || 'EMB', ct: body.ct, mk, rt: body.rt || undefined });
    return ok({ id, ts, cid });
  }

  /* ---------- دریافت پیام‌های خصوصی ---------- */
  if (path === '/api/dm/messages' && method === 'GET') {
    const other = String(url.searchParams.get('with') || '').toLowerCase();
    if (!okUser(other)) return bad('پارامتر نامعتبر است');
    return await listMsgs(env, chatIdFor(me, other), url.searchParams);
  }

  /* ---------- ساخت گروه (اعضای مستقل — بدون race) ---------- */
  if (path === '/api/grp/create' && method === 'POST') {
    if (rateLimited('grp:' + me, 20)) return bad('سرعت عملیات زیاد است', 429);
    const name = cleanText(body.name, 40);
    if (!name) return bad('نام گروه را وارد کنید (حداکثر ۴۰ کاراکتر)');
    if (typeof body.myWk !== 'string' || body.myWk.length < 8 || body.myWk.length > 1024) return bad('کلید گروه شما نامعتبر است');
    const mem = Array.isArray(body.members) ? body.members.slice(0, MAX_MEMBERS) : [];
    if (mem.length > MAX_MEMBERS - 1) return bad('حداکثر ' + MAX_MEMBERS + ' عضو مجاز است');
    const members = [{ u: me, by: me, wk: body.myWk }];
    const seen = new Set([me]);
    for (const m of mem) {
      const mu = String(m && m.u || '').toLowerCase();
      if (!okUser(mu) || seen.has(mu)) continue;
      if (typeof m.wk !== 'string' || m.wk.length < 8 || m.wk.length > 1024) return bad('کلید گروه برای «' + mu + '» نامعتبر است');
      const uu = await env.KV.get(K.user(mu), 'json');
      if (!uu || uu.banned) return bad('کاربر «' + mu + '» یافت نشد');
      members.push({ u: mu, by: me, wk: m.wk });
      seen.add(mu);
    }
    const id = 'g' + rnd(8);
    const g = { id, name, creator: me, created: now() };
    await env.KV.put(K.grp(id), JSON.stringify(g));
    for (const m of members) await env.KV.put(K.gmem(id, m.u), JSON.stringify({ by: m.by, wk: m.wk }));
    await env.KV.put(K.last(id), JSON.stringify(0));
    return ok({ id, name });
  }

  /* ---------- تغییر نام گروه (فقط سازنده) ---------- */
  if (path === '/api/grp/rename' && method === 'POST') {
    const gid = String(body.gid || '');
    const g = await env.KV.get(K.grp(gid), 'json');
    if (!g) return bad('گروه یافت نشد', 404);
    if (g.creator !== me) return bad('فقط سازنده گروه می‌تواند نام را تغییر دهد', 403);
    const name = cleanText(body.name, 40);
    if (!name) return bad('نام گروه را وارد کنید');
    g.name = name;
    await env.KV.put(K.grp(gid), JSON.stringify(g));
    return ok({ name });
  }

  /* ---------- ارسال پیام گروهی ---------- */
  if (path === '/api/grp/msg' && method === 'POST') {
    if (rateLimited('msg:' + me, RATE.msg)) return bad('سرعت ارسال بیش از حد مجاز است؛ کمی صبر کنید', 429);
    const gid = String(body.gid || '');
    if (!(await isGrpMember(env, gid, me))) return bad('گروه یافت نشد یا عضو آن نیستید', 403);
    const mk = body.mk === 'img' ? 'img' : 'txt';
    const maxLen = mk === 'img' ? MAX_CT_IMG : (cfg.maxMsgLen || DEF_CFG.maxMsgLen);
    const err = mk === 'img' ? okCipherImg(body.ct, maxLen) : okCipher(body.iv, body.ct, maxLen);
    if (err) return bad(err);
    if (body.rt !== undefined && !(typeof body.rt === 'string' && MSGID_RE.test(body.rt))) return bad('شناسه پاسخ نامعتبر است');
    const { id, ts } = await putMessage(env, gid, { cid: gid, k: 'grp', f: me, iv: body.iv || 'EMB', ct: body.ct, mk, rt: body.rt || undefined });
    return ok({ id, ts, cid: gid });
  }

  /* ---------- دریافت پیام‌های گروهی ---------- */
  if (path === '/api/grp/messages' && method === 'GET') {
    const gid = String(url.searchParams.get('gid') || '');
    if (!(await isGrpMember(env, gid, me))) return bad('گروه یافت نشد یا عضو آن نیستید', 403);
    return await listMsgs(env, gid, url.searchParams);
  }

  /* ---------- اطلاعات گروه ---------- */
  if (path === '/api/grp/get' && method === 'GET') {
    const gid = String(url.searchParams.get('gid') || '');
    if (!(await isGrpMember(env, gid, me))) return bad('گروه یافت نشد یا عضو آن نیستید', 403);
    const g = await env.KV.get(K.grp(gid), 'json');
    if (!g) return bad('گروه یافت نشد', 404);
    const names = await listKeys(env, 'gmem:' + gid + ':', MAX_MEMBERS);
    const members = [];
    for (const n of names) {
      const mu = n.slice(('gmem:' + gid + ':').length);
      const v = await env.KV.get(n, 'json');
      members.push({ u: mu, by: v && v.by, wk: mu === me ? (v && v.wk) : undefined });
    }
    return ok({ group: { id: g.id, name: g.name, creator: g.creator, created: g.created, members } });
  }

  /* ---------- افزودن عضو (هر عضو می‌تواند اضافه کند) ---------- */
  if (path === '/api/grp/add' && method === 'POST') {
    if (rateLimited('grpadd:' + me, RATE.misc)) return bad('سرعت عملیات زیاد است', 429);
    const gid = String(body.gid || '');
    if (!(await isGrpMember(env, gid, me))) return bad('گروه یافت نشد یا عضو آن نیستید', 403);
    const nu = String(body.u || '').toLowerCase();
    if (!okUser(nu)) return bad('کاربر نامعتبر است');
    if (await isGrpMember(env, gid, nu)) return bad('این کاربر از قبل عضو گروه است', 409);
    if (typeof body.wk !== 'string' || body.wk.length < 8 || body.wk.length > 1024) return bad('کلید گروه برای عضو جدید نامعتبر است');
    const names = await listKeys(env, 'gmem:' + gid + ':', MAX_MEMBERS);
    if (names.length >= MAX_MEMBERS) return bad('ظرفیت گروه پر است (حداکثر ' + MAX_MEMBERS + ' عضو)', 403);
    const uu = await env.KV.get(K.user(nu), 'json');
    if (!uu || uu.banned) return bad('کاربر یافت نشد');
    await env.KV.put(K.gmem(gid, nu), JSON.stringify({ by: me, wk: body.wk }));
    return ok({});
  }

  /* ---------- خروج از گروه (اگر آخرین عضو بود، گروه پاک می‌شود) ---------- */
  if (path === '/api/grp/leave' && method === 'POST') {
    const gid = String(body.gid || '');
    if (!(await isGrpMember(env, gid, me))) return ok({});
    await env.KV.delete(K.gmem(gid, me));
    const rest = await listKeys(env, 'gmem:' + gid + ':', MAX_MEMBERS);
    if (!rest.length) {
      await env.KV.delete(K.grp(gid));
      await env.KV.delete(K.last(gid));
      await purgeChatMessages(env, gid, DELETE_BUDGET);
    }
    return ok({});
  }

  /* ---------- اخراج عضو (فقط سازنده) ---------- */
  if (path === '/api/grp/kick' && method === 'POST') {
    const gid = String(body.gid || '');
    const g = await env.KV.get(K.grp(gid), 'json');
    if (!g) return bad('گروه یافت نشد', 404);
    if (g.creator !== me) return bad('فقط سازنده گروه می‌تواند عضو را اخراج کند', 403);
    const tu = String(body.u || '').toLowerCase();
    if (tu === me) return bad('برای خروج، دکمه «خروج از گروه» را بزنید');
    if (!(await isGrpMember(env, gid, tu))) return bad('این کاربر عضو گروه نیست', 404);
    await env.KV.delete(K.gmem(gid, tu));
    return ok({});
  }

  /* ---------- حذف گروه (فقط سازنده — دسته‌ای) ---------- */
  if (path === '/api/grp/delete' && method === 'POST') {
    const gid = String(body.gid || '');
    const g = await env.KV.get(K.grp(gid), 'json');
    if (!g) {
      // گروه قبلاً حذف شده — پاک‌سازی باقی‌ماندهٔ پیام‌ها ادامه می‌یابد (idempotent)
      const n = await purgeChatMessages(env, gid, DELETE_BUDGET);
      return ok({ deleted: n, hasMore: n >= DELETE_BUDGET });
    }
    if (g.creator !== me) return bad('فقط سازنده گروه می‌تواند گروه را حذف کند', 403);
    const memKeys = await listKeys(env, 'gmem:' + gid + ':', MAX_MEMBERS);
    for (const n of memKeys.slice(0, MAX_MEMBERS)) await env.KV.delete(n);
    await env.KV.delete(K.grp(gid));
    await env.KV.delete(K.last(gid));
    // بودجه باقی‌مانده برای حذف پیام‌ها (سقف ۵۰ subrequest)؛ ادامهٔ حذف در درخواست‌های بعدی
    const budget = Math.max(0, 20 - memKeys.length);
    const n = await purgeChatMessages(env, gid, budget);
    return ok({ deleted: n, hasMore: budget === 0 || n >= budget });
  }

  /* ---------- علامت‌گذاری «خوانده‌شده» ---------- */
  if (path === '/api/read' && method === 'POST') {
    if (rateLimited('read:' + me, RATE.read)) return ok({});
    const cid = String(body.cid || '');
    if (!await isMember(env, cid, me)) return bad('گفتگوی نامعتبر', 403);
    const ts = Math.min(Number(body.ts) || 0, now());
    await env.KV.put(K.read(cid, me), JSON.stringify(ts));
    return ok({});
  }

  /* ---------- نشان «در حال نوشتن» (با TTL کوتاه) ---------- */
  if (path === '/api/typing' && method === 'POST') {
    if (rateLimited('typ:' + me, RATE.typing)) return ok({});
    const cid = String(body.cid || '');
    if (!await isMember(env, cid, me)) return bad('گفتگوی نامعتبر', 403);
    const v = (await env.KV.get(K.typing(cid), 'json')) || {};
    v[me] = now();
    const clean = {};
    for (const [u, ts] of Object.entries(v)) { if (now() - ts < TYPING_TTL * 1000 + 1000) clean[u] = ts; }
    await env.KV.put(K.typing(cid), JSON.stringify(clean), { expirationTtl: TYPING_TTL });
    return ok({});
  }

  /* ---------- واکنش به پیام (افزودن/حذف toggle) ---------- */
  if (path === '/api/react' && method === 'POST') {
    if (rateLimited('rct:' + me, RATE.react)) return bad('سرعت عملیات زیاد است', 429);
    const cid = String(body.cid || '');
    const mid = String(body.id || '');
    const emoji = String(body.emoji || '');
    if (!EMOJIS_ALLOWED.includes(emoji)) return bad('این واکنش مجاز نیست');
    if (!MSGID_RE.test(mid)) return bad('شناسه پیام نامعتبر است');
    if (!await isMember(env, cid, me)) return bad('گفتگوی نامعتبر', 403);
    const msg = await env.KV.get(K.msg(cid, mid), 'json');
    if (!msg) return bad('پیام یافت نشد', 404);
    const rk = K.react(cid, mid);
    const v = (await env.KV.get(rk, 'json')) || {};
    const list = Array.isArray(v[emoji]) ? v[emoji] : [];
    const i = list.indexOf(me);
    if (i >= 0) list.splice(i, 1); else list.push(me);
    if (list.length) v[emoji] = list.slice(0, 20); else delete v[emoji];
    if (Object.keys(v).length) await env.KV.put(rk, JSON.stringify(v));
    else await env.KV.delete(rk);
    return ok({ reacts: v });
  }

  /* ---------- حذف پیام (فرستنده یا مدیر) ---------- */
  if (path === '/api/msg/delete' && method === 'POST') {
    if (rateLimited('del:' + me, RATE.misc)) return bad('سرعت عملیات زیاد است', 429);
    const cid = String(body.cid || '');
    const mid = String(body.id || '');
    if (!MSGID_RE.test(mid)) return bad('شناسه پیام نامعتبر است');
    if (!await isMember(env, cid, me)) return bad('گفتگوی نامعتبر', 403);
    const msg = await env.KV.get(K.msg(cid, mid), 'json');
    if (!msg) return bad('پیام یافت نشد یا قبلاً حذف شده', 404);
    if (msg.f !== me && !au.u.admin) return bad('فقط فرستنده یا مدیر می‌تواند پیام را حذف کند', 403);
    await env.KV.delete(K.msg(cid, mid));
    await env.KV.delete(K.react(cid, mid));
    return ok({});
  }

  return null;
}

/* ============================================================
 * بخش ۴ — پنل مدیریت + روتر اصلی
 * ============================================================ */

async function handleAdmin(path, url, method, req, env, au, body) {
  const me = au.u.u;

  /* ---------- آمار کلی (بدون خواندن تکی کاربران) ---------- */
  if (path === '/api/admin/stats' && method === 'GET') {
    const users = await listKeys(env, 'user:', 1000);
    const grpKeys = await listKeys(env, 'grp:', 1000);
    const msgNames = await listKeys(env, 'm:', 2000);
    const invKeys = await listKeys(env, 'inv:', 1000);
    const sessKeys = await listKeys(env, 'sess:', 1000);
    const meta = (await env.KV.get(K.meta('admins'), 'json')) || { n: 0 };
    return ok({
      stats: {
        users: users.length, admins: meta.n || 0, groups: grpKeys.length,
        msgs: msgNames.length, invites: invKeys.length,
        sessions: sessKeys.length, ver: APP_VER, dev: APP_DEV,
        msgsCapped: msgNames.length >= 2000
      }
    });
  }

  /* ---------- کاربران (صفحه‌بندی‌شده — محدود به بودجه subrequest) ---------- */
  if (path === '/api/admin/users' && method === 'GET') {
    const page = Math.max(0, Math.min(Number(url.searchParams.get('page')) || 0, 100));
    const size = 20; // ۲ کاربر = ۲ خواندن؛ سقف ۵۰ subrequest رعایت می‌شود
    const names = await listKeys(env, 'user:', 1000);
    names.sort();
    const slice = names.slice(page * size, page * size + size);
    const users = [];
    for (const n of slice) {
      const uu = await env.KV.get(n, 'json');
      if (!uu) continue;
      const seen = Number(await env.KV.get(K.lastseen(uu.u), 'json')) || 0;
      users.push({ u: uu.u, dn: uu.dn, admin: !!uu.admin, banned: !!uu.banned, created: uu.created, lastSeen: seen });
    }
    return ok({ users, page, hasMore: names.length > (page + 1) * size, total: names.length });
  }

  if (path === '/api/admin/user/update' && method === 'POST') {
    const tu = String(body.u || '').toLowerCase();
    const uu = await env.KV.get(K.user(tu), 'json');
    if (!uu) return bad('کاربر یافت نشد', 404);
    const wasAdmin = !!uu.admin;
    if (typeof body.banned === 'boolean') uu.banned = body.banned;
    if (typeof body.admin === 'boolean') uu.admin = body.admin;
    await env.KV.put(K.user(tu), JSON.stringify(uu));
    if (typeof body.admin === 'boolean' && body.admin !== wasAdmin) {
      const meta = (await env.KV.get(K.meta('admins'), 'json')) || { n: 0 };
      await env.KV.put(K.meta('admins'), JSON.stringify({ n: Math.max(0, meta.n + (body.admin ? 1 : -1)) }));
    }
    return ok({ user: publicMe(uu) });
  }

  if (path === '/api/admin/user/delete' && method === 'POST') {
    const tu = String(body.u || '').toLowerCase();
    if (tu === me) return bad('نمی‌توانید حساب خودتان را حذف کنید');
    const uu = await env.KV.get(K.user(tu), 'json');
    if (!uu) return bad('کاربر یافت نشد', 404);
    await env.KV.delete(K.user(tu));
    await env.KV.delete(K.lastseen(tu));
    const arr = (await env.KV.get(K.sessidx(tu), 'json')) || [];
    for (const t of arr.slice(0, DELETE_BUDGET)) await env.KV.delete(K.sess(t));
    await env.KV.delete(K.sessidx(tu));
    if (uu.admin) {
      const meta = (await env.KV.get(K.meta('admins'), 'json')) || { n: 0 };
      await env.KV.put(K.meta('admins'), JSON.stringify({ n: Math.max(0, meta.n - 1) }));
    }
    return ok({});
  }

  /* ---------- پاک‌سازی پیام‌های یک کاربر (دسته‌ای — UI تا اتمام تکرار می‌کند) ---------- */
  if (path === '/api/admin/user/purge' && method === 'POST') {
    const tu = String(body.u || '').toLowerCase();
    if (!okUser(tu)) return bad('کاربر نامعتبر است');
    const allNames = await listKeys(env, 'm:', 3000);
    // بودجه: هر پیام = ۱ خواندن + حداکثر ۱ حذف؛ کل عملیات زیر سقف ۵۰ subrequest
    // cursor بر اساس «نام کلید» است (نه موقعیت) تا با حذف کلیدها جابه‌جا نشود؛
    // حلقه کلاینت cursor را پس می‌فرستد تا پاک‌سازی به اتمام برسد
    const SCAN_GETS = 20, DEL_CAP = 20;
    const after = typeof body.after === 'string' ? body.after : '';
    const names = after ? allNames.filter(n => n > after) : allNames;
    let deleted = 0, gets = 0, i = 0, hasMore = false, lastScanned = after;
    for (; i < names.length; i++) {
      if (gets >= SCAN_GETS) { hasMore = true; break; }
      lastScanned = names[i];
      const v = await env.KV.get(names[i], 'json');
      gets++;
      if (v && v.f === tu) {
        const rest = names[i].slice(2);
        const l1 = rest.lastIndexOf(':');
        const l2 = rest.lastIndexOf(':', l1 - 1);
        if (l2 > 0) await env.KV.delete(K.react(rest.slice(0, l2), rest.slice(l2 + 1)));
        await env.KV.delete(names[i]);
        deleted++;
        if (deleted >= DEL_CAP) { hasMore = i + 1 < names.length; break; }
      }
    }
    return ok({ deleted, hasMore, next: lastScanned });
  }

  /* ---------- کدهای دعوت (اسکن مستقیم — بدون شاخص) ---------- */
  if (path === '/api/admin/invites' && method === 'GET') {
    const names = (await listKeys(env, 'inv:', 300)).slice(0, 45); // بودجه subrequest
    const out = [];
    for (const n of names) {
      const v = await env.KV.get(n, 'json');
      if (v) out.push(v);
    }
    out.sort((a, b) => b.created - a.created);
    return ok({ invites: out.slice(0, 100) });
  }

  if (path === '/api/admin/invites/create' && method === 'POST') {
    const uses = Math.max(1, Math.min(Number(body.uses) || 1, 100));
    const days = Math.max(0, Math.min(Number(body.days) || 0, 365)); // ۰ = بدون انقضا
    const code = 'SM-' + rnd(6).toUpperCase().slice(0, 4) + '-' + rnd(6).toUpperCase().slice(0, 4);
    const inv = { code, uses, exp: days ? now() + days * 86400000 : 0, created: now(), by: me };
    await env.KV.put(K.inv(code), JSON.stringify(inv));
    return ok({ invite: inv });
  }

  if (path === '/api/admin/invites/revoke' && method === 'POST') {
    const code = String(body.code || '');
    const inv = await env.KV.get(K.inv(code), 'json');
    if (!inv) return bad('کد یافت نشد', 404);
    inv.uses = 0; inv.revoked = true;
    await env.KV.put(K.inv(code), JSON.stringify(inv));
    return ok({});
  }

  /* ---------- گفتگوها (متادیتا — شمارش از نام کلیدها) ---------- */
  if (path === '/api/admin/chats' && method === 'GET') {
    const names = await listKeys(env, 'm:', 2000);
    const map = new Map();
    for (const n of names) {
      const rest = n.slice(2);
      const l1 = rest.lastIndexOf(':');
      const l2 = rest.lastIndexOf(':', l1 - 1);
      if (l2 <= 0) continue;
      const cid = rest.slice(0, l2);
      const ts = msgKeyTs(rest, l2 + 1);
      const c = map.get(cid) || { cid, n: 0, last: 0 };
      c.n += 1;
      if (ts > c.last) c.last = ts;
      map.set(cid, c);
    }
    // نام گروه‌ها فقط برای ۲۰ گروهِ موجود در همین فهرست (بودجه subrequest)
    const grpNames = {};
    let grpNameGets = 0;
    for (const c of [...map.values()].sort((a, b) => b.last - a.last)) {
      if (grpNameGets >= 20) break;
      if (!c.cid.startsWith('dm:')) {
        const g = await env.KV.get(K.grp(c.cid), 'json');
        grpNameGets++;
        if (g) grpNames[g.id] = g.name;
      }
    }
    const chats = [...map.values()].sort((a, b) => b.last - a.last).slice(0, 100)
      .map(c => ({ cid: c.cid, n: c.n, last: c.last, name: grpNames[c.cid] || null }));
    return ok({ chats, counted: names.length, countedCapped: names.length >= 2000 });
  }

  if (path === '/api/admin/chat' && method === 'GET') {
    const cid = String(url.searchParams.get('cid') || '').replace(/[^A-Za-z0-9_:|\-]/g, '');
    if (!cid) return bad('شناسه گفتگو نامعتبر است');
    const p = 'm:' + cid + ':';
    const names = (await listKeys(env, p, 200)).slice(-40);
    const msgs = [];
    for (const n of names) {
      const v = await env.KV.get(n, 'json');
      if (v) msgs.push(v); // متن پیام‌ها رمزنگاری‌شده است؛ مدیر محتوا را نمی‌بیند
    }
    return ok({ cid, msgs });
  }

  if (path === '/api/admin/chat/delete' && method === 'POST') {
    const cid = String(body.cid || '').replace(/[^A-Za-z0-9_:|\-]/g, '');
    // بودجه مشترک حذف (سقف ۵۰ subrequest): ۳۰ پیام + حداکثر ۸ نشان خوانده‌شده + نشانگر
    let n = 0, moreMsgs = false;
    const msgKeys = (await listKeys(env, 'm:' + cid + ':', 1000));
    for (const k of msgKeys.slice(0, 30)) { await env.KV.delete(k); n++; }
    moreMsgs = msgKeys.length > 30;
    for (const k of (await listKeys(env, 'read:', 200)).slice(0, 200)) {
      if (n >= 39) break;
      if (k.endsWith(':' + cid)) { await env.KV.delete(k); n++; }
    }
    await env.KV.delete(K.last(cid));
    return ok({ deleted: n, hasMore: moreMsgs || n >= 39 });
  }

  /* ---------- تنظیمات و اعلان ---------- */
  if (path === '/api/admin/config' && method === 'GET') {
    return ok({ cfg: await getConfig(env) });
  }
  if (path === '/api/admin/config' && method === 'POST') {
    const cfg = await getConfig(env);
    if (body.serverName !== undefined) {
      const s = cleanText(body.serverName, 40);
      cfg.serverName = s || APP_NAME;
    }
    if (body.maxMsgLen !== undefined) {
      const n = Number(body.maxMsgLen) || DEF_CFG.maxMsgLen;
      cfg.maxMsgLen = Math.max(200, Math.min(n, MAX_CT));
    }
    if (body.announce !== undefined) {
      const t = cleanText(body.announce, 300);
      cfg.announce = t;
      cfg.announceTs = t ? now() : 0;
    }
    await env.KV.put(K.cfg(), JSON.stringify(cfg));
    return ok({ cfg });
  }

  /* ---------- پاک‌سازی کامل (دسته‌ای — UI تا اتمام تکرار می‌کند) ---------- */
  if (path === '/api/admin/wipe' && method === 'POST') {
    if (String(body.confirm) !== 'YES-DELETE-ALL') return bad('عبارت تأیید اشتباه است');
    // فاز ۱: همه داده‌ها؛ فاز ۲ (وقتی داده‌ای نمانده): ابتدا کاربران/نشست‌های دیگران و در آخر خودِ مدیر
    // تا پاک‌سازی هرگز وسط کار دستِ مدیر را باطل نکند و کلیدی یتیم نماند
    const dataPrefixes = ['idx:', 'inv:', 'grp:', 'gmem:', 'm:', 'read:', 'typing:', 'react:', 'last:', 'block:', 'lock:', 'lastseen:', 'cfg:', 'meta:'];
    const acctPrefixes = ['sess:', 'sessidx:', 'user:'];
    const WIPE_CAP = 28; // ۱۷ list + ۲ auth + ۲۸ حذف ≤ ۵۰ subrequest
    let n = 0, hasMore = false;
    for (const prefix of dataPrefixes) {
      for (const k of (await listKeys(env, prefix, 1000)).slice(0, WIPE_CAP - n)) {
        await env.KV.delete(k);
        n++;
        if (n >= WIPE_CAP) { hasMore = true; break; }
      }
      if (hasMore) break;
    }
    if (!hasMore) { // فاز ۱ در همین درخواست کامل شد (خالی بود یا همین حالا تمام شد) → فاز ۲
      const others = [];
      for (const prefix of acctPrefixes) {
        for (const k of await listKeys(env, prefix, 1000)) {
          if (prefix === 'user:' && k === 'user:' + me) continue;
          if (prefix === 'sess:' && k === 'sess:' + au.token) continue;
          if (prefix === 'sessidx:' && k === 'sessidx:' + me) continue;
          others.push(k);
        }
      }
      for (const k of others.slice(0, WIPE_CAP - n)) {
        await env.KV.delete(k);
        n++;
        if (n >= WIPE_CAP) { hasMore = true; break; }
      }
      if (!hasMore) {
        // دیگر هیچ حسابی نمانده — حذف خودِ مدیر (آخرین مرحله)
        for (const k of ['user:' + me, 'sess:' + au.token, 'sessidx:' + me].slice(0, WIPE_CAP - n)) {
          await env.KV.delete(k);
          n++;
        }
      }
    }
    return ok({ deleted: n, hasMore });
  }

  return null;
}

/* ============================================================
 * روتر اصلی
 * ============================================================ */
async function handle(req, env) {
  if (!env || !env.KV) {
    return bad('اتصال KV تنظیم نشده است. در تنظیمات Worker یک KV Namespace با نام متغیر KV متصل کنید.', 500);
  }
  const url = new URL(req.url);
  const path = url.pathname.replace(/\/+$/, '') || '/';
  const method = req.method;

  if (method === 'GET' && (path === '/' || path === '/admin' || path === '/index.html')) return htmlResponse();
  if (method === 'GET' && path === '/favicon.ico') return new Response(null, { status: 204, headers: { 'Cache-Control': 'max-age=86400' } });
  if (method === 'GET' && path === '/favicon.svg') return new Response(FAVICON_SVG, { status: 200, headers: { 'Content-Type': 'image/svg+xml', 'Cache-Control': 'public, max-age=86400' } });

  if (path === '/api/ping') return ok({ t: now(), name: APP_NAME, ver: APP_VER, dev: APP_DEV });
  if (path === '/api/info') {
    const cfg = await getConfig(env);
    return ok({ name: cfg.serverName || APP_NAME, ver: APP_VER, dev: APP_DEV });
  }

  if (path.startsWith('/api/')) {
    if (method === 'POST' && !originOk(req, url)) return bad('درخواست از مبدأ غیرمجاز', 403);
    const body = (method === 'POST') ? await readBody(req) : {};
    const au = await auth(env, req);
    if (path === '/api/register' || path === '/api/login') return handleAuth(path, url, method, req, env, null, body);
    if (!au) return bad('برای ادامه ابتدا وارد شوید', 401);
    if (au.u.banned) return bad('حساب شما توسط مدیر مسدود شده است', 403);
    const r1 = await handleAuth(path, url, method, req, env, au, body);
    if (r1) return r1;
    const r2 = await handleChat(path, url, method, req, env, au, body);
    if (r2) return r2;
    if (path.startsWith('/api/admin/')) {
      if (!au.u.admin) return bad('این بخش فقط برای مدیران سیستم است', 403);
      return handleAdmin(path, url, method, req, env, au, body);
    }
    return bad('مسیر یافت نشد', 404);
  }

  return htmlResponse(); // هر مسیر دیگری → رابط کاربری
}

export default {
  async fetch(req, env, ctx) {
    try {
      return await handle(req, env);
    } catch (e) {
      try { console.error('SM error:', (e && e.message) || e); } catch (_) {}
      // پیام خطای داخلی پاک‌سازی‌شده — جزئیات فقط در لاگ
      return bad('خطای داخلی سرور؛ لطفاً چند لحظه بعد دوباره تلاش کنید', 500);
    }
  }
};
