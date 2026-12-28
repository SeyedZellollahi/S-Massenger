📱 S-Massenger

<div align="center">

https://img.shields.io/badge/version-1.1-6366f1?style=for-the-badge&logo=github
https://img.shields.io/badge/Cloudflare-Workers-F38020?style=for-the-badge&logo=cloudflare&logoColor=white
https://img.shields.io/badge/E2E-Encrypted-22d3ee?style=for-the-badge&logo=letsencrypt&logoColor=white
https://img.shields.io/badge/License-MIT-22c55e?style=for-the-badge
https://img.shields.io/badge/Language-Persian-ef4444?style=for-the-badge

پیام‌رسان امن با رمزنگاری سرتاسری روی Cloudflare Workers (پلن رایگان)

یک فایل واحد: سرور API + رابط کاربری کامل — بدون نیاز به سرور، دیتابیس یا هزینه‌ی ماهانه

🚀 نصب سریع • 🔐 امنیت • 📡 API • ❓ سوالات

توسعه‌دهنده: SeyedZellollahi

</div>

---

📖 معرفی

S-Massenger یک پیام‌رسان کامل و سرتاسری‌رمزنگاری‌شده (E2E) است که در قالب یک فایل جاوااسکریپت واحد نوشته شده و روی زیرساخت Cloudflare Workers (پلن رایگان) اجرا می‌شود.

✨ چه چیزی این پروژه را خاص می‌کند؟

ویژگی توضیح
🎯 تک‌فایلی سرور API و رابط کاربری در یک فایل _worker.js
🔐 E2E واقعی کلیدها فقط در مرورگر ساخته می‌شوند — سرور هیچ‌گاه متن پیام را نمی‌بیند
💰 رایگان روی پلن رایگان Cloudflare Workers بدون هیچ هزینه‌ای اجرا می‌شود
🧠 هوشمند بودجه‌بندی دقیق subrequest (سقف ۵۰) در همه‌ی مسیرها
🛡️ مقاوم در برابر هم‌نویسی هم‌زمان KV، Brute-Force، CSRF و...
🌐 فارسی و RTL رابط کاربری کاملاً فارسی با پشتیبانی کامل RTL
📱 ریسپانسیو طراحی موبایل‌فرست با تم تاریک/روشن
🚫 بدون وابستگی بدون هیچ کتابخانه‌ی خارجی؛ نه فریمورک، نه CDN سنگین

---

🔥 امکانات

<table>
<tr>
<td width="50%">

💬 پیام‌رسانی

· ✅ گفتگوی خصوصی (DM) با رمزنگاری E2E
· ✅ گروه‌ها (تا ۲۰ عضو)
· ✅ رمزنگاری گروهی با کلید پیچیده‌شده
· ✅ پیام تصویری (تا ~۱۱۸KB)
· ✅ پاسخ به پیام (Reply)
· ✅ واکنش با ایموجی (👍❤️😂😮😢🎉🔥🌹)
· ✅ حذف پیام
· ✅ جستجو در پیام‌ها
· ✅ تاریخ پیام با تقویم شمسی

</td>
<td width="50%">

👥 کاربران

· ✅ ثبت‌نام با کد دعوت
· ✅ احراز هویت PBKDF2 (۱۵۰,۰۰۰ دور)
· ✅ نشست ۳۰ روزه با تمدید خودکار
· ✅ قفل Brute-Force
· ✅ آنلاین/آخرین بازدید
· ✅ نشانگر «در حال نوشتن»
· ✅ مخاطب‌های مسدود
· ✅ پنل مدیر (Admin)

</td>
</tr>
</table>

🎨 تجربه کاربری

· 🌙 تم تاریک / روشن با تشخیص خودکار سیستم
· 💎 طراحی شیشه‌ای (Glassmorphism)
· 🔄 اسکلتون لودینگ زیبا
· 🔔 نوتیفیکیشن مرورگر
· 🔊 صدای اعلان
· ⚡ لودینگ تدریجی پیام‌ها (Infinite Scroll)
· 📱 طراحی کاملاً واکنش‌گرا (RTL)
· 🖼️ نمایشگر تصویر (Lightbox)

🛠️ زیرساخت

· 🧩 بودجه‌بندی subrequest (سقف ۵۰ پلن رایگان)
· 🔒 بررسی Origin برای POSTها
· 🚦 محدودسازی نرخ (Rate Limit) به‌ازای هر isolate
· 📦 صفحه‌بندی کامل KV
· ⏱️ زمان مونوتیک پیام‌ها (ترتیب هرگز جابه‌جا نمی‌شود)
· 🧹 مدیریت حافظه (Cache, localStorage, sessionStorage)

---

🏗️ معماری

```
┌─────────────────────────────────────────────────┐
│              مرورگر کاربر (Client)              │
│                                                 │
│  ┌─────────────────────────────────────────┐    │
│  │  UI (Vanilla JS + CSS-in-JS)            │    │
│  │  ├─ Auth / Registration                 │    │
│  │  ├─ Chat List + Chat Pane               │    │
│  │  ├─ Group Management                    │    │
│  │  └─ Admin Panel                         │    │
│  ├─────────────────────────────────────────┤    │
│  │  Crypto Layer (Web Crypto API)          │    │
│  │  ├─ ECDH P-256 (key exchange)           │    │
│  │  ├─ AES-256-GCM (message encryption)    │    │
│  │  └─ PBKDF2 (password → key derivation)  │    │
│  └─────────────────────────────────────────┘    │
└────────────────────┬────────────────────────────┘
                     │ HTTPS + JSON + Bearer Token
                     ▼
┌─────────────────────────────────────────────────┐
│         Cloudflare Worker (_worker.js)          │
│                                                 │
│  ┌─────────────────────────────────────────┐    │
│  │  HTTP Router + Auth (Bearer Token)      │    │
│  │  ├─ /api/register                       │    │
│  │  ├─ /api/login                          │    │
│  │  ├─ /api/chats, /api/msg, /api/grp      │    │
│  │  ├─ /api/keys, /api/react, /api/seen    │    │
│  │  └─ / (HTML UI)                         │    │
│  ├─────────────────────────────────────────┤    │
│  │  Validation Layer                       │    │
│  │  ├─ Rate Limiting (per-isolate)         │    │
│  │  ├─ Origin Check                        │    │
│  │  └─ Input Sanitization                  │    │
│  └─────────────────────────────────────────┘    │
└────────────────────┬────────────────────────────┘
                     │
                     ▼
┌─────────────────────────────────────────────────┐
│              Cloudflare KV (Storage)            │
│                                                 │
│  • user:<username>      — پروفایل کاربر        │
│  • sess:<token>         — نشست فعال            │
│  • inv:<code>           — کد دعوت              │
│  • lock:<username>      — قفل Brute-Force      │
│  • grp:<id>             — گروه و کلیدها        │
│  • gmem:<gid>:<user>    — عضویت گروه           │
│  • m:<cid>:<ts>:<rand>  — پیام رمزنگاری‌شده    │
│  • last:<cid>           — زمان آخرین پیام      │
│  • react:<cid>:<mid>    — واکنش‌ها             │
│  • read:<user>:<cid>    — خوانده‌شده‌ها         │
│  • typing:<cid>         — در حال نوشتن         │
│  • block:<u>:<t>        — مسدودسازی            │
│  • lastseen:<user>      — آخرین بازدید         │
│  • cfg:main             — تنظیمات سرور         │
└─────────────────────────────────────────────────┘
```

🔐 جریان رمزنگاری

```
[ثبت‌نام کاربر A]
  ↓
1. generateKey ECDH P-256 → (pubA, privA)
2. PBKDF2(pw, "sm-auth:" + username) → authHash
3. PBKDF2(pw, "sm-wrap:" + username) → wrapBits
4. AES-GCM(wrapBits, privA) → ذخیره در localStorage
5. ارسال (authHash, pubA) به سرور

[ارسال پیام A → B]
  ↓
1. دریافت pubB از سرور
2. ECDH(privA, pubB) → sharedKey
3. AES-GCM(sharedKey, "سلام") → (iv, ct)
4. ارسال (iv, ct) به سرور
5. سرور فقط (iv, ct) را در KV ذخیره می‌کند

[دریافت پیام B]
  ↓
1. دریافت (iv, ct) از سرور
2. ECDH(privB, pubA) → sharedKey (همان کلید)
3. AES-GCM-Decrypt(sharedKey, iv, ct) → "سلام"
```

🔒 سرور هیچ‌گاه به privA یا privB یا sharedKey دسترسی ندارد.

---

🚀 نصب و راه‌اندازی

پیش‌نیازها

· حساب Cloudflare (رایگان)
· Node.js 18+ (اختیاری، برای wrangler)
· مرورگر مدرن با پشتیبانی Web Crypto API

روش ۱: از طریق داشبورد Cloudflare (ساده‌ترین)

گام ۱: ساخت Worker

1. وارد داشبورد Cloudflare شوید → Workers & Pages
2. روی Create Application → Create Worker کلیک کنید
3. یک نام انتخاب کنید (مثلاً s-massenger) و Deploy کنید

گام ۲: ساخت KV Namespace

1. در منوی Workers → KV → Create a namespace
2. نام آن را دقیقاً KV بگذارید ⚠️ (مهم!)
3. پس از ساخت، ID آن را کپی کنید

گام ۳: اتصال KV به Worker

1. وارد Worker شوید → Settings → Variables
2. در بخش KV Namespace Bindings → Add binding
3. Variable name: KV (دقیقاً همین)
4. KV namespace: نامی که در گام ۲ ساختید
5. Save کنید

گام ۴: تنظیم کد راه‌اندازی (مهم!)

1. در Settings → Variables → Environment Variables
2. یک متغیر اضافه کنید:
   · Name: ADMIN_SETUP_CODE
   · Value: یک کد تصادفی امن (مثلاً MY-SECRET-ADMIN-2026-XYZ)
3. Save and deploy کنید

⚠️ توجه: اگر این متغیر را تنظیم نکنید، از کد پیش‌فرض SM-SETUP-2026-CHANGE-ME استفاده می‌شود که ناامن است.

گام ۵: آپلود کد

1. در Worker → Edit code (یا Quick Edit)
2. محتوای _worker.js را کامل کپی و جایگزین کنید
3. Save and deploy

گام ۶: دسترسی

· به آدرس https://s-massenger.<your-subdomain>.workers.dev بروید
· اولین کاربر با کد راه‌اندازی ثبت‌نام کنید → مدیر می‌شوید

---

روش ۲: با Wrangler CLI (توصیه‌شده برای توسعه)

```bash
# ۱. نصب wrangler
npm install -g wrangler

# ۲. ورود به Cloudflare
wrangler login

# ۳. ساخت پروژه
mkdir s-massenger && cd s-massenger

# ۴. کپی فایل
# فایل _worker.js را در این پوشه قرار دهید

# ۵. ساخت wrangler.toml
cat > wrangler.toml << 'EOF'
name = "s-massenger"
main = "_worker.js"
compatibility_date = "2024-01-01"

[[kv_namespaces]]
binding = "KV"
id = "<YOUR_KV_NAMESPACE_ID>"

[vars]
ADMIN_SETUP_CODE = "MY-SECRET-ADMIN-2026-XYZ"
EOF

# ۶. ساخت KV namespace
wrangler kv:namespace create KV
# ID خروجی را در wrangler.toml جایگزین کنید

# ۷. انتشار
wrangler deploy
```

---

روش ۳: Cloudflare Pages (Advanced Mode)

1. یک مخزن GitHub بسازید و _worker.js را در آن قرار دهید
2. در Cloudflare Dashboard → Pages → Create a project → Connect to Git
3. در Build settings:
   · Build command: (خالی بگذارید)
   · Build output directory: / (ریشه)
4. در Settings → Functions → KV namespace bindings:
   · Variable name: KV
   · KV namespace: نام KV ساخته‌شده
5. در Settings → Environment variables:
   · ADMIN_SETUP_CODE = کد امن شما
6. Deploy

---

⚙️ پیکربندی

متغیرهای محیطی

متغیر الزامی توضیح پیش‌فرض
ADMIN_SETUP_CODE ✅ توصیه‌شده کد راه‌اندازی مدیر (حداکثر ۳ مدیر) SM-SETUP-2026-CHANGE-ME ⚠️

تنظیمات سرور (از طریق پنل مدیر)

پس از ورود به‌عنوان مدیر، به پنل مدیریت دسترسی دارید:

تنظیم توضیح پیش‌فرض
serverName نام نمایشی سرور S-Massenger
maxMsgLen حداکثر طول پیام 8000
announce اعلان سراسری (نمایش به همه) خالی

محدودیت‌های سخت‌کدشده

ثابت مقدار توضیح
SESSION_TTL ۳۰ روز عمر نشست
MAX_MEMBERS ۲۰ حداکثر اعضای گروه
MAX_CT 16,384 حداکثر متن رمز پیام متنی
MAX_CT_IMG 160,000 حداکثر متن رمز پیام تصویری (~۱۱۸KB)
MAX_MSGS_FETCH ۴۰ حداکثر پیام در هر درخواست
DELETE_BUDGET ۴۰ حداکثر عملیات دسته‌ای
SEEN_MIN_INTERVAL ۴ دقیقه حداقل فاصله‌ی ثبت آخرین بازدید
TYPING_TTL ۶ ثانیه عمر نشانگر «در حال نوشتن»

محدودیت نرخ (Rate Limit)

عملیات سقف در دقیقه
ثبت‌نام ۱۰
ورود ۱۰
ارسال پیام ۶۰
واکنش ۴۰
typing ۲۵
read ۴۰
seen ۱۲
سایر ۶۰

---

🔐 امنیت و رمزنگاری

الگوریتم‌ها

کاربرد الگوریتم جزئیات
تبادل کلید ECDH P-256 crypto.subtle.generateKey
رمزنگاری پیام AES-256-GCM با IV ۱۲ بایتی
هش رمز عبور PBKDF2-SHA256 ۱۵۰,۰۰۰ دور
رمزنگاری کلید خصوصی AES-256-GCM با کلید مشتق از PBKDF2

جریان امنیتی

1. رمز عبور هرگز به سرور ارسال نمی‌شود
   · فقط authHash = PBKDF2(pw, "sm-auth:" + username)
   · سرور این هش را با sha256hex می‌گیرد و در KV ذخیره می‌کند
2. کلید خصوصی هرگز از مرورگر خارج نمی‌شود
   · privJwk با AES-GCM رمزنگاری می‌شود (کلید = PBKDF2(pw, "sm-wrap:" + username))
   · فقط رمزنگاری‌شده در localStorage ذخیره می‌شود
   · wrapBits موقتاً در sessionStorage (فقط برای تمدید)
3. سرور فقط ciphertext می‌بیند
   · پیام‌ها به‌صورت (iv, ct) ذخیره می‌شوند
   · سرور هیچ کلید رمزگشایی ندارد
   · حتی مدیر سرور نمی‌تواند پیام‌ها را بخواند
4. گروه‌ها با کلید گروهی
   · یک groupKey تصادفی ۳۲ بایتی ساخته می‌شود
   · برای هر عضو، با ECDH(privOwner, pubMember) پیچیده می‌شود
   · عضو با ECDH(privMember, pubOwner) کلید را باز می‌کند

محافظت‌ها

تهدید راهکار
Brute-Force ورود قفل حساب پس از ۱۰ تلاش ناموفق
CSRF بررسی Origin در همه‌ی POSTها
XSS textContent به‌جای innerHTML (به‌جز SVG ثابت)
Session Hijacking Token تصادفی ۳۲ بایتی + TTL + تمدید خودکار
Replay (خارج از محدوده — نیاز به سرور time-sync)
SQL Injection ❌ (بدون دیتابیس SQL)
KV Concurrent Write طراحی schema مقاوم (کلیدهای مستقل)

⚠️ هشدارهای امنیتی

· کد پیش‌فرض DEFAULT_SETUP_CODE را حتماً تغییر دهید
· HTTPS الزامی است (Cloudflare به‌صورت پیش‌فرض فراهم می‌کند)
· کلید خصوصی در مرورگر ذخیره می‌شود — در صورت پاک‌شدن localStorage، پیام‌های قدیمی غیرقابل‌رمزگشایی می‌شوند
· پشتیبان‌گیری از کلید خصوصی توصیه می‌شود (خارج از محدوده‌ی این نسخه)
· برای پیام‌های بسیار حساس، این پروژه یک «پیام‌رسان امن» است اما نه «Secure Messenger در سطح Signal» — برای موارد حیاتی از Signal استفاده کنید

---

📡 API (مرجع)

همه‌ی مسیرها با Content-Type: application/json و مسیرهای محافظت‌شده با هدر Authorization: Bearer <token>.

مسیرهای عمومی

متد مسیر بدنه توضیح
GET / — رابط کاربری HTML
GET /favicon.svg — آیکون
GET /api/health — بررسی سلامت
GET /api/config — تنظیمات عمومی

احراز هویت

```http
POST /api/register
{
  "u": "ali_2000",
  "dn": "علی محمدی",
  "ah": "<sha256(pbkdf2(pw, 'sm-auth:ali_2000'))>",
  "pk": { "kty": "EC", ... },   // JWK کلید عمومی
  "invite": "SM-XXXX-XXXX"
}
→ { "ok": true, "token": "...", "me": {...}, "cfg": {...} }
```

```http
POST /api/login
{ "u": "ali_2000", "ah": "<authHash>" }
→ { "ok": true, "token": "...", "me": {...}, "cfg": {...} }
```

کاربران و کلیدها

```http
GET /api/user?u=ali_2000
→ { "ok": true, "user": { "u": "...", "dn": "...", "lastSeen": 1234567890 } }
```

```http
POST /api/keys
{ "us": ["ali_2000", "sara_99"] }
→ { "ok": true, "keys": { "ali_2000": <JWK>, ... } }
```

```http
GET /api/users?q=ali
→ { "ok": true, "users": [{ "u": "...", "dn": "..." }, ...] }
```

```http
POST /api/presence
{ "us": ["ali_2000"] }
→ { "ok": true, "seen": { "ali_2000": 1234567890 } }
```

گفتگوها

```http
GET /api/chats
→ {
  "ok": true,
  "dms": [{ "u": "ali_2000", "last": 1234567890, "read": 1234567890, "typing": false }],
  "grps": [{ "id": "g_abc", "name": "تیم", "last": 1234567890, "read": -1, "typing": false }]
}
```

```http
POST /api/msg/send
{
  "cid": "dm:ali_2000|sara_99",
  "ct": "<base64 ciphertext>",
  "iv": "<base64 iv>",           // برای پیام متنی
  "k": "dm",                     // "dm" یا "grp"
  "mk": "txt",                   // "txt" یا "img"
  "rt": "<msgId>"                // اختیاری: پاسخ به پیام
}
→ { "ok": true, "id": "<msgId>", "ts": 1234567890 }
```

```http
GET /api/msg/list?cid=dm:ali_2000|sara_99&before=<ts>&limit=40
→ {
  "ok": true,
  "msgs": [{ "id": "...", "f": "ali_2000", "t": "sara_99", "ts": 1234567890, "ct": "...", "iv": "...", "k": "dm", "mk": "txt", "rt": null }],
  "hasMore": true
}
```

```http
POST /api/msg/delete
{ "cid": "dm:ali_2000|sara_99", "id": "<msgId>" }
→ { "ok": true }
```

```http
POST /api/react
{ "cid": "dm:ali_2000|sara_99", "id": "<msgId>", "emoji": "👍" }
→ { "ok": true, "reacts": { "👍": ["ali_2000", "sara_99"] } }
```

```http
POST /api/read
{ "cid": "dm:ali_2000|sara_99", "ts": 1234567890 }
→ { "ok": true }
```

```http
POST /api/seen
{ }
→ { "ok": true }
```

```http
POST /api/typing
{ "cid": "dm:ali_2000|sara_99" }
→ { "ok": true }
```

گروه‌ها

```http
POST /api/grp/create
{
  "name": "تیم توسعه",
  "members": ["sara_99", "reza_01"],
  "wk": { "sara_99": "<wrapped groupKey>", "reza_01": "<wrapped groupKey>" }
}
→ { "ok": true, "id": "g_abc" }
```

```http
GET /api/grp/get?gid=g_abc
→ {
  "ok": true,
  "group": {
    "id": "g_abc",
    "name": "تیم توسعه",
    "owner": "ali_2000",
    "members": [
      { "u": "ali_2000", "dn": "علی", "by": "ali_2000", "wk": "<base64>" },
      { "u": "sara_99", "dn": "سارا", "by": "ali_2000", "wk": "<base64>" }
    ]
  }
}
```

پنل مدیر

```http
GET /api/admin/stats
→ { "ok": true, "stats": { "users": 12, "groups": 3, "msgs": 456 } }
```

```http
POST /api/admin/cfg
{ "serverName": "...", "maxMsgLen": 8000, "announce": "..." }
→ { "ok": true }
```

```http
POST /api/admin/invite
{ "code": "SM-XXXX-XXXX", "exp": 86400 }
→ { "ok": true }
```

---

📂 ساختار KV

```
user:<username>         → { u, dn, ah, pk, admin, bio, ts }
sess:<token>            → { u, exp }
sessidx:<user>          → [token1, token2, ...]
inv:<code>              → { by, exp, max }
lock:<username>         → { n, until }
grp:<id>                → { id, name, owner, members, ts }
gmem:<gid>:<user>       → { u, by, wk }
m:<cid>:<ts16>:<rand>   → { f, t, ct, iv, k, mk, rt, ts }
last:<cid>              → ts
read:<user>:<cid>       → ts
typing:<cid>            → { u, exp }
react:<cid>:<mid>       → { emoji: [u1, u2] }
block:<user>:<target>   → 1
lastseen:<user>         → ts
cfg:main                → { serverName, maxMsgLen, announce, announceTs }
meta:<key>              → هرچیز
```

نکته: cid می‌تواند : داشته باشد (مثل dm:ali_2000|sara_99). زمان پیام در ۱۶ کاراکتر اول بعد از prefix هگز ذخیره می‌شود تا مرتب‌سازی Lexicographic معتبر باشد.

---

🧪 تست محلی

```bash
# ۱. نصب wrangler (اگر نکرده‌اید)
npm install -g wrangler

# ۲. اجرای سرور محلی
wrangler dev

# ۳. مرورگر
# به http://localhost:8787 بروید
```

نکته: برای تست محلی، KV namespace هم باید ساخته شود. در wrangler.toml:

```toml
[[kv_namespaces]]
binding = "KV"
id = "<local-dev-id>"
preview_id = "<local-preview-id>"
```

---

🐛 عیب‌یابی

مشکل راه‌حل
«KV namespace not found» مطمئن شوید نام اتصال دقیقاً KV است
«Invalid setup code» ADMIN_SETUP_CODE را بررسی کنید
«Private key not found» localStorage پاک شده؛ نمی‌توانید پیام‌های قدیمی را بخوانید
«Rate limited» کمی صبر کنید (محدودیت ۱ دقیقه‌ای)
«Message too long» طول پیام از maxMsgLen بیشتر است
«Group limit reached» حداکثر ۲۰ عضو مجاز است
پیام‌ها رمزگشایی نمی‌شوند مطمئن شوید با همان مرورگر/دستگاه وارد شده‌اید
«Subrequest limit» پلن رایگان: حداکثر ۵۰ subrequest در هر درخواست

---

⚠️ محدودیت‌ها (پلن رایگان Cloudflare)

منبع سقف روزانه سقف ماهانه
درخواست‌های Worker ۱۰۰,۰۰۰ ۳,۰۰۰,۰۰۰
Subrequest per invocation ۵۰ —
عملیات KV (Read) ۱۰۰,۰۰۰ ۱,۰۰۰,۰۰۰
عملیات KV (Write) ۱,۰۰۰ ۱,۰۰۰
ذخیره‌سازی KV — ۱ GB

💡 نکته: به دلیل محدودیت ۵۰ subrequest در هر invocation، کد از بودجه‌بندی دقیق استفاده می‌کند. اگر روی پلن پرداختی هستید، می‌توانید مقادیر MAX_MSGS_FETCH و DELETE_BUDGET را افزایش دهید.

---

🛠️ توسعه

ساختار فایل

```
_worker.js          # همه‌چیز در یک فایل
├── پیکربندی        # APP_NAME, APP_VER, ...
├── ابزارها         # rnd, sha256hex, readBody, ...
├── KV Schema       # K.user, K.msg, ...
├── Auth            # auth, rateLimited, originOk
├── Validation      # okCipher, cleanText, ...
├── Router          # API handlers
└── APP_HTML        # رابط کاربری (HTML + CSS + JS)
```

راه‌اندازی محیط توسعه

```bash
git clone https://github.com/SeyedZellollahi/s-massenger.git
cd s-massenger

npm install -g wrangler
wrangler login

# ساخت KV محلی
wrangler kv:namespace create KV --preview

# اجرا
wrangler dev
```

ایده‌های بهبود

· 🔄 افزودن Web Push (با Service Worker)
· 📎 ارسال فایل (فعلاً فقط تصویر)
· 🎙️ پیام صوتی
· 🔍 جستجوی سراسری
· 💾 پشتیبان‌گیری از کلید خصوصی
· 🌐 چندزبانه (fa, en, ar)
· 📊 نمودار آمار پیشرفته
· 🧪 تست‌های خودکار (Vitest + Miniflare)

---

🤝 مشارکت

مشارکت‌کنندگان عزیز خوش‌آمدید!

1. Fork کنید
2. یک branch بسازید: git checkout -b feature/my-feature
3. Commit کنید: git commit -am 'افزودن ویژگی جدید'
4. Push کنید: git push origin feature/my-feature
5. یک Pull Request باز کنید

قواعد کد

· ✅ از 'use strict'; استفاده کنید
· ✅ به RTL و فارسی بودن UI پایبند باشید
· ✅ قبل از ارسال PR، wrangler dev را تست کنید
· ✅ کد را با کامنت‌های فارسی/انگلیسی مستند کنید

---

📜 مجوز

```
MIT License

Copyright (c) 2026 SeyedZellollahi

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

---

❓ سوالات متداول

<details>
<summary><b>آیا مدیر سرور می‌تواند پیام‌های من را بخواند؟</b></summary>

نه. سرور فقط (iv, ct) را ذخیره می‌کند و هیچ کلیدی ندارد. کلیدهای رمزنگاری فقط در مرورگر شما ساخته و ذخیره می‌شوند.

</details>

<details>
<summary><b>اگر رمز عبورم را فراموش کنم چه می‌شود؟</b></summary>

هیچ راهی برای بازیابی وجود ندارد. کلید خصوصی با رمز عبور شما (PBKDF2) رمزنگاری شده. بدون رمز، نه می‌توانید وارد شوید، نه پیام‌های قدیمی را بخوانید.

</details>

<details>
<summary><b>چند کاربر می‌توانم داشته باشم؟</b></summary>

روی پلن رایگان، عملاً محدودیتی از نظر تعداد کاربر وجود ندارد، اما به دلیل سقف ۵۰ subrequest در هر درخواست، گروه‌ها حداکثر ۲۰ عضو دارند.

</details>

<details>
<summary><b>آیا می‌توانم چند سرور مختلف بسازم؟</b></summary>

بله. هر Worker با یک KV namespace جداگانه، یک سرور مستقل است. می‌توانید چندین نمونه بسازید.

</details>

<details>
<summary><b>آیا از پیام صوتی/فایل پشتیبانی می‌کند؟</b></summary>

فعلاً فقط پیام متنی و تصویر (تا ~۱۱۸KB). برای فایل، می‌توانید از سرویس‌های دیگر (مثل Cloudflare R2) استفاده کنید و لینک را در پیام بفرستید.

</details>

<details>
<summary><b>چرا محدودیت تصویر ۱۱۸KB است؟</b></summary>

به دلیل سقف ۱۶۰,۰۰۰ کاراکتری MAX_CT_IMG و این‌که هر تصویر به Base64 تبدیل می‌شود (تقریباً ۱.۳۳ برابر). برای تصاویر بزرگ‌تر باید از سرویس‌های ذخیره‌سازی فایل استفاده کنید.

</details>

<details>
<summary><b>چطور مدیر دیگری اضافه کنم؟</b></summary>

حداکثر ۳ مدیر مجاز است. کاربران با ADMIN_SETUP_CODE ثبت‌نام کنند تا مدیر شوند.

</details>

<details>
<summary><b>اگر Cloudflare Worker من مسدود شود چه؟</b></summary>

همه‌ی داده‌ها در KV هستند. Worker دیگری بسازید، KV را متصل کنید، کد را آپلود کنید — همه‌چیز بازمی‌گردد.

</details>

---

🌟 حمایت

اگر این پروژه برایتان مفید بود:

· ⭐ به پروژه Star بدهید
· 🐛 Bug گزارش دهید
· 💡 Idea پیشنهاد دهید
· 🔗 به دوستانتان معرفی کنید

---

<div align="center">

💚 ساخته شده با عشق در ایران

S-Massenger v1.1 — پیام‌رسان امن، رایگان، بی‌سرور

⬆ بازگشت به بالا

</div>

---

<div align="center">
<sub>توسعه‌دهنده: <b>SeyedZellollahi</b> • مجوز: MIT • نسخه: 1.1</sub>
</div>
