<div align="center">

📱 S-Massenger

🔐 پیام‌رسان امن با رمزنگاری سرتاسری | Secure End-to-End Encrypted Messenger

https://img.shields.io/badge/Version-1.1-6366f1?style=for-the-badge&logo=semanticrelease&logoColor=white
https://img.shields.io/badge/Cloudflare-Workers-F38020?style=for-the-badge&logo=cloudflare&logoColor=white
https://img.shields.io/badge/End--to--End-Encrypted-22d3ee?style=for-the-badge&logo=letsencrypt&logoColor=white
https://img.shields.io/badge/License-MIT-22c55e?style=for-the-badge&logo=opensourceinitiative&logoColor=white
https://img.shields.io/badge/فارسی-English-ef4444?style=for-the-badge&logo=googletranslate&logoColor=white

<br>

🇮🇷 فارسی • 🇬🇧 English

<br>

🚀 یک فایل واحد — سرور API و رابط کاربری کامل روی Cloudflare Workers (پلن رایگان)
🚀 One single file — full API server and UI on Cloudflare Workers (Free Tier)

<br>

🚀 نصب سریع • ✨ امکانات • 🔐 امنیت • 📡 API • ❓ سوالات

</div>

---

<div align="center">

👨💻 توسعه‌دهنده / Developer

SeyedZellollahi

</div>

---

📖 درباره‌ی پروژه / About

<table>
<tr>
<td width="50%" valign="top">

🇮🇷 فارسی

S-Massenger یک پیام‌رسان کامل و سرتاسری‌رمزنگاری‌شده (E2E) است که در قالب یک فایل جاوااسکریپت واحد نوشته شده و روی زیرساخت Cloudflare Workers (پلن رایگان) اجرا می‌شود.

نکته‌ی کلیدی: سرور فقط «متن رمزشده» را ذخیره می‌کند و هیچ کلیدی ندارد. حتی مدیر سرور هم نمی‌تواند پیام‌های شما را بخواند.

</td>
<td width="50%" valign="top">

🇬🇧 English

S-Massenger is a complete, end-to-end encrypted messenger written as a single JavaScript file that runs on Cloudflare Workers (Free Tier).

Key point: The server only stores "encrypted text" and holds no keys. Even the server administrator cannot read your messages.

</td>
</tr>
</table>

---

✨ امکانات / Features

<table>
<tr>
<th width="50%">🇮🇷 پیام‌رسانی</th>
<th width="50%">🇬🇧 Messaging</th>
</tr>
<tr>
<td>

· ✅ گفتگوی خصوصی (DM) با رمزنگاری E2E
· ✅ گروه‌ها (تا ۲۰ عضو)
· ✅ رمزنگاری گروهی با کلید پیچیده‌شده
· ✅ پیام تصویری (تا ~۱۱۸KB)
· ✅ پاسخ به پیام (Reply)
· ✅ واکنش با ایموجی
· ✅ حذف پیام
· ✅ جستجو در پیام‌ها
· ✅ تاریخ پیام با تقویم شمسی

</td>
<td>

· ✅ Private DM with E2E encryption
· ✅ Groups (up to 20 members)
· ✅ Group encryption with wrapped key
· ✅ Image messages (~118KB max)
· ✅ Reply to message
· ✅ Emoji reactions
· ✅ Delete message
· ✅ Search in messages
· ✅ Persian calendar dates

</td>
</tr>
</table>

<table>
<tr>
<th width="50%">🇮🇷 کاربران و امنیت</th>
<th width="50%">🇬🇧 Users & Security</th>
</tr>
<tr>
<td>

· ✅ ثبت‌نام با کد دعوت
· ✅ احراز هویت PBKDF2 (۱۵۰,۰۰۰ دور)
· ✅ نشست ۳۰ روزه با تمدید خودکار
· ✅ قفل Brute-Force
· ✅ آنلاین/آخرین بازدید
· ✅ نشانگر «در حال نوشتن»
· ✅ مخاطب‌های مسدود
· ✅ پنل مدیر (Admin)

</td>
<td>

· ✅ Registration with invite code
· ✅ PBKDF2 authentication (150,000 rounds)
· ✅ 30-day session with auto-renew
· ✅ Brute-force lock
· ✅ Online / Last seen
· ✅ "Typing…" indicator
· ✅ Blocked contacts
· ✅ Admin panel

</td>
</tr>
</table>

<table>
<tr>
<th width="50%">🇮🇷 رابط کاربری</th>
<th width="50%">🇬🇧 User Interface</th>
</tr>
<tr>
<td>

· 🌙 تم تاریک / روشن با تشخیص خودکار
· 💎 طراحی شیشه‌ای (Glassmorphism)
· 🔄 اسکلتون لودینگ زیبا
· 🔔 نوتیفیکیشن مرورگر
· 🔊 صدای اعلان
· ⚡ لودینگ تدریجی پیام‌ها
· 📱 کاملاً واکنش‌گرا (RTL)
· 🖼️ نمایشگر تصویر (Lightbox)

</td>
<td>

· 🌙 Dark / Light theme with auto-detect
· 💎 Glassmorphism design
· 🔄 Beautiful skeleton loading
· 🔔 Browser notifications
· 🔊 Notification sound
· ⚡ Infinite scroll messages
· 📱 Fully responsive (RTL)
· 🖼️ Image lightbox

</td>
</tr>
</table>

---

🏗️ معماری / Architecture

<div align="center">

```
┌─────────────────────────────────────────────────────────┐
│              👤 مرورگر کاربر / User Browser              │
│                                                         │
│  ┌───────────────────────────────────────────────────┐  │
│  │  🎨 UI Layer (Vanilla JS + CSS-in-JS)             │  │
│  │  ├─ Auth / Registration                           │  │
│  │  ├─ Chat List + Chat Pane                         │  │
│  │  ├─ Group Management                              │  │
│  │  └─ Admin Panel                                   │  │
│  ├───────────────────────────────────────────────────┤  │
│  │  🔐 Crypto Layer (Web Crypto API)                 │  │
│  │  ├─ ECDH P-256   (key exchange)                   │  │
│  │  ├─ AES-256-GCM  (message encryption)             │  │
│  │  └─ PBKDF2       (password → key)                 │  │
│  └───────────────────────────────────────────────────┘  │
└─────────────────────────┬───────────────────────────────┘
                          │ HTTPS + JSON + Bearer Token
                          ▼
┌─────────────────────────────────────────────────────────┐
│         ⚡ Cloudflare Worker (_worker.js)               │
│                                                         │
│  ┌───────────────────────────────────────────────────┐  │
│  │  🛣️ HTTP Router + Auth                            │  │
│  │  ├─ /api/register                                 │  │
│  │  ├─ /api/login                                    │  │
│  │  ├─ /api/chats, /api/msg, /api/grp                │  │
│  │  ├─ /api/keys, /api/react, /api/seen              │  │
│  │  └─ / (HTML UI)                                   │  │
│  ├───────────────────────────────────────────────────┤  │
│  │  🛡️ Validation Layer                              │  │
│  │  ├─ Rate Limiting (per-isolate)                   │  │
│  │  ├─ Origin Check                                  │  │
│  │  └─ Input Sanitization                            │  │
│  └───────────────────────────────────────────────────┘  │
└─────────────────────────┬───────────────────────────────┘
                          │
                          ▼
┌─────────────────────────────────────────────────────────┐
│           💾 Cloudflare KV (Storage)                    │
│                                                         │
│  • user:<username>      → profile                       │
│  • sess:<token>         → active session                │
│  • inv:<code>           → invite code                   │
│  • lock:<username>      → brute-force lock              │
│  • grp:<id>             → group + keys                  │
│  • gmem:<gid>:<user>    → group membership              │
│  • m:<cid>:<ts>:<rand>  → encrypted message             │
│  • last:<cid>           → last message ts               │
│  • react:<cid>:<mid>    → reactions                     │
│  • read:<user>:<cid>    → read receipts                 │
│  • typing:<cid>         → typing indicator              │
│  • block:<u>:<t>        → blocking                      │
│  • lastseen:<user>      → last seen                     │
│  • cfg:main             → server config                 │
└─────────────────────────────────────────────────────────┘
```

</div>

---

🔐 امنیت و رمزنگاری / Security & Crypto

🔑 الگوریتم‌ها / Algorithms

کاربرد / Purpose الگوریتم / Algorithm جزئیات / Details
تبادل کلید / Key exchange ECDH P-256 crypto.subtle.generateKey
رمزنگاری پیام / Message encryption AES-256-GCM with 12-byte IV
هش رمز / Password hash PBKDF2-SHA256 150,000 rounds
رمزنگاری کلید خصوصی / Private key encryption AES-256-GCM key derived from PBKDF2

🛡️ جریان امنیتی / Security Flow

<table>
<tr>
<td width="50%" valign="top">

🇮🇷 مراحل:

1. رمز عبور هرگز به سرور ارسال نمی‌شود
   · فقط authHash = PBKDF2(pw, "sm-auth:" + username)
2. کلید خصوصی هرگز از مرورگر خارج نمی‌شود
   · با AES-GCM رمزنگاری و در localStorage ذخیره می‌شود
3. سرور فقط ciphertext می‌بیند
   · پیام‌ها به‌صورت (iv, ct) ذخیره می‌شوند
4. گروه‌ها با کلید گروهی
   · groupKey تصادفی ۳۲ بایتی
   · پیچیده‌شده با ECDH برای هر عضو

</td>
<td width="50%" valign="top">

🇬🇧 Steps:

1. Password is never sent to server
   · Only authHash = PBKDF2(pw, "sm-auth:" + username)
2. Private key never leaves the browser
   · Encrypted with AES-GCM, stored in localStorage
3. Server only sees ciphertext
   · Messages stored as (iv, ct)
4. Groups use a group key
   · Random 32-byte groupKey
   · Wrapped with ECDH per member

</td>
</tr>
</table>

🚨 تهدیدها و راهکارها / Threats & Mitigations

تهدید / Threat راهکار / Mitigation
Brute-force ورود قفل حساب پس از ۱۰ تلاش ناموفق
CSRF بررسی Origin در همه‌ی POSTها
XSS textContent به‌جای innerHTML
Session Hijacking Token تصادفی ۳۲ بایتی + TTL + تمدید
KV Concurrent Write Schema مقاوم (کلیدهای مستقل)

⚠️ هشدارهای امنیتی / Security Warnings

[!CAUTION]

· کد پیش‌فرض DEFAULT_SETUP_CODE را حتماً تغییر دهید / Change the default DEFAULT_SETUP_CODE
· HTTPS الزامی است / HTTPS is required
· کلید خصوصی در مرورگر ذخیره می‌شود — پاک‌شدن localStorage یعنی پیام‌های قدیمی غیرقابل‌بازیابی / Private key is stored in browser — clearing localStorage means old messages are unrecoverable
· برای موارد فوق‌حساس از Signal استفاده کنید / For highly sensitive use, use Signal

---

🚀 نصب و راه‌اندازی / Quick Start

📋 پیش‌نیازها / Prerequisites

نیاز / Need توضیح / Description
حساب Cloudflare ثبت‌نام رایگان / Free signup
Node.js 18+ (اختیاری) برای Wrangler CLI / For Wrangler CLI
مرورگر مدرن با پشتیبانی Web Crypto API / With Web Crypto API

---

🎯 روش ۱: داشبورد Cloudflare (ساده‌ترین) / Method 1: Cloudflare Dashboard (Easiest)

<table>
<tr>
<th width="50%">🇮🇷</th>
<th width="50%">🇬🇧</th>
</tr>
<tr>
<td>

گام ۱: ساخت Worker

1. داشبورد Cloudflare → Workers & Pages
2. Create Application → Create Worker
3. نام انتخابی، سپس Deploy

گام ۲: ساخت KV Namespace

1. منوی KV → Create a namespace
2. نام: KV ⚠️ (دقیقاً همین نام)

گام ۳: اتصال KV به Worker

1. Worker → Settings → Variables
2. KV Namespace Bindings → Add binding
3. Variable name: KV
4. KV namespace: نام ساخته‌شده
5. Save

گام ۴: کد راه‌اندازی

1. Environment Variables → Add variable
2. Name: ADMIN_SETUP_CODE
3. Value: یک کد تصادفی امن
4. Save and deploy

گام ۵: آپلود کد

1. Edit code → جایگزینی محتوای _worker.js
2. Save and deploy

گام ۶: شروع

· آدرس https://<name>.<subdomain>.workers.dev
· اولین کاربر با ADMIN_SETUP_CODE ثبت‌نام کند → مدیر می‌شود

</td>
<td>

Step 1: Create Worker

1. Cloudflare Dashboard → Workers & Pages
2. Create Application → Create Worker
3. Pick a name, then Deploy

Step 2: Create KV Namespace

1. KV menu → Create a namespace
2. Name it KV ⚠️ (exactly this)

Step 3: Bind KV to Worker

1. Worker → Settings → Variables
2. KV Namespace Bindings → Add binding
3. Variable name: KV
4. KV namespace: the one you created
5. Save

Step 4: Setup Code

1. Environment Variables → Add variable
2. Name: ADMIN_SETUP_CODE
3. Value: a random secure code
4. Save and deploy

Step 5: Upload Code

1. Edit code → replace with _worker.js content
2. Save and deploy

Step 6: Go Live

· Visit https://<name>.<subdomain>.workers.dev
· First user with ADMIN_SETUP_CODE becomes admin

</td>
</tr>
</table>

---

⚡ روش ۲: Wrangler CLI (توصیه‌شده) / Method 2: Wrangler CLI (Recommended)

```bash
# 1️⃣ Install wrangler
npm install -g wrangler

# 2️⃣ Login
wrangler login

# 3️⃣ Create project
mkdir s-massenger && cd s-massenger

# 4️⃣ Place _worker.js in this folder

# 5️⃣ Create wrangler.toml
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

# 6️⃣ Create KV namespace
wrangler kv:namespace create KV
# Copy the ID into wrangler.toml

# 7️⃣ Deploy
wrangler deploy
```

---

🌐 روش ۳: Cloudflare Pages (Advanced Mode) / Method 3

1. Create a GitHub repo and add _worker.js
2. Cloudflare Dashboard → Pages → Connect to Git
3. Build settings:
   · Build command: (empty)
   · Build output directory: /
4. Settings → Functions → KV bindings:
   · Variable name: KV
5. Environment variables:
   · ADMIN_SETUP_CODE = your secure code
6. Deploy

---

⚙️ پیکربندی / Configuration

🔧 متغیرهای محیطی / Environment Variables

متغیر / Variable الزامی / Required توضیح / Description پیش‌فرض / Default
ADMIN_SETUP_CODE ✅ ⚠️ کد راه‌اندازی مدیر (حداکثر ۳ مدیر) SM-SETUP-2026-CHANGE-ME ⚠️

🎛️ تنظیمات سرور (پنل مدیر) / Server Settings (Admin Panel)

تنظیم / Setting توضیح / Description پیش‌فرض / Default
serverName نام نمایشی سرور S-Massenger
maxMsgLen حداکثر طول پیام 8000
announce اعلان سراسری (خالی)

📏 محدودیت‌های سخت‌کدشده / Hardcoded Limits

ثابت / Constant مقدار / Value توضیح / Description
SESSION_TTL 30 days عمر نشست / Session lifetime
MAX_MEMBERS 20 حداکثر اعضای گروه / Max group members
MAX_CT 16,384 حداکثر رمز متن / Max text cipher
MAX_CT_IMG 160,000 حداکثر رمز تصویر (~۱۱۸KB)
MAX_MSGS_FETCH 40 حداکثر پیام در هر درخواست
DELETE_BUDGET 40 عملیات دسته‌ای
SEEN_MIN_INTERVAL 4 min حداقل فاصله‌ی ثبت بازدید
TYPING_TTL 6 s عمر نشانگر نوشتن

🚦 محدودیت نرخ / Rate Limits

عملیات / Operation سقف در دقیقه / Per-minute limit
ثبت‌نام / Register 10
ورود / Login 10
ارسال پیام / Send 60
واکنش / React 40
typing 25
read 40
seen 12
سایر / Misc 60

---

📡 مرجع API / API Reference

همه‌ی مسیرها Content-Type: application/json و مسیرهای محافظت‌شده با هدر Authorization: Bearer <token>

All endpoints use Content-Type: application/json, protected routes require Authorization: Bearer <token>

🌐 عمومی / Public

متد مسیر توضیح
GET / رابط کاربری HTML / HTML UI
GET /favicon.svg آیکون / Icon
GET /api/health بررسی سلامت / Health check
GET /api/config تنظیمات عمومی / Public config

🔑 احراز هویت / Auth

<details>
<summary><b>POST /api/register</b> — ثبت‌نام / Register</summary>

```http
POST /api/register
{
  "u": "ali_2000",
  "dn": "علی محمدی",
  "ah": "<sha256(pbkdf2(pw, 'sm-auth:ali_2000'))>",
  "pk": { "kty": "EC", ... },
  "invite": "SM-XXXX-XXXX"
}
```

پاسخ / Response:

```json
{ "ok": true, "token": "...", "me": {...}, "cfg": {...} }
```

</details>

<details>
<summary><b>POST /api/login</b> — ورود / Login</summary>

```http
POST /api/login
{ "u": "ali_2000", "ah": "<authHash>" }
```

پاسخ / Response:

```json
{ "ok": true, "token": "...", "me": {...}, "cfg": {...} }
```

</details>

👥 کاربران / Users

<details>
<summary><b>GET /api/user?u=ali_2000</b></summary>

```json
{ "ok": true, "user": { "u": "...", "dn": "...", "lastSeen": 1234567890 } }
```

</details>

<details>
<summary><b>POST /api/keys</b> — دریافت کلیدهای عمومی / Get public keys</summary>

```http
POST /api/keys
{ "us": ["ali_2000", "sara_99"] }
```

```json
{ "ok": true, "keys": { "ali_2000": <JWK>, "sara_99": <JWK> } }
```

</details>

<details>
<summary><b>GET /api/users?q=ali</b> — جستجو / Search</summary>

```json
{ "ok": true, "users": [{ "u": "...", "dn": "..." }] }
```

</details>

<details>
<summary><b>POST /api/presence</b></summary>

```http
POST /api/presence
{ "us": ["ali_2000"] }
```

```json
{ "ok": true, "seen": { "ali_2000": 1234567890 } }
```

</details>

💬 گفتگوها / Chats

<details>
<summary><b>GET /api/chats</b></summary>

```json
{
  "ok": true,
  "dms": [{ "u": "ali_2000", "last": 1234567890, "read": 1234567890, "typing": false }],
  "grps": [{ "id": "g_abc", "name": "تیم", "last": 1234567890, "read": -1, "typing": false }]
}
```

</details>

<details>
<summary><b>POST /api/msg/send</b> — ارسال پیام / Send message</summary>

```http
POST /api/msg/send
{
  "cid": "dm:ali_2000|sara_99",
  "ct": "<base64 ciphertext>",
  "iv": "<base64 iv>",
  "k": "dm",
  "mk": "txt",
  "rt": "<msgId>"
}
```

```json
{ "ok": true, "id": "<msgId>", "ts": 1234567890 }
```

</details>

<details>
<summary><b>GET /api/msg/list</b> — دریافت پیام‌ها / Fetch messages</summary>

```http
GET /api/msg/list?cid=dm:ali_2000|sara_99&before=<ts>&limit=40
```

```json
{
  "ok": true,
  "msgs": [{ "id": "...", "f": "ali_2000", "t": "sara_99", "ts": 1234567890, "ct": "...", "iv": "...", "k": "dm", "mk": "txt" }],
  "hasMore": true
}
```

</details>

<details>
<summary><b>POST /api/msg/delete</b> — حذف پیام / Delete message</summary>

```http
POST /api/msg/delete
{ "cid": "dm:ali_2000|sara_99", "id": "<msgId>" }
```

</details>

<details>
<summary><b>POST /api/react</b> — واکنش / React</summary>

```http
POST /api/react
{ "cid": "dm:ali_2000|sara_99", "id": "<msgId>", "emoji": "👍" }
```

```json
{ "ok": true, "reacts": { "👍": ["ali_2000", "sara_99"] } }
```

</details>

<details>
<summary><b>POST /api/read</b> — خوانده‌شدن / Read receipt</summary>

```http
POST /api/read
{ "cid": "dm:ali_2000|sara_99", "ts": 1234567890 }
```

</details>

<details>
<summary><b>POST /api/seen</b> — آخرین بازدید / Last seen</summary>

```http
POST /api/seen
{ }
```

</details>

<details>
<summary><b>POST /api/typing</b></summary>

```http
POST /api/typing
{ "cid": "dm:ali_2000|sara_99" }
```

</details>

👥 گروه‌ها / Groups

<details>
<summary><b>POST /api/grp/create</b> — ساخت گروه / Create group</summary>

```http
POST /api/grp/create
{
  "name": "تیم توسعه",
  "members": ["sara_99", "reza_01"],
  "wk": {
    "sara_99": "<wrapped groupKey>",
    "reza_01": "<wrapped groupKey>"
  }
}
```

```json
{ "ok": true, "id": "g_abc" }
```

</details>

<details>
<summary><b>GET /api/grp/get?gid=g_abc</b></summary>

```json
{
  "ok": true,
  "group": {
    "id": "g_abc",
    "name": "تیم توسعه",
    "owner": "ali_2000",
    "members": [
      { "u": "ali_2000", "dn": "علی", "by": "ali_2000", "wk": "<base64>" }
    ]
  }
}
```

</details>

🛠️ پنل مدیر / Admin

<details>
<summary><b>GET /api/admin/stats</b></summary>

```json
{ "ok": true, "stats": { "users": 12, "groups": 3, "msgs": 456 } }
```

</details>

<details>
<summary><b>POST /api/admin/cfg</b></summary>

```http
POST /api/admin/cfg
{ "serverName": "...", "maxMsgLen": 8000, "announce": "..." }
```

</details>

<details>
<summary><b>POST /api/admin/invite</b></summary>

```http
POST /api/admin/invite
{ "code": "SM-XXXX-XXXX", "exp": 86400 }
```

</details>

---

📂 ساختار KV / KV Schema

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
meta:<key>              → anything
```

💡 نکته: cid می‌تواند : داشته باشد (مثل dm:ali_2000|sara_99). زمان پیام در ۱۶ کاراکتر اول بعد از prefix هگز ذخیره می‌شود تا مرتب‌سازی Lexicographic معتبر باشد.

Note: cid may contain :. Message timestamp is stored in the first 16 hex chars after the prefix for valid lexicographic ordering.

---

🧪 تست محلی / Local Testing

```bash
# 1️⃣ Install wrangler (if not done)
npm install -g wrangler

# 2️⃣ Run local dev server
wrangler dev

# 3️⃣ Open browser
# → http://localhost:8787
```

wrangler.toml for local testing:

```toml
[[kv_namespaces]]
binding = "KV"
id = "<local-dev-id>"
preview_id = "<local-preview-id>"
```

---

🐛 عیب‌یابی / Troubleshooting

<table>
<tr>
<th width="50%">🇮🇷 مشکل</th>
<th width="50%">🇬🇧 Issue</th>
</tr>
<tr>
<td>

· «KV namespace not found» → نام اتصال دقیقاً KV نیست
· «Invalid setup code» → ADMIN_SETUP_CODE را بررسی کنید
· «Private key not found» → localStorage پاک شده
· «Rate limited» → ۱ دقیقه صبر کنید
· «Message too long» → از maxMsgLen بیشتر است
· «Group limit reached» → حداکثر ۲۰ عضو
· پیام‌ها رمزگشایی نمی‌شوند → با مرورگر/دستگاه اصلی وارد شوید

</td>
<td>

· "KV namespace not found" → binding name must be exactly KV
· "Invalid setup code" → check ADMIN_SETUP_CODE
· "Private key not found" → localStorage was cleared
· "Rate limited" → wait 1 minute
· "Message too long" → exceeds maxMsgLen
· "Group limit reached" → max 20 members
· Messages won't decrypt → use same browser/device

</td>
</tr>
</table>

---

⚠️ محدودیت‌ها / Limitations

Cloudflare Free Tier limits

منبع / Resource روزانه / Daily ماهانه / Monthly
Worker requests 100,000 3,000,000
Subrequests / invocation 50 —
KV reads 100
