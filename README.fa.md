<p align="center">
  <img src="assets/banner.svg" alt="paqet-ir — تونل سرور به سرور مقاوم در برابر DPI" width="100%" />
</p>

<h3 align="center" dir="rtl">تونل سرور به سرور Raw-TCP / KCP ویژه مسیر ایران ↔ خارج</h3>

<p align="center" dir="rtl">
  هندشیک واقعی TLS 1.3 · ادامه کار بدون SYN در زمان اختلال · جلوگیری خودکار از RST Leak با nftables · داشبورد زنده TUI
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-F25C19?style=flat-square" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/Go-1.27+-00ADD8?style=flat-square&logo=go&logoColor=white" alt="Go 1.27+" />
  <img src="https://img.shields.io/badge/Platform-Linux%20%7C%20nftables-22C55E?style=flat-square&logo=linux&logoColor=white" alt="Platform: Linux | nftables" />
  <a href="https://github.com/lackofleak/paqet-ir/releases/latest"><img src="https://img.shields.io/badge/Release-v1.2.0-161B22?style=flat-square&labelColor=F25C19" alt="Release: v1.2.0" /></a>
</p>

<p align="center" dir="rtl">
  <strong>🇮🇷 نسخه فارسی</strong> &nbsp;·&nbsp; <a href="README.md"><strong>🇬🇧 English</strong></a>
</p>

<p align="center" dir="rtl">
  <a href="#overview">معرفی ابزار</a> ·
  <a href="#comparison">تفاوت با paqet خام</a> ·
  <a href="#use-cases">به درد چه کسانی می‌خورد؟</a> ·
  <a href="#quick-start">راه‌اندازی ۵ دقیقه‌ای</a> ·
  <a href="#connect-your-panel">اتصال به پنل</a> ·
  <a href="#dashboard-cli">داشبورد TUI و CLI</a> ·
  <a href="#advanced-reference">راهنمای پیشرفته</a> ·
  <a href="#troubleshooting">عیب‌یابی و حذف</a>
</p>

---

<div dir="rtl">

<a id="overview"></a>
## ابزار `paqet-ir` چیست و چه مشکلی را حل می‌کند؟

روی مسیر بین سرورهای ایران و خارج، تانل‌های معمولی (TCP، UDP، GRE و WireGuard) خیلی زود توسط سیستم‌های DPI شناسایی، کند یا با `SYN Drop` قطع می‌شوند. جایگاه این ابزار در معماری سرورهای شما دقیقاً همین پل ارتباطی است:

<div dir="ltr">

```text
Users ──▶ Iran Server (3x-ui / Marzban / Xray) ──▶ [ paqet-ir Encrypted Raw-TCP/KCP ] ──▶ Foreign Server ──▶ Internet
```

</div>

* **پروژه اصلی `paqet` چیست؟** [`hanselime/paqet`](https://github.com/hanselime/paqet) یک تانل متن‌باز است که ترافیک KCP را به‌صورت **پکت خام (`Raw Packet`)** و خارج از استک TCP کرنل لینوکس ارسال می‌کند تا فایروال‌های Stateful نتوانند به‌سادگی آن را ردیابی یا محدود کنند. اما نسخه خام آن امکانات پروداکشن ندارد: هندشیک TLS ندارد، زیر بلاک `SYN` قطع می‌شود و نیازمند تنظیم دستی YAML و `iptables` است.
* **نسخه `paqet-ir` چه چیزی اضافه می‌کند؟** این پروژه همان هسته را به یک **Bridge آماده و پایدار برای سرور ایران ↔ خارج** تبدیل می‌کند: هندشیک واقعی `TLS 1.3` (با `uTLS`)، سوییچ خودکار به حالت بدون-`SYN` (`stateless_psk` با `X25519` PFS)، قوانین ایزوله `nftables` برای جلوگیری از `RST Leak`، ویزارد نصب با `Pairing Token` و داشبورد مدیریتی تمام‌صفحه (`TUI`).

---

<a id="comparison"></a>
## مقایسه `paqet-ir` با تانل‌های معمولی و `paqet` خام

| ویژگی | تانل‌های معمولی (WireGuard / GRE / TCP) | نسخه خام `paqet` | ابزار `paqet-ir` |
| :--- | :--- | :--- | :--- |
| **سادگی راه‌اندازی** | تنظیم دستی روتینگ و فایروال | نوشتن دستی YAML، آدرس MAC و `iptables` سراسری | ویزارد تعاملی `paqet-ir init` + یک خط `Pairing Token` |
| **مقاومت در برابر DPI و اسکن** | شناسایی و محدودسازی سریع | ارسال خام KCP بدون هندشیک TLS | هندشیک واقعی `TLS 1.3` با `uTLS` + دکوی HTTPS شفاف |
| **پایداری در زمان `SYN Drop`** | بلافاصله قطع می‌شود | قطع یا ناپایدار می‌شود | سوییچ خودکار به `stateless_psk` بدون ارسال `SYN` |
| **جلوگیری از `RST Leak` کرنل** | ندارد / دستی | رول دستی `iptables` (ریسک اختلال روی Docker و SSH) | جدول ایزوله `nftables` برای هر تانل + پایش زنده `RST` |
| **مدیریت چند سرور** | اسکریپت‌های دستی | ندارد | داشبورد زنده `paqet-ir manage` + CLI + ابزار `doctor` |
| **کاربرد اصلی** | VPN عمومی | تست و استفاده آزمایشی | تانل پایدار سرور ایران ↔ خارج در محیط پروداکشن |

---

<a id="use-cases"></a>
## این ابزار برای چه کسانی مناسب است؟

> **پیش‌نیاز کلیدی (IP عمومی ثابت در هر دو سمت):** از آنجایی که `paqet-ir` استک TCP کرنل را دور می‌زند و فیلترهای `nftables` و `BPF` را روی آدرس دقیق دو سرور قفل می‌کند، **هر دو سرور ایران و خارج باید `Static IP` عمومی** (IPv4 و/یا IPv6 ثابت) داشته باشند.

* ✅ **مناسب شماست اگر:** یک سرور لینوکس در ایران و یک یا چند سرور لینوکس در خارج با IP عمومی ثابت دارید و به دنبال یک پل رمزنگاری‌شده و مقاوم برای `3x-ui`، `Marzban`، `Xray`، `sing-box` یا هر سرویس TCP/UDP هستید.
* ❌ **مناسب نیست اگر:** قصد دارید ابزار را مستقیم روی گوشی یا لپ‌تاپ پشت NAT اینترنت خانگی، `CGNAT` موبایل یا روی سروری با IP متغیر اجرا کنید.

---

<a id="quick-start"></a>
## راه‌اندازی سریع در ۵ دقیقه

**پیش‌نیازها:** دو سرور لینوکس (پیشنهادی: Ubuntu 24.04 یا 26.04) با دسترسی `root` و IP عمومی ثابت.
*(اگر روی سرور خارج گواهی TLS دامنه دارید، حالت پیش‌فرض `auto` بهترین گزینه است؛ اگر هنوز گواهی ندارید، در ویزارد حالت `stateless_psk` را انتخاب کنید تا بدون نیاز به هیچ گواهی کار را شروع کنید.)*

### گام ۱: نصب روی هر دو سرور

دستور زیر را روی سرور **خارج** (و در صورت دسترسی به گیت‌هاب، روی سرور **ایران**) اجرا کنید:

<div dir="ltr">

```bash
curl -fsSL https://raw.githubusercontent.com/lackofleak/paqet-ir/main/scripts/install.sh -o install.sh
sudo bash install.sh --from-release lackofleak/paqet-ir --version v1.2.0
```

</div>

اسکریپت نصب به‌صورت خودکار صحت فایل (`SHA-256`) را بررسی می‌کند، `libpcap` را نصب می‌کند، باینری را در `/usr/local/bin/paqet-ir` قرار می‌دهد و سرویس `paqet-ir@.service` را در `systemd` ثبت می‌کند.

<details dir="rtl">
<summary><strong>گیت‌هاب روی سرور ایران باز نمی‌شود؟</strong> روش نصب آفلاین در ۳۰ ثانیه</summary>

فایل‌های `paqet-ir-linux-amd64`، `paqet-ir-linux-amd64.sha256` و `install.sh` را از [صفحه ریلیز v1.2.0](https://github.com/lackofleak/paqet-ir/releases/tag/v1.2.0) روی سرور خارج دانلود کنید، با `scp` به سرور ایران بفرستید و اجرا کنید:

<div dir="ltr">

```bash
cd /tmp
sha256sum -c paqet-ir-linux-amd64.sha256
sudo bash /tmp/install.sh --binary /tmp/paqet-ir-linux-amd64
```

</div>

</details>

### گام ۲: جفت‌سازی دو سرور با ویزارد داخلی (بدون نوشتن YAML)

همیشه کار را از سرور **خارج** شروع کنید؛ ویزارد کارت شبکه، IPها، MTU و پورت‌های آزاد را خودکار تشخیص می‌دهد و در پایان یک `Pairing Token` آماده به شما تحویل می‌دهد.

۱. **روی سرور خارج اجرا کنید:**

<div dir="ltr">

```bash
sudo paqet-ir init
```

</div>

نقش را **`kharej`** انتخاب کنید، یک نام دلخواه برای تانل بگذارید (مثلاً **`edge-eu`**)، حالت پنهان‌سازی را تعیین کنید (**`auto`** پیشنهادی، یا **`stateless_psk`** بدون گواهی)، پورت مجاز بک‌اند روی Loopback (مثلاً `127.0.0.1:28001`) و IP سرور ایران را وارد کنید. در پایان خط **`paqet-ir://...`** چاپ‌شده را کپی کنید.

۲. **روی سرور ایران اجرا کنید:**

<div dir="ltr">

```bash
sudo paqet-ir init
```

</div>

نقش را **`iran`** انتخاب کنید و همان **`paqet-ir://...`** را جای‌گذاری کنید تا IP خارج، پورت تانل، کلید PSK، SNI، MTU و پروفایل به‌صورت خودکار پر شوند. در آخر فقط پورت فوروارد داخلی را وارد کنید: **`127.0.0.1:18001` ← `127.0.0.1:28001`**.

۳. **سرویس را روی هر دو سرور استارت کنید:**

<div dir="ltr">

```bash
sudo systemctl enable --now paqet-ir@edge-eu.service
```

</div>

*(سرویس `systemd` پیش از اجرا قوانین ایزوله `nftables` را اعمال می‌کند و هنگام توقف آن‌ها را به‌طور کامل پاک می‌کند.)*

### گام ۳: بررسی سلامت تانل

روی هر یک از دو سرور اجرا کنید:

<div dir="ltr">

```bash
sudo paqet-ir manage          # باز کردن داشبورد گرافیکی زنده TUI
# یا بررسی سریع در خط فرمان:
sudo paqet-ir status edge-eu
```

</div>

دیدن وضعیت **`Health: OK`** و **`RST Leaks: 0`** (`RST:0`) یعنی تانل سالم و پایدار است و کرنل لینوکس هیچ بسته `RST` مزاحمی روی پورت تانل نشت نمی‌دهد.

<a id="connect-your-panel"></a>
### گام ۴: اتصال به پنل (`3x-ui` / `Marzban` / `Xray` / `sing-box`)

کل منطق اتصال مثل یک کابل رمزنگاری‌شده بین دو پورت داخلی است:

> **به پنل ایران بگویید ترافیک را به `127.0.0.1:18001` بفرستد؛ `paqet-ir` آن را رمزنگاری‌شده به `127.0.0.1:28001` روی سرور خارج تحویل می‌دهد.**

چون کل مسیر ایران ↔ خارج داخل خود `paqet-ir` با `ChaCha20-Poly1305` رمزنگاری می‌شود، روی این پورت‌های `Loopback` از `TCP` ساده (`security: none`) استفاده کنید تا سربار رمزنگاری دوبل نداشته باشید:

<div dir="ltr">

```jsonc
// 1) Foreign Server Inbound (Xray / 3x-ui / Marzban) — bound ONLY to 127.0.0.1:28001
{
  "tag": "paqet-in",
  "listen": "127.0.0.1",
  "port": 28001,
  "protocol": "vless",
  "settings": { "clients": [{ "id": "11111111-2222-3333-4444-555555555555" }], "decryption": "none" },
  "streamSettings": { "network": "tcp", "security": "none" }
}
```

```jsonc
// 2) Iran Server Outbound (Xray / 3x-ui / Marzban) — dials 127.0.0.1:18001
{
  "tag": "paqet-out",
  "protocol": "vless",
  "settings": {
    "vnext": [{ "address": "127.0.0.1", "port": 18001, "users": [{ "id": "11111111-2222-3333-4444-555555555555", "encryption": "none" }] }]
  },
  "streamSettings": { "network": "tcp", "security": "none" }
}
```

</div>

> **نکته:** ابزار `paqet-ir` کاملاً مستقل از بک‌اند است و دقیقاً همین روش برای `sing-box`، تونل SSH یا هر سرویس TCP/UDP دیگری کار می‌کند.

---

<a id="dashboard-cli"></a>
## داشبورد زنده `TUI` و دستورات `CLI`

با اجرای `sudo paqet-ir manage` داخل SSH، داشبورد تمام‌صفحه باز می‌شود و می‌توانید بدون ویرایش فایل کانفیگ، حالت Stealth، پروفایل سرعت یا اولویت IPv4/IPv6 را تغییر دهید، `Pairing Token` را ببینید، تست `doctor` بگیرید و لاگ‌ها را زنده دنبال کنید:

<p align="center">
  <img src="assets/tui-preview.svg" alt="پیش‌نمایش داشبورد تعاملی paqet-ir manage" width="100%" />
</p>

برای مدیریت سریع یا اسکریپت‌نویسی نیز تمامی عملیات از طریق خط فرمان در دسترس است:

<p align="center">
  <img src="assets/cli-preview.svg" alt="پیش‌نمایش خروجی دستورات list و status در paqet-ir" width="100%" />
</p>

| دستور | کاربرد |
| :--- | :--- |
| `sudo paqet-ir manage` | باز کردن داشبورد تعاملی تمام‌صفحه (TUI) |
| `sudo paqet-ir list` | نمایش فهرست تانل‌ها و وضعیت کلی آن‌ها |
| `sudo paqet-ir status <name> [--watch\|--json]` | نمایش جزئیات زنده، پینگ، حالت Stealth و شمارنده `RST` |
| `sudo paqet-ir profile <name> <profile>` | تغییر پروفایل KCP (`eco`, `balanced`, `throughput`, `gaming`, `rescue`) |
| `sudo paqet-ir mode <name> <mode>` | تغییر حالت Stealth (`auto`, `tls13_real`, `stateless_psk`) |
| `sudo paqet-ir family <name> <dual-v6\|dual-v4\|ipv6\|ipv4>` | تغییر اولویت شبکه IPv4 / IPv6 |
| `sudo paqet-ir doctor -c <config> [--live]` | بررسی سلامت کانفیگ، MTU، فایروال و تست زنده ارتباط |
| `sudo paqet-ir remove <name>` | توقف سرویس، پاک‌سازی کامل `nftables` و حذف فایل کانفیگ |

---

<a id="advanced-reference"></a>
## راهنمای فنی و تنظیمات پیشرفته

<details dir="rtl">
<summary><strong>۱. نمودار معماری و مکانیزم Fallback خودکار (Mermaid)</strong></summary>

#### توپولوژی سرور به سرور

<div dir="ltr">

```mermaid
flowchart LR
    U["End Users<br/>(VLESS / Reality / Trojan / SSH)"] --> IR_BE["Iran Server Backend<br/>(Xray / 3x-ui / Marzban / sing-box)"]
    IR_BE -- "127.0.0.1:18001<br/>(Loopback TCP/UDP)" --> IR_P["paqet-ir (role: iran)<br/>smux v2 + KCP + Shadow TCP<br/>nftables RST Guard"]
    IR_P == "Raw TCP / KCP Wire<br/>TLS 1.3 AppData (ChaCha20-Poly1305)<br/>IPv6 / IPv4 Dual-Stack" ==> KH_P["paqet-ir (role: kharej)<br/>Pre-TLS Auth + Fail-Closed Allowlist<br/>nftables RST Guard"]
    KH_P -- "127.0.0.1:28001<br/>(Loopback TCP/UDP)" --> KH_BE["Foreign Server Backend<br/>(Xray / sing-box / SSH / Any)"]
    KH_BE --> NET["Open Internet"]
    PROBE["Active Prober / Scanner"] -. "Unauthenticated TLS" .-> KH_P
    KH_P -. "Transparent Relay<br/>(fallback_addr)" .-> DECOY["Local HTTPS Decoy<br/>(Nginx / Caddy)"]
```

</div>

#### عملکرد حالت `auto` در زمان `SYN Drop`

<div dir="ltr">

```mermaid
flowchart TD
    START["New Tunnel Session<br/>(stealth.mode: auto)"] --> TRY_TLS["Try tls13_real<br/>Shadow TCP SYN + uTLS ClientHello<br/>+ Masked SessionID HMAC"]
    TRY_TLS --> CHECK{"Handshake<br/>Succeeded?"}
    CHECK -- "Yes" --> TLS_DATA["Active: tls13_real<br/>ExportKeyingMaterial -> ChaCha20-Poly1305<br/>KCP + smux v2 Data Mode"]
    CHECK -- "No (SYN / ClientHello dropped)" --> FRESH["Close attempt & allocate<br/>fresh ephemeral source port"]
    FRESH --> FALLBACK["Fallback: stateless_psk (Zero-SYN)<br/>TLS AppData Init + Ephemeral X25519 C_pub<br/>Server Confirm S_pub -> HKDF-SHA256 PFS"]
    FALLBACK --> PSK_DATA["Active: stateless_psk<br/>Sticky cooldown (0 SYN emitted)<br/>Periodic tls13_real recovery probe on rotation"]
```

</div>

</details>

<details dir="rtl">
<summary><strong>۲. جدول حالت‌های Stealth و پروفایل‌های KCP</strong></summary>

#### حالت‌های Stealth (`stealth.mode`)

| حالت | مکانیزم `Handshake` | رمزنگاری و تبادل کلید | رفتار در برابر اسکن فعال (Active Probe) |
| :--- | :--- | :--- | :--- |
| **`tls13_real`** | Shadow TCP کامل + `uTLS` واقعی `TLS 1.3` | کلید `ExportKeyingMaterial` ← `ChaCha20-Poly1305` | فوروارد شفاف به دکوی HTTPS محلی (`fallback_addr`) |
| **`stateless_psk`** | بدون ارسال `SYN` و `ClientHello` (داخل TLS AppData) | کلید موقت **X25519 PFS** + `PSK` (`HKDF-SHA256`) ← `ChaCha20-Poly1305` | بررسی MAC زمان‌ثابت و Silent Drop (صفر بایت پاسخ) |
| **`auto`** *(پیش‌فرض)* | شروع با `tls13_real` و سوییچ خودکار به `stateless_psk` | مطابق حالت فعال (دارای PFS در هر دو حالت) | دکوی HTTPS برای پروب TLS؛ Silent Drop برای نویز |

#### پروفایل‌های KCP (`transport.profile`)

> در پروفایل‌های دارای FEC (`gaming` و `rescue`)، هر دو سرور باید روی یک پروفایل یکسان تنظیم شوند. گزارش تست‌های واقعی مسیر ایران ↔ اروپا و آمریکا در [`docs/BENCHMARK_REPORT.md`](docs/BENCHMARK_REPORT.md) موجود است.

| پروفایل | تنظیمات KCP | کد خطایاب FEC | بافر `smux` / Stream | کاربرد اصلی |
| :--- | :--- | :---: | :---: | :--- |
| **`eco`** | `nc=1, nd=0, int=35ms, wnd=256` | خاموش | `2 MiB` / `512 KiB` | سرورهای ایران با ترافیک محدود؛ کمترین سربار مصرف |
| **`balanced`** *(پیش‌فرض)* | `nc=1, nd=1, int=20ms, wnd=1024` | خاموش | `4 MiB` / `1 MiB` | استفاده روزمره و چندکاربره |
| **`throughput`** | `nc=1, nd=1, int=15ms, wnd=2048, acknd=true` | خاموش | `8 MiB` / `2 MiB` | بیشترین سرعت دانلود روی لینک‌های نامحدود |
| **`gaming`** | `nc=1, nd=1, int=10ms, wnd=512, acknd=true` | **4:1** | `4 MiB` / `2 MiB` | کمترین نوسان پینگ (Jitter) برای TCP و UDP |
| **`rescue`** | `nc=1, nd=1, int=15ms, wnd=512, acknd=true` | **10:3** | `4 MiB` / `2 MiB` | پکت‌لاس شدید (`>5%`) یا اختلال سنگین مسیر |
| **`custom`** | پایه `balanced` + مقادیر دلخواه `transport.kcp.*` | دلخواه | دلخواه | تنظیم دقیق و دستی برای مسیرهای خاص |

</details>

<details dir="rtl">
<summary><strong>۳. کانفیگ دستی YAML و مسیر گواهی‌های TLS</strong></summary>

نمونه‌های کامل و مستند در فایل‌های [`examples/kharej.example.yaml`](examples/kharej.example.yaml) و [`examples/iran.example.yaml`](examples/iran.example.yaml) قرار دارند.

* **تولید کلید مشترک ۳۲ بایتی (`PSK`):**

<div dir="ltr">

```bash
openssl rand -hex 32
```

</div>

* **مسیر گواهی‌های PEM پشتیبانی‌شده روی سرور خارج** (پس از تمدید خودکار توسط `CertReloader` بدون نیاز به ری‌استارت بارگذاری مجدد می‌شوند):
  * **Certbot (Let's Encrypt):** `/etc/letsencrypt/live/tunnel.example.com/fullchain.pem` و `privkey.pem`
  * **Caddy:** `/var/lib/caddy/.local/share/caddy/certificates/.../tunnel.example.com.crt` و `.key`
  * **`acme.sh`:** `/root/.acme.sh/tunnel.example.com_ecc/fullchain.cer` و `tunnel.example.com.key`
  * **Nginx یا گواهی دلخواه:** `/etc/ssl/certs/tunnel.example.com.pem` و `/etc/ssl/private/tunnel.example.com.key`

* **تنظیم مجوز فایل و پیش‌نمایش قوانین فایروال:**

<div dir="ltr">

```bash
sudo chmod 0600 /etc/paqet-ir/edge-eu.yaml
sudo paqet-ir doctor -c /etc/paqet-ir/edge-eu.yaml
sudo paqet-ir fw show -c /etc/paqet-ir/edge-eu.yaml
```

</div>

</details>

<details dir="rtl">
<summary><strong>۴. بیلد از سورس کد</strong></summary>

نیازمند Go نسخه `>= 1.27`، `gcc`، `pkg-config` و `libpcap-dev` (یا Docker برای بیلد سازگار با Ubuntu 24.04/26.04):

<div dir="ltr">

```bash
git clone https://github.com/lackofleak/paqet-ir.git
cd paqet-ir

# بیلد محلی -> خروجی در dist/paqet-ir-linux-amd64 و فایل sha256:
make build-local

# بیلد تکرارپذیر داخل کانتینر Ubuntu 24.04:
make release

# یا بیلد و نصب مستقیم روی همین سرور:
sudo ./scripts/install.sh
```

</div>

</details>

<a id="troubleshooting"></a>
<details dir="rtl">
<summary><strong>۵. عیب‌یابی رایج و حذف تمیز</strong></summary>

#### رفع مشکلات رایج
* **خطای `RST Leaks > 0` یا کد `503` در `/healthz`:** یک فایروال دیگر (مثل `ufw`، `firewalld` یا اجرای `nft flush ruleset`) جدول `table inet paqet_ir_<instance>` را پاک کرده است. با `sudo nft list table inet paqet_ir_<instance>` بررسی کنید و با `sudo paqet-ir fw apply -c /etc/paqet-ir/<instance>.yaml` یا ری‌استارت سرویس قوانین را بازگردانید.
* **ناپایداری IPv6 یا اختلال MTU:** مطمئن شوید IPv6 سرور ثابت است (در غیر این صورت با `sudo paqet-ir family <instance> ipv4` روی IPv4 بروید) و مقدار `mtu_ipv6: 1200` را تغییر ندهید. دستور `sudo paqet-ir doctor -c /etc/paqet-ir/<instance>.yaml` خطاهای MTU را دقیق گزارش می‌دهد.
* **برقراری هندشیک ولی عبور نکردن دیتا:** پروفایل FEC هر دو سمت را یکسان کنید (مثلاً `sudo paqet-ir profile <instance> balanced`).
* **تست زنده ارتباط دو سرور:** از سرور ایران دستور `sudo paqet-ir doctor -c /etc/paqet-ir/<instance>.yaml --live` را اجرا کنید.

#### حذف یک تانل و پاک‌سازی کامل ابزار

<div dir="ltr">

```bash
# حذف تمیز یک تانل (توقف سرویس، حذف جدول nftables و حذف فایل YAML):
sudo paqet-ir remove edge-eu

# اطمینان از باقی نماندن هیچ جدول paqet_ir_* در nftables:
sudo nft list tables | grep paqet_ir || echo "Clean"

# حذف کامل باینری و سرویس systemd پس از پاک کردن همه تانل‌ها:
sudo rm -f /usr/local/bin/paqet-ir /etc/systemd/system/paqet-ir@.service
sudo systemctl daemon-reload
sudo rm -rf /etc/paqet-ir /var/lib/paqet-ir
```

</div>

</details>

---

## امنیت، اعتبار و مجوز انتشار

* منتشرشده تحت [مجوز MIT](LICENSE)، بر پایه هسته Raw-Packet پروژه [`hanselime/paqet`](https://github.com/hanselime/paqet).
* برای نکات امنیتی (OPSEC) و گزارش مسئولانه آسیب‌پذیری‌ها فایل [`SECURITY.md`](SECURITY.md) را مطالعه کنید.
* **سلب مسئولیت:** این ابزار صرفاً برای مدیریت شبکه، حریم خصوصی، پژوهش و ارتباط پایدار سرور به سرور ارائه شده است و مسئولیت استفاده قانونی از آن بر عهده کاربر است.

</div>
