<p align="center">
  <img src="assets/banner.svg" alt="paqet-ir — تونل سرور به سرور مقاوم در برابر DPI" width="100%" />
</p>

<h3 align="center" dir="rtl">تونل سرور به سرور Raw-TCP / <code>irproto</code> v2 ویژه مسیر ایران ↔ خارج</h3>

<p align="center" dir="rtl">
  هسته خالص Go با <code>AF_PACKET</code> (بدون نیاز به <code>libpcap</code>) · موتور بومی <code>irproto</code> v2 با BBR/SACK/FEC · اتصال همزمان چندمسیره (Multi-Path) · موتور Desync و Auto-Puncher · محافظ <code>eBPF TCX</code> بدون نشت RST
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-F25C19?style=flat-square" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/Go-1.27+-00ADD8?style=flat-square&logo=go&logoColor=white" alt="Go 1.27+" />
  <img src="https://img.shields.io/badge/Platform-Linux%20%7C%20eBPF%20TCX%20%7C%20nftables-22C55E?style=flat-square&logo=linux&logoColor=white" alt="Platform: Linux | eBPF TCX | nftables" />
  <a href="https://github.com/lackofleak/paqet-ir/releases/latest"><img src="https://img.shields.io/badge/Release-v2.1.3-161B22?style=flat-square&labelColor=F25C19" alt="Release: v2.1.3" /></a>
</p>

<p align="center" dir="rtl">
  <strong>🇮🇷 نسخه فارسی</strong> &nbsp;·&nbsp; <a href="README.md"><strong>🇬🇧 English</strong></a>
</p>

<p align="center" dir="rtl">
  <a href="#whats-new-v2">تغییرات بزرگ v2.0.0</a> ·
  <a href="#overview">معرفی ابزار</a> ·
  <a href="#comparison">تفاوت با paqet خام</a> ·
  <a href="#use-cases">به درد چه کسانی می‌خورد؟</a> ·
  <a href="#quick-start">راه‌اندازی ۵ دقیقه‌ای</a> ·
  <a href="#connect-your-panel">اتصال به پنل</a> ·
  <a href="#dashboard-cli">داشبورد TUI و Metrics</a> ·
  <a href="#advanced-reference">راهنمای پیشرفته</a> ·
  <a href="#troubleshooting">عیب‌یابی و حذف</a>
</p>

---

<div dir="rtl">

<a id="whats-new-v2"></a>
## تغییرات بزرگ نسخه `v2.0.0` (ارتقای بنیادین معماری)

نسخه `paqet-ir v2.0.0` بازطراحی کامل لایه شبکه، موتور انتقال و مکانیزم‌های ضد-DPI است که روی مسیر واقعی ایران ↔ اروپا تا **۹۹.۹٪ سرعت خط مستقیم (`205.0 Mbps`)** را در قالب یک باینری استاتیک بدون وابستگی ارائه می‌دهد:

* **هسته خالص Go با `AF_PACKET` (`TPACKET_V3` + `sendmmsg`) و کدک بدون تخصیص حافظه (`Zero-Alloc`):** حذف کامل `cgo` و **`libpcap-dev`**. خروجی یک باینری استاتیک `CGO_ENABLED=0` بدون هیچ کتابخانه جانبی است (`373 ns/op` با `0 allocs`).
* **موتور انتقال بومی `irproto` v2 (`transport.engine: v2`):** هدر پایه فقط ۶ بایت، کنترل نرخ ارسال مبتنی بر **BBR**، تاییدیه ۵۱۲-بیتی **SACK**، کد خطایاب تطبیقی **XOR/RS FEC**، اولویت‌بندی ۳-لایه **QoS** برای ترافیک تعاملی، تجمیع بسته‌های خارج از ترتیب (OOO) و محافظت `Drop-Before-ACK`.
* **رمزنگاری سخت‌افزاری `AES-128-GCM` (AES-NI)، عبور مستقیم UDP و PLPMTUD:** انتخاب خودکار `AES-128-GCM` سخت‌افزاری (`stealth.cipher: auto` با `642 ns/op` و `0 allocs`) و پشتیبانی `ChaCha20-Poly1305`؛ انتقال UDP بدون تاخیر Head-of-Line (`transport.udp_mode: datagram`)؛ و کشف پویا و مقاوم MTU با **RFC 8899 PLPMTUD**.
* **اتصال همزمان چندمسیره (`Active-Active Multi-Path`) و توزیع IPv6 `/64`:** ترکیب همزمان IPv6 و IPv4 (`bond_dual_stack`) یا توزیع روی چند آدرس IPv6 در یک ساب‌نت `/64` با تشخیص خودکار مسیر پرخطا (انتقال خودکار ترافیک به مسیر سالم) و حالت اضطراری `redundant`.
* **استتار ضد-DPI یادگیری ماشین (Anti-ML-DPI) و موتور برنامه‌پذیر Desync:** تجمیع تطبیقی رکوردهای TLS، پدینگ هوشمند بسته‌های کنترلی، روش‌های `split_disorder`، `ttl_poison` (`ttl`/`badsum`)، `custom_flags` و سیستم ۵-مرحله‌ای **Auto-Puncher** (`stealth.desync.strategy: auto`) برای یافتن خودکار روش عبور از DPI.
* **محافظ خروجی `eBPF TCX` خالص Go برای جلوگیری از نشت `RST`:** مهار مستقیم بسته‌های `RST` کرنل روی لینوکس `>= 6.6` (با `CAP_BPF CAP_PERFMON`) همراه با بازگشت خودکار به جدول ایزوله `nftables` در کرنل‌های قدیمی‌تر.
* **تله‌متری زنده در TUI، خروجی Prometheus و `doctor --evade`:** نمایش زنده BtlBw، SRTT، درصد پکت‌لاس، FEC، رمزنگاری، Desync و مسیرهای چندگانه در `paqet-ir manage`، اندپوینت داخلی **Prometheus `GET /metrics`** و بررسی آمادگی با **`paqet-ir doctor --evade`**.

> **نکته ارتقا از `v1.x`:** در نسخه `v2.0.0` موتور پیش‌فرض هر دو سمت به `transport.engine: v2` ارتقا یافته و وابستگی `libpcap` به‌طور کامل حذف شده است. هنگام ارتقا، **هر دو سرور ایران و خارج** را هم‌زمان به `v2.0.0` به‌روزرسانی کنید (یا موقتاً `transport.engine: legacy_kcp` را تنظیم نمایید). نتایج کامل تست‌های واقعی در [`docs/BENCHMARK_REPORT.md`](docs/BENCHMARK_REPORT.md#9-v200-real-world-iran--europe-field-benchmark-iran-vps--europe-vps) قرار دارد.

---

<a id="overview"></a>
## ابزار `paqet-ir` چیست و چه مشکلی را حل می‌کند؟

روی مسیر بین سرورهای ایران و خارج، تانل‌های معمولی (TCP، UDP، GRE و WireGuard) خیلی زود توسط سیستم‌های DPI شناسایی، کند یا با `SYN Drop` قطع می‌شوند. جایگاه این ابزار در معماری سرورهای شما دقیقاً همین پل ارتباطی است:

<div dir="ltr">

```text
Users ──▶ Iran Server (3x-ui / Marzban / Xray) ──▶ [ paqet-ir v2 Raw-TCP / irproto v2 ] ──▶ Foreign Server ──▶ Internet
```

</div>

* **پروژه اصلی `paqet` چیست؟** [`hanselime/paqet`](https://github.com/hanselime/paqet) یک تانل متن‌باز است که ترافیک را به‌صورت **پکت خام (`Raw Packet`)** و خارج از استک TCP کرنل لینوکس ارسال می‌کند تا فایروال‌های Stateful نتوانند به‌سادگی آن را محدود کنند. اما نسخه خام به `libpcap` وابسته است، هندشیک TLS ندارد، زیر بلاک `SYN` قطع می‌شود و نیازمند تنظیم دستی YAML و `iptables` است.
* **نسخه `paqet-ir` چه چیزی اضافه می‌کند؟** این پروژه تانلینگ پکت خام را به یک **Bridge پروداکشن کامل برای ایران ↔ خارج** تبدیل می‌کند: هسته استاتیک خالص Go (`AF_PACKET` + `irproto` v2 با BBR)، اتصال چندمسیره همزمان، هندشیک واقعی `TLS 1.3` (`uTLS`) + حالت بدون-`SYN` (`stateless_psk`)، موتور ضد-DPI (`Desync` و `Auto-Puncher`)، محافظ `eBPF TCX` + `nftables`، ویزارد جفت‌سازی، متریک Prometheus و داشبورد زنده TUI.

---

<a id="comparison"></a>
## مقایسه `paqet-ir v2.0.0` با تانل‌های معمولی و `paqet` خام

| ویژگی | تانل‌های معمولی (WireGuard / GRE / TCP) | نسخه خام `paqet` | ابزار `paqet-ir` `v2.0.0` |
| :--- | :--- | :--- | :--- |
| **باینری و لایه شبکه** | سوکت استاندارد کرنل | نیازمند `cgo` و `libpcap` | باینری استاتیک خالص Go (`CGO_ENABLED=0`، `AF_PACKET TPACKET_V3` + `sendmmsg`) |
| **موتور انتقال** | TCP/UDP کرنل (محدودشونده زیر DPI) | KCP خام (افت سرعت در پینگ بالا) | موتور بومی `irproto` v2 (هدر 6B، BBR، SACK 512-bit، FEC تطبیقی، QoS سه‌لایه، UDP Datagram) |
| **چندمسیره و Dual-Stack** | تک‌مسیره یا ECMP دستی | تک‌مسیره | ترکیب همزمان IPv6 + IPv4 و IPv6 `/64` + کاهش وزن خودکار مسیر پرخطا |
| **مقاومت در برابر DPI و اسکن** | شناسایی و محدودسازی سریع | ارسال خام بدون هندشیک TLS | `uTLS` TLS 1.3 واقعی + دکوی HTTPS + تجمیع رکورد + `split_disorder`/`ttl_poison`/Auto-Puncher |
| **پایداری در زمان `SYN Drop`** | بلافاصله قطع می‌شود | قطع یا ناپایدار می‌شود | سوییچ خودکار به `stateless_psk` بدون ارسال `SYN` (با `X25519` PFS) |
| **جلوگیری از `RST Leak` کرنل** | ندارد / دستی | رول دستی `iptables` (ریسک اختلال Docker/SSH) | محافظ `eBPF TCX` خالص Go (با بازگشت خودکار به `nftables` ایزوله) + پایش زنده `RST` |
| **مدیریت و مانیتورینگ** | اسکریپت‌های دستی | ندارد | ویزارد `init`، داشبورد زنده `manage`، خروجی Prometheus `/metrics` و `doctor --evade` |

---

<a id="use-cases"></a>
## این ابزار برای چه کسانی مناسب است؟

> **پیش‌نیاز کلیدی (IP عمومی ثابت در هر دو سمت):** از آنجایی که `paqet-ir` استک TCP کرنل را دور می‌زند و فیلترهای `eBPF TCX`/`nftables` و `BPF` را روی آدرس دقیق دو سرور قفل می‌کند، **هر دو سرور ایران و خارج باید `Static IP` عمومی** (IPv4 و/یا IPv6 ثابت) داشته باشند.

* ✅ **مناسب شماست اگر:** یک سرور لینوکس در ایران و یک یا چند سرور لینوکس در خارج با IP عمومی ثابت دارید و به دنبال یک پل رمزنگاری‌شده، پرسرعت و مقاوم برای `3x-ui`، `Marzban`، `Xray`، `sing-box` یا هر سرویس TCP/UDP هستید.
* ❌ **مناسب نیست اگر:** قصد دارید ابزار را مستقیم روی گوشی یا لپ‌تاپ پشت NAT اینترنت خانگی، `CGNAT` موبایل یا روی سروری با IP متغیر اجرا کنید.

---

<a id="quick-start"></a>
## راه‌اندازی سریع در ۵ دقیقه

**پیش‌نیازها:** دو سرور لینوکس (پیشنهادی: Ubuntu 24.04 یا 26.04؛ روی کرنل `>= 6.6` محافظ `eBPF TCX` فعال می‌شود و روی کرنل‌های قدیمی‌تر به‌صورت خودکار `nftables` ایزوله به کار می‌رود) با دسترسی `root` و IP عمومی ثابت. **هیچ نیازی به نصب `libpcap` یا کتابخانه اضافه نیست.**
*(اگر روی سرور خارج گواهی TLS دامنه دارید، حالت پیش‌فرض `auto` بهترین گزینه است؛ اگر هنوز گواهی ندارید، در ویزارد حالت `stateless_psk` را انتخاب کنید تا بدون نیاز به هیچ گواهی کار را شروع کنید.)*

### گام ۱: نصب روی هر دو سرور

دستور زیر را روی سرور **خارج** (و در صورت دسترسی به گیت‌هاب، روی سرور **ایران**) اجرا کنید:

<div dir="ltr">

```bash
curl -fsSL https://raw.githubusercontent.com/lackofleak/paqet-ir/main/scripts/install.sh -o install.sh
sudo bash install.sh --from-release lackofleak/paqet-ir --version v2.1.3
```

</div>

اسکریپت نصب به‌صورت خودکار صحت فایل (`SHA-256`) را بررسی می‌کند، باینری استاتیک خالص Go (**بدون نیاز به `libpcap`**) را در `/usr/local/bin/paqet-ir` قرار می‌دهد و سرویس امن‌سازی‌شده `paqet-ir@.service` (با `CAP_NET_RAW CAP_NET_ADMIN CAP_BPF CAP_PERFMON`) را در `systemd` ثبت می‌کند.

<details dir="rtl">
<summary><strong>گیت‌هاب روی سرور ایران باز نمی‌شود؟</strong> روش نصب آفلاین در ۳۰ ثانیه</summary>

فایل‌های `paqet-ir-linux-amd64`، `paqet-ir-linux-amd64.sha256` و `install.sh` را از [صفحه ریلیز v2.1.3](https://github.com/lackofleak/paqet-ir/releases/tag/v2.1.3) روی سرور خارج دانلود کنید، با `scp` به سرور ایران بفرستید و اجرا کنید:

<div dir="ltr">

```bash
cd /tmp
sha256sum -c paqet-ir-linux-amd64.sha256
sudo bash /tmp/install.sh --binary /tmp/paqet-ir-linux-amd64
```

</div>

</details>

### گام ۲: جفت‌سازی دو سرور با ویزارد تعاملی TUI (بدون نوشتن YAML)

همیشه کار را از سرور **خارج** شروع کنید — دستور `paqet-ir init` یک ویزارد تعاملی TUI اجرا می‌کند (پیمایش با جهت‌نما/`j`/`k` و انتخاب سریع با کلیدهای `1..9`، بازگشت با `Esc`، توضیح زنده هر فیلد، میان‌بر ورود پورت تنها مثل `28001` ← `127.0.0.1:28001`، پایش تداخل پورت، کارت بازبینی با محافظ بازنویسی و اجرای مستقیم `systemctl enable --now` در پایان). برای حالت متنی شماره‌دار از `--plain` و برای رد کردن استارت خودکار سرویس از `--no-start` استفاده کنید.

> **راهنمای کامل ویزارد و نقشه پورت‌ها:** برای مشاهده نمودار نقش ۴ پورت، توضیح تمام فیلدها، تنظیمات پیشرفته نسخه v2 و راهنمای حذف کامل، به **[راهنمای جامع راه‌اندازی و حذف (`docs/SETUP_GUIDE.fa.md`)](docs/SETUP_GUIDE.fa.md)** مراجعه کنید.

۱. **روی سرور خارج اجرا کنید:**

<div dir="ltr">

```bash
sudo paqet-ir init
```

</div>

نقش را **`kharej`** انتخاب کنید، یک نام دلخواه برای تانل بگذارید (مثلاً **`edge-eu`**)، حالت پنهان‌سازی را تعیین کنید (**`auto`** پیشنهادی، یا **`stateless_psk`** بدون گواهی)، پورت مجاز بک‌اند روی Loopback (مثلاً `28001` ← `127.0.0.1:28001`) و IP سرور ایران را وارد کنید. کارت بازبینی را تایید کنید، در صورت تمایل سرویس را همان‌جا استارت بزنید و توکن **`paqet-ir://...`** چاپ‌شده را کپی کنید.

۲. **روی سرور ایران اجرا کنید:**

<div dir="ltr">

```bash
sudo paqet-ir init
```

</div>

نقش را **`iran`** انتخاب کنید و همان **`paqet-ir://...`** را جای‌گذاری کنید تا IP خارج، پورت تانل، کلید PSK، SNI، MTU (با محافظ `Min-MTU Safeguard`) و پروفایل به‌صورت خودکار پر شوند. در آخر فقط پورت فوروارد داخلی را وارد کنید: **`18001` ← `28001`** (`127.0.0.1:18001` ← `127.0.0.1:28001`).

۳. **بررسی یا اجرای دستی سرویس روی هر دو سرور** *(اگر پرسش اجرای خودکار ویزارد را رد کرده یا `--no-start` داده باشید)*:

<div dir="ltr">

```bash
sudo systemctl enable --now paqet-ir@edge-eu.service
```

</div>

*(سرویس `systemd` پیش از اجرا محافظ `eBPF TCX` یا جدول ایزوله `nftables` را فعال می‌کند و هنگام توقف به‌طور کامل پاک‌سازی می‌کند.)*

### گام ۳: بررسی سلامت تانل و آمادگی ضد-DPI

روی هر یک از دو سرور اجرا کنید:

<div dir="ltr">

```bash
sudo paqet-ir manage          # باز کردن داشبورد گرافیکی زنده TUI
# یا بررسی سریع در خط فرمان:
sudo paqet-ir status edge-eu
sudo paqet-ir doctor --evade  # بررسی AF_PACKET، AES-NI، eBPF TCX، Desync و Multi-Path
```

</div>

دیدن وضعیت **`Health: OK`** و **`RST Leaks: 0`** (`RST:0`) یعنی تانل سالم و پایدار است و کرنل لینوکس هیچ بسته `RST` مزاحمی روی پورت تانل نشت نمی‌دهد.

<a id="connect-your-panel"></a>
### گام ۴: اتصال به پنل (`3x-ui` / `Marzban` / `Xray` / `sing-box`)

کل منطق اتصال مثل یک کابل رمزنگاری‌شده بین دو پورت داخلی است:

> **به پنل ایران بگویید ترافیک را به `127.0.0.1:18001` بفرستد؛ `paqet-ir` آن را رمزنگاری‌شده به `127.0.0.1:28001` روی سرور خارج تحویل می‌دهد.**

چون کل مسیر ایران ↔ خارج داخل خود `paqet-ir` با `AES-128-GCM` سخت‌افزاری (یا `ChaCha20-Poly1305`) رمزنگاری می‌شود، روی این پورت‌های `Loopback` از `TCP` ساده (`security: none`) استفاده کنید تا سربار رمزنگاری دوبل نداشته باشید:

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

> **نکته:** ابزار `paqet-ir` کاملاً مستقل از بک‌اند است و دقیقاً همین روش برای `sing-box`، تونل SSH یا هر سرویس TCP/UDP دیگری (با پشتیبانی پیش‌فرض `udp_mode: datagram` بدون تاخیر HoL) کار می‌کند.

---

<a id="dashboard-cli"></a>
## داشبورد زنده `TUI`، خروجی Prometheus و دستورات `CLI`

با اجرای `sudo paqet-ir manage` داخل SSH، داشبورد تمام‌صفحه همراه با تله‌متری زنده نسخه `v2.0.0` (موتور انتقال، الگوریتم رمزنگاری، وضعیت `eBPF TCX`/`nftables`، استراتژی Desync، نرخ BtlBw، SRTT، پکت‌لاس، FEC و وضعیت مسیرهای چندگانه) باز می‌شود و می‌توانید بدون ویرایش کانفیگ، حالت Stealth، پروفایل یا اولویت IPv4/IPv6 را تغییر دهید:

<p align="center">
  <img src="assets/tui-preview.svg" alt="پیش‌نمایش داشبورد تعاملی paqet-ir manage" width="100%" />
</p>

برای اسکریپت‌نویسی و مانیتورینگ نیز تمام دستورات CLI همراه با اندپوینت‌های صرفاً داخلی `GET /status`، `GET /healthz` و **Prometheus `GET /metrics`** (روی `status.listen` مانند `http://127.0.0.1:19101/metrics`) در دسترس است:

<p align="center">
  <img src="assets/cli-preview.svg" alt="پیش‌نمایش خروجی دستورات list و status در paqet-ir" width="100%" />
</p>

| دستور | کاربرد |
| :--- | :--- |
| `sudo paqet-ir init [--plain] [--no-start]` | اجرای ویزارد تعاملی TUI (یا حالت متنی شماره‌دار) برای راه‌اندازی خارج/ایران؛ راهنما در [docs/SETUP_GUIDE.fa.md](docs/SETUP_GUIDE.fa.md) |
| `sudo paqet-ir manage` | باز کردن داشبورد تعاملی تمام‌صفحه (TUI) با تله‌متری زنده |
| `sudo paqet-ir list` | نمایش فهرست تانل‌ها و وضعیت کلی آن‌ها |
| `sudo paqet-ir status <name> [--watch\|--json]` | نمایش جزئیات زنده، BtlBw، پینگ، رمزنگاری، Desync، مسیرها و شمارنده `RST` |
| `sudo paqet-ir profile <name> <profile>` | تغییر پروفایل انتقال (`eco`, `balanced`, `throughput`, `gaming`, `rescue`) |
| `sudo paqet-ir mode <name> <mode>` | تغییر حالت Stealth (`auto`, `tls13_real`, `stateless_psk`) |
| `sudo paqet-ir family <name> <dual-v6\|dual-v4\|ipv6\|ipv4>` | تغییر اولویت شبکه IPv4 / IPv6 |
| `sudo paqet-ir doctor -c <config> [--live] [--evade]` | بررسی سلامت کانفیگ، MTU، فایروال، تست زنده ارتباط و آمادگی ضد-DPI |
| `sudo paqet-ir doctor --evade` | بررسی قابلیت‌های سرور (`AF_PACKET`، AES-NI، `eBPF TCX`، Desync، Multi-Path) |
| `curl -s http://127.0.0.1:19101/metrics` | دریافت متریک‌های Prometheus فقط روی Loopback |
| `sudo paqet-ir remove <name>` | حذف **یک تانل مشخص** (توقف سرویس، پاک‌سازی محافظ فایروال و حذف YAML آن تانل) |
| `sudo paqet-ir uninstall [--dry-run] [--purge] [-y]` | **حذف جراحی کامل از سرور** (توقف همه تانل‌ها و سرویس‌های یتیم، حذف صرفاً قوانین `paqet_ir_*`/`PAQET_IR_*`، فایل سرویس، state و باینری؛ حفظ `/etc/paqet-ir` مگر با `--purge`) |

---

<a id="advanced-reference"></a>
## راهنمای فنی و تنظیمات پیشرفته

<details dir="rtl">
<summary><strong>۱. نمودار معماری <code>v2.0.0</code> و مکانیزم Fallback خودکار (Mermaid)</strong></summary>

#### توپولوژی سرور به سرور

<div dir="ltr">

```mermaid
flowchart LR
    U["End Users<br/>(VLESS / Reality / Trojan / SSH)"] --> IR_BE["Iran Server Backend<br/>(Xray / 3x-ui / Marzban / sing-box)"]
    IR_BE -- "127.0.0.1:18001<br/>(Loopback TCP / UDP)" --> IR_P["paqet-ir v2 (role: iran)<br/>irproto v2 (BBR/SACK/FEC/QoS)<br/>AF_PACKET TPACKET_V3 + Desync<br/>eBPF TCX / nftables RST Guard"]
    IR_P == "Raw TCP / irproto v2 Wire<br/>TLS 1.3 AppData (AES-128-GCM / ChaCha20)<br/>Active-Active Multi-Path (IPv6 + IPv4)" ==> KH_P["paqet-ir v2 (role: kharej)<br/>Pre-TLS Auth + Fail-Closed Allowlist<br/>AF_PACKET TPACKET_V3<br/>eBPF TCX / nftables RST Guard"]
    KH_P -- "127.0.0.1:28001<br/>(Loopback TCP / UDP)" --> KH_BE["Foreign Server Backend<br/>(Xray / sing-box / SSH / Any)"]
    KH_BE --> NET["Open Internet"]
    PROBE["Active Prober / Scanner"] -. "Unauthenticated TLS" .-> KH_P
    KH_P -. "Transparent Relay<br/>(fallback_addr)" .-> DECOY["Local HTTPS Decoy<br/>(Nginx / Caddy)"]
```

</div>

#### عملکرد حالت `auto` در زمان `SYN Drop`

<div dir="ltr">

```mermaid
flowchart TD
    START["New Tunnel Session<br/>(stealth.mode: auto)"] --> TRY_TLS["Try tls13_real<br/>Shadow TCP SYN + uTLS ClientHello<br/>(+ optional Desync / Auto-Puncher)<br/>+ Masked SessionID HMAC"]
    TRY_TLS --> CHECK{"Handshake<br/>Succeeded?"}
    CHECK -- "Yes" --> TLS_DATA["Active: tls13_real<br/>ExportKeyingMaterial -> AES-128-GCM / ChaCha20<br/>irproto v2 Data Mode (BBR + SACK + PLPMTUD)"]
    CHECK -- "No (SYN / ClientHello dropped)" --> FRESH["Close attempt & allocate<br/>fresh ephemeral source port"]
    FRESH --> FALLBACK["Fallback: stateless_psk (Zero-SYN)<br/>TLS AppData Init + Ephemeral X25519 C_pub<br/>Server Confirm S_pub -> HKDF-SHA256 PFS"]
    FALLBACK --> PSK_DATA["Active: stateless_psk<br/>Sticky cooldown (0 SYN emitted)<br/>Periodic tls13_real recovery probe on rotation"]
```

</div>

</details>

<details dir="rtl">
<summary><strong>۲. حالت‌های Stealth، موتور Desync، چندمسیره و پروفایل‌های انتقال</strong></summary>

#### حالت‌های Stealth (`stealth.mode`) و رمزنگاری (`stealth.cipher: auto`)

| حالت | مکانیزم `Handshake` | رمزنگاری و تبادل کلید | رفتار در برابر اسکن فعال (Active Probe) |
| :--- | :--- | :--- | :--- |
| **`tls13_real`** | Shadow TCP کامل + `uTLS` واقعی `TLS 1.3` | کلید `ExportKeyingMaterial` ← `AES-128-GCM` (AES-NI) یا `ChaCha20-Poly1305` | فوروارد شفاف به دکوی HTTPS محلی (`fallback_addr`) |
| **`stateless_psk`** | بدون ارسال `SYN` و `ClientHello` (داخل TLS AppData) | کلید موقت **X25519 PFS** + `PSK` (`HKDF-SHA256`) ← `AES-128-GCM` / `ChaCha20-Poly1305` | بررسی MAC زمان‌ثابت و Silent Drop (صفر بایت پاسخ) |
| **`auto`** *(پیش‌فرض)* | شروع با `tls13_real` و سوییچ خودکار به `stateless_psk` | مطابق حالت فعال (دارای PFS در هر دو حالت) | دکوی HTTPS برای پروب TLS؛ Silent Drop برای نویز |

#### موتور برنامه‌پذیر Desync (`stealth.desync.strategy`)

| استراتژی | عملکرد |
| :--- | :--- |
| **`none`** *(پیش‌فرض)* | هندشیک استاندارد Shadow TCP + TLS 1.3 (کمترین سربار در مسیرهای عادی) |
| **`auto`** | سیستم ۵-مرحله‌ای **Auto-Puncher** — تست خودکار از عادی ← `split_disorder` ← `ttl_poison` (`ttl`) ← `ttl_poison` (`badsum`) ← `stateless_psk` و قفل روی روش موفق |
| **`split_disorder`** | تکه‌کردن `ClientHello` در محل SNI و ارسال خارج از ترتیب برای دور زدن بازسازی DPI |
| **`ttl_poison`** | تزریق بسته جعلی با TTL پایین (`poison_mode: ttl`) یا Checksum نامعتبر (`poison_mode: badsum`) پیش از هندشیک واقعی |
| **`custom_flags`** | اعمال الگوی سفارشی پرچم‌های TCP (`flag_schedule` مانند `["PA", "A", "FPA", "PA+ECE"]`) |

#### اتصال همزمان چندمسیره (`network.multipath`)

* **حالت `auto` یا `stripe`:** ترافیک `irproto` v2 را به‌صورت همزمان روی IPv6 و IPv4 (`bond_dual_stack: true`) و/یا تا ۴ آدرس مبدا از `ipv6_rotation_cidr` پخش می‌کند و در صورت افت کیفیت یک مسیر، ترافیک را خودکار به مسیر سالم منتقل می‌نماید.
* **حالت `redundant`:** ارسال همزمان بسته‌های حیاتی روی چند مسیر برای بقا در شرایط پکت‌لاس بسیار شدید.

#### پروفایل‌های انتقال (`transport.profile` با موتور `irproto` v2)

> در پروفایل‌های دارای FEC (`gaming` و `rescue`)، هر دو سرور باید روی یک پروفایل یکسان تنظیم شوند. گزارش تست‌های واقعی نسخه `v2.0.0` روی مسیر ایران ↔ اروپا در [`docs/BENCHMARK_REPORT.md`](docs/BENCHMARK_REPORT.md) موجود است.

| پروفایل | تنظیمات موتور `irproto` v2 | کد خطایاب FEC | بافر Stream | کاربرد اصلی |
| :--- | :--- | :---: | :---: | :--- |
| **`eco`** | کنترل نرخ BBR با پنجره بهینه | خاموش | `2 MiB` / `512 KiB` | سرورهای ایران با ترافیک محدود؛ کمترین سربار مصرف (`~1.02×`) |
| **`balanced`** *(پیش‌فرض)* | BBR delivery-rate pacing، SACK 512-bit، QoS سه‌لایه | تطبیقی | `4 MiB` / `1 MiB` | استفاده روزمره و چندکاربره |
| **`throughput`** | پنجره بزرگ BBR + کشف پویای PLPMTUD | خاموش | `8 MiB` / `2 MiB` | بیشترین سرعت دانلود روی لینک‌های نامحدود |
| **`gaming`** | QoS کم‌تاخیر + عبور مستقیم UDP Datagram | **4:1** | `4 MiB` / `2 MiB` | کمترین نوسان پینگ (Jitter `0.56 ms`) برای TCP و UDP |
| **`rescue`** | MTU ثابت امن (توقف PLPMTUD) + بازیابی تهاجمی | **10:3** | `4 MiB` / `2 MiB` | پکت‌لاس شدید (`>5%`) یا اختلال سنگین مسیر |
| **`custom`** | پایه `balanced` + مقادیر دلخواه `transport.kcp.*` | دلخواه | دلخواه | تنظیم دقیق و دستی یا استفاده از `legacy_kcp` |

</details>

<details dir="rtl">
<summary><strong>۳. کانفیگ دستی YAML و مسیر گواهی‌های TLS</strong></summary>

نمونه‌های کامل و مستند نسخه `v2.0.0` در فایل‌های [`examples/kharej.example.yaml`](examples/kharej.example.yaml) و [`examples/iran.example.yaml`](examples/iran.example.yaml) قرار دارند.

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

* **تنظیم مجوز فایل و بررسی آمادگی:**

<div dir="ltr">

```bash
sudo chmod 0600 /etc/paqet-ir/edge-eu.yaml
sudo paqet-ir doctor -c /etc/paqet-ir/edge-eu.yaml --evade
sudo paqet-ir fw show -c /etc/paqet-ir/edge-eu.yaml
```

</div>

</details>

<details dir="rtl">
<summary><strong>۴. بیلد از سورس کد (خالص Go بدون نیاز به C / libpcap)</strong></summary>

فقط نیازمند **Go نسخه `>= 1.27`** است — هیچ نیازی به `gcc`، `pkg-config` یا `libpcap-dev` نیست (یا استفاده از Docker برای بیلد تکرارپذیر):

<div dir="ltr">

```bash
git clone https://github.com/lackofleak/paqet-ir.git
cd paqet-ir

# بیلد استاتیک خالص Go (CGO_ENABLED=0) -> خروجی در dist/paqet-ir-linux-amd64 و sha256:
make build-local

# بیلد تکرارپذیر با Docker:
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
* **خطای `RST Leaks > 0` یا کد `503` در `/healthz`:** روی لینوکس `>= 6.6` با `firewall.backend: auto` مطمئن شوید `CAP_BPF` و `CAP_PERFMON` در فایل سرویس `paqet-ir@.service` تنظیم شده‌اند (`sudo paqet-ir doctor --evade`). در حالت `nftables` ممکن است فایروال دیگری (`ufw`، `firewalld` یا `nft flush ruleset`) جدول `table inet paqet_ir_<instance>` را پاک کرده باشد؛ با `sudo paqet-ir fw apply -c /etc/paqet-ir/<instance>.yaml` یا ری‌استارت سرویس قوانین را بازگردانید.
* **ناپایداری IPv6 یا اختلال MTU:** مطمئن شوید IPv6 سرور ثابت است (در غیر این صورت با `sudo paqet-ir family <instance> ipv4` روی IPv4 بروید) و مقدار `mtu_ipv6: 1200` را تغییر ندهید. دستور `sudo paqet-ir doctor -c /etc/paqet-ir/<instance>.yaml` خطاهای MTU را دقیق گزارش می‌دهد.
* **برقراری هندشیک ولی عبور نکردن دیتا:** مطمئن شوید هر دو سرور روی نسخه `v2.0.0` با `transport.engine` یکسان (`v2`) و پروفایل FEC همسان (مثلاً `sudo paqet-ir profile <instance> balanced`) تنظیم شده‌اند.
* **تست زنده ارتباط و آمادگی ضد-DPI:** از سرور ایران دستور `sudo paqet-ir doctor -c /etc/paqet-ir/<instance>.yaml --live --evade` را اجرا کنید.

#### حذف یک تانل و پاک‌سازی جراحی کامل از سرور

<div dir="ltr">

```bash
# حذف تمیز یک تانل (توقف سرویس، پاک‌سازی محافظ eBPF/nftables و حذف فایل YAML):
sudo paqet-ir remove edge-eu

# پیش‌نمایش دقیق حذف کامل بدون اعمال تغییر (بدون نیاز به sudo):
paqet-ir uninstall --dry-run

# حذف جراحی کامل ابزار (فایل‌های /etc/paqet-ir به‌طور پیش‌فرض حفظ می‌شوند؛ فایروال سرور دست‌نخورده می‌ماند):
sudo paqet-ir uninstall

# حذف جراحی کامل همراه با پاک کردن پوشه /etc/paqet-ir:
sudo paqet-ir uninstall --purge
```

</div>

جزئیات کامل ترتیب ۶-مرحله‌ای پاک‌سازی و پرچم‌ها در [docs/SETUP_GUIDE.fa.md](docs/SETUP_GUIDE.fa.md#remove-vs-uninstall) آمده است.

</details>

---

## امنیت، اعتبار و مجوز انتشار

* منتشرشده تحت [مجوز MIT](LICENSE)، بر پایه هسته Raw-Packet پروژه [`hanselime/paqet`](https://github.com/hanselime/paqet).
* برای نکات امنیتی (OPSEC) و گزارش مسئولانه آسیب‌پذیری‌ها فایل [`SECURITY.md`](SECURITY.md) را مطالعه کنید.
* **سلب مسئولیت:** این ابزار صرفاً برای مدیریت شبکه، حریم خصوصی، پژوهش و ارتباط پایدار سرور به سرور ارائه شده است و مسئولیت استفاده قانونی از آن بر عهده کاربر است.

</div>
