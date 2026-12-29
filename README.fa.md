<p align="center">
  <img src="assets/banner.svg" alt="paqet-ir — تونل سرور به سرور مقاوم در برابر DPI" width="100%" />
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-F25C19?style=flat-square" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/Go-1.27+-00ADD8?style=flat-square&logo=go&logoColor=white" alt="Go 1.27+" />
  <img src="https://img.shields.io/badge/Platform-Linux%20%7C%20nftables-22C55E?style=flat-square&logo=linux&logoColor=white" alt="Platform: Linux | nftables" />
  <a href="https://github.com/lackofleak/paqet-ir/releases/latest"><img src="https://img.shields.io/badge/Release-v1.2.0-161B22?style=flat-square&labelColor=F25C19" alt="Release: v1.2.0" /></a>
</p>

<p align="center">
  <strong>🇮🇷 نسخه فارسی (Persian)</strong> &nbsp;|&nbsp; <a href="README.md"><strong>🇬🇧 English</strong></a>
</p>

<p align="center">
  <a href="#what-is-paqet-ir">این ابزار چیه؟</a> ·
  <a href="#whats-the-difference">تفاوت با <code>paqet</code> خام</a> ·
  <a href="#is-this-tool-for-you">به درد من می‌خوره؟</a> ·
  <a href="#5-minute-quick-start">راه‌اندازی ۵ دقیقه‌ای</a> ·
  <a href="#connect-to-panel">اتصال به پنل</a> ·
  <a href="#tui-cli-showcase">داشبورد TUI و CLI</a> ·
  <a href="#advanced-docs">تنظیمات پیشرفته</a> ·
  <a href="#troubleshooting">عیب‌یابی و حذف</a>
</p>

---

<a id="what-is-paqet-ir"></a>
## `paqet-ir` چیه؟

**مشکل:** روی لینک سرور ایران به خارج، Tunnelهای معمولی (TCP، UDP، GRE، WireGuard) خیلی زود توسط DPI شناسایی، کند یا با `SYN Drop` قطع می‌شن.

**`paqet` چیه؟** پروژهٔ متن‌باز [`hanselime/paqet`](https://github.com/hanselime/paqet) یک Tunnel مبتنی بر `Raw Packet` (روی Raw TCP + KCP) هست که خارج از TCP Stack سیستم‌عامل کار می‌کنه تا فایروال‌ها نتونن به‌راحتی ردیابی یا محدودش کنن.

**`paqet-ir` چیه؟** نسخهٔ آمادهٔ پروداکشن برای **Bridge سرور ایران ↔ سرور خارج** با `TLS 1.3` واقعی، سوییچ خودکار موقع `SYN Drop`، جلوگیری از `RST Leak` با `nftables`، `Wizard` نصب سریع و داشبورد `TUI`.

---

<a id="whats-the-difference"></a>
## تفاوتش با بقیه چیه؟

| ویژگی | Tunnelهای معمولی (WireGuard / GRE / TCP) | `paqet` خام (نسخه اصلی) | `paqet-ir` |
|---|---|---|---|
| **سختی نصب** | تنظیم دستی روتینگ و فایروال | YAML دستی، MAC ثابت و `iptables` سراسری | `Wizard` تعاملی `paqet-ir init` + یک خط `Pairing Token` |
| **مقاومت در برابر DPI و TLS** | به‌راحتی شناسایی یا محدود می‌شه | ارسال مستقیم KCP بدون `TLS Handshake` | `uTLS` واقعی `TLS 1.3` + سرور دکوی HTTPS |
| **بقا در زمان `SYN Drop`** | بلافاصله قطع می‌شه | قطع یا ناپایدار می‌شه | سوییچ خودکار به `stateless_psk` (بدون نیاز به `SYN` + X25519 PFS) |
| **جلوگیری از `RST Leak` کرنل** | ندارد / دستی | `iptables` دستی (خطر بهم‌ریختن Docker/SSH) | جدول اختصاصی `nftables` + پایش زندهٔ `RST Leak` |
| **مدیریت چند سرور و TUI** | ندارد | ندارد | داشبورد زنده `paqet-ir manage` + CLI + ابزار `doctor` |
| **مناسب برای** | VPN عمومی | تست و استفادهٔ آزمایشی | Bridge پایدار سرور ایران ↔ سرور خارج در محیط واقعی |

---

<a id="is-this-tool-for-you"></a>
## این ابزار به درد شما می‌خوره؟

- ✅ **استفاده کنید اگر:** یک سرور لینوکس در ایران و یک یا چند سرور لینوکس در خارج با **`Static IP` عمومی** (IPv4 و/یا IPv6) دارید و دنبال یک `Bridge` مخفی و پایدار برای اتصال `3x-ui`، `Marzban`، `Xray` یا `sing-box` هستید.
- ❌ **استفاده نکنید اگر:** می‌خواید مستقیم روی گوشی یا لپ‌تاپ پشت NAT اینترنت خانگی، `CGNAT` موبایل، یا روی سروری که IP عمومی ثابت نداره اجراش کنید.

---

<a id="5-minute-quick-start"></a>
## راه‌اندازی ۵ دقیقه‌ای (ساده‌ترین مسیر)

> **چی لازم دارید؟** دو سرور لینوکس (پیشنهادی: Ubuntu 24.04 یا 26.04) با `Static IP` عمومی و دسترسی `root`. اگر برای `TLS 1.3` گواهی دامنه دارید روی سرور خارج آماده باشه؛ اگر گواهی ندارید هم مشکلی نیست — توی `Wizard` حالت `stateless_psk` رو بزنید که اصلاً به گواهی نیاز نداره.

### مرحله ۱: نصب روی هر دو سرور

روی سرور **خارج** (و روی سرور **ایران** اگر به گیت‌هاب دسترسی داره) این دو خط رو اجرا کنید:

```bash
curl -fsSL https://raw.githubusercontent.com/lackofleak/paqet-ir/main/scripts/install.sh -o install.sh
sudo bash install.sh --from-release lackofleak/paqet-ir --version v1.2.0
```

اسکریپت نصب به‌صورت خودکار چک‌سام `SHA-256` رو بررسی می‌کنه، `libpcap` رو نصب می‌کنه، باینری رو می‌ذاره توی `/usr/local/bin/paqet-ir` و سرویس `systemd` رو هم آماده می‌کنه.

<details>
<summary>گیت‌هاب روی سرور ایران باز نمی‌شه؟ نصب آفلاین توی ۳۰ ثانیه</summary>

فایل‌های `paqet-ir-linux-amd64`، `paqet-ir-linux-amd64.sha256` و `install.sh` رو از صفحهٔ [ریلیز v1.2.0](https://github.com/lackofleak/paqet-ir/releases/tag/v1.2.0) روی سرور خارج دانلود کنید، با `scp` بفرستید روی سرور ایران و بزنید:

```bash
cd /tmp
sha256sum -c paqet-ir-linux-amd64.sha256
sudo bash /tmp/install.sh --binary /tmp/paqet-ir-linux-amd64
```

</details>

### مرحله ۲: کانفیگ سریع با `Wizard` داخلی (بدون نوشتن YAML)

همیشه اول روی سرور **خارج** اجرا کنید تا `Pairing Token` ساخته بشه و خیلی راحت توی سرور ایران پیست کنید.

۱. **روی سرور خارج:**
```bash
sudo paqet-ir init
```
ویزارد به‌صورت خودکار کارت شبکه، IPها، MTU و پورت‌های اشغال سرور رو تشخیص می‌ده و فقط این چند مورد رو می‌پرسه:
- نقش سرور: **`kharej`**
- یک اسم دلخواه برای تونل (مثلاً **`edge-eu`**)
- نوع شبکه (`dual` / `ipv6` / `ipv4`) و یک پورت آزاد برای تونل (مثلاً **`9443`**)
- حالت پنهان‌سازی: روی **`auto`** اینتر بزنید (پیشنهادی)، یا اگر گواهی TLS ندارید **`stateless_psk`** رو بزنید
- مسیر گواهی TLS و SNI (فقط در حالت `auto` / `tls13_real`) و در صورت تمایل آدرس دکوی HTTPS محلی
- پورت مجاز بک‌اند روی `Loopback` سرور خارج (مثلاً **`127.0.0.1:28001`**)
- پروفایل KCP (اینتر برای **`balanced`**)، **IP سرور ایران** و یک پورت `Loopback` برای مانیتورینگ (مثلاً **`127.0.0.1:19101`**)

در پایان، خط **`paqet-ir://...`** که چاپ می‌شه رو کپی کنید.

۲. **روی سرور ایران:**
```bash
sudo paqet-ir init
```
- نقش سرور: **`iran`**
- همان **`paqet-ir://...`** رو پیست کنید (اسم تونل، IP خارج، پورت، کلید PSK، SNI، MTU و پروفایل خودکار پر می‌شن)
- فقط پورت `Loopback` مبدا و مقصد رو بدید: **`127.0.0.1:18001`** ← **`127.0.0.1:28001`** (TCP) و پورت مانیتورینگ **`127.0.0.1:19101`**

۳. **استارت سرویس روی هر دو سرور:**
```bash
sudo systemctl enable --now paqet-ir@edge-eu.service
```
*(خودِ `systemd` قبل از استارت قوانین ایزولهٔ `nftables` رو اعمال می‌کنه و موقع توقف تمیزشون می‌کنه.)*

### مرحله ۳: چک کردن سلامت تونل

روی هر کدام از دو سرور بزنید:

```bash
sudo paqet-ir manage          # باز کردن داشبورد زنده TUI
# یا بررسی سریع از خط فرمان:
sudo paqet-ir status edge-eu
```

کافی است **`Health: OK`** (سرویس سالم و آماده است) و **`RST Leaks: 0`** / **`RST:0`** (هیچ بستهٔ `RST` مزاحمی از کرنل نشت نمی‌کنه) رو ببینید.

<a id="connect-to-panel"></a>
### مرحله ۴: اتصال به پنل (`3x-ui` / `Marzban` / `Xray` / `sing-box`)

کل منطق کار خیلی ساده است:

> **به پنل ایران بگید ترافیک رو بفرسته به `127.0.0.1:18001`؛ خودِ `paqet-ir` اون رو رمزنگاری‌شده تحویل `127.0.0.1:28001` روی سرور خارج می‌ده.**

چون مسیر بین ایران و خارج تماماً داخل `paqet-ir` با `ChaCha20-Poly1305` رمزنگاری می‌شه، روی این پورت‌های `Loopback` از `TCP` ساده با `security: none` استفاده کنید تا سربار رمزنگاری دوبل نداشته باشید:

```json
// ۱) Inbound روی سرور خارج (Xray / 3x-ui / Marzban) — فقط روی 127.0.0.1:28001
{
  "tag": "paqet-in",
  "listen": "127.0.0.1",
  "port": 28001,
  "protocol": "vless",
  "settings": { "clients": [{ "id": "11111111-2222-3333-4444-555555555555" }], "decryption": "none" },
  "streamSettings": { "network": "tcp", "security": "none" }
}
```

```json
// ۲) Outbound روی سرور ایران (Xray / 3x-ui / Marzban) — متصل به 127.0.0.1:18001
{
  "tag": "paqet-out",
  "protocol": "vless",
  "settings": {
    "vnext": [{ "address": "127.0.0.1", "port": 18001, "users": [{ "id": "11111111-2222-3333-4444-555555555555", "encryption": "none" }] }]
  },
  "streamSettings": { "network": "tcp", "security": "none" }
}
```

*(برای `sing-box`، تونل SSH یا هر سرویس TCP/UDP دیگه هم دقیقاً به همین شکل کار می‌کنه.)*

---

<a id="tui-cli-showcase"></a>
## داشبورد تعاملی `TUI` و خروجی `CLI`

با اجرای `sudo paqet-ir manage` داخل SSH، داشبورد تمام‌صفحهٔ زنده باز می‌شه و با کلیدهای ساده می‌تونید حالت پنهان‌سازی، پروفایل سرعت یا اولویت IPv4/IPv6 رو عوض کنید، سرویس رو ری‌استارت بزنید، تست `doctor` بگیرید و لاگ‌ها رو زنده ببینید:

<p align="center">
  <img src="assets/tui-preview.svg" alt="پیش‌نمایش داشبورد تعاملی paqet-ir manage TUI" width="100%" />
</p>

برای اسکریپت‌نویسی یا بررسی سریع هم دستورات مستقیم CLI مثل `paqet-ir list` و `paqet-ir status <name> [--watch|--json]` در دسترس هستن:

<p align="center">
  <img src="assets/cli-preview.svg" alt="پیش‌نمایش خروجی دستورات list و status در paqet-ir" width="100%" />
</p>

---

<a id="advanced-docs"></a>
## جزئیات فنی و تنظیمات پیشرفته

<details>
<summary><strong>۱. نمودار معماری و مکانیزم Fallback خودکار (Mermaid)</strong></summary>

#### توپولوژی سرور به سرور

```mermaid
flowchart LR
    U["Users<br/>(VLESS / Reality / Trojan / SSH)"] --> IR_BE["Iran Server Backend<br/>(Xray / 3x-ui / Marzban / sing-box)"]
    IR_BE -- "127.0.0.1:18001<br/>(Loopback TCP/UDP)" --> IR_P["paqet-ir (role: iran)<br/>smux v2 + KCP + Shadow TCP<br/>nftables RST Guard"]
    IR_P == "Raw TCP / KCP Wire<br/>TLS 1.3 AppData (ChaCha20-Poly1305)<br/>IPv6 / IPv4 Dual-Stack" ==> KH_P["paqet-ir (role: kharej)<br/>Pre-TLS Auth + Fail-Closed Allowlist<br/>nftables RST Guard"]
    KH_P -- "127.0.0.1:28001<br/>(Loopback TCP/UDP)" --> KH_BE["Foreign Server Backend<br/>(Xray / sing-box / SSH / Any)"]
    KH_BE --> NET["Open Internet"]
    PROBE["Active Prober / Scanner"] -. "Unauthenticated TLS" .-> KH_P
    KH_P -. "Transparent Relay<br/>(fallback_addr)" .-> DECOY["Local HTTPS Decoy<br/>(Nginx / Caddy)"]
```

#### نحوهٔ عملکرد حالت `auto` در زمان `SYN Drop`

```mermaid
flowchart TD
    START["New Tunnel Session<br/>(stealth.mode: auto)"] --> TRY_TLS["Try tls13_real<br/>Shadow TCP SYN + uTLS ClientHello<br/>+ Masked SessionID HMAC"]
    TRY_TLS --> CHECK{"Handshake<br/>Succeeded?"}
    CHECK -- "Yes" --> TLS_DATA["Active: tls13_real<br/>ExportKeyingMaterial -> ChaCha20-Poly1305<br/>KCP + smux v2 Data Mode"]
    CHECK -- "No (SYN / ClientHello dropped)" --> FRESH["Close attempt & allocate<br/>fresh ephemeral source port"]
    FRESH --> FALLBACK["Fallback: stateless_psk (Zero-SYN)<br/>TLS AppData Init + Ephemeral X25519 C_pub<br/>Server Confirm S_pub -> HKDF-SHA256 PFS"]
    FALLBACK --> PSK_DATA["Active: stateless_psk<br/>Sticky cooldown (0 SYN emitted)<br/>Periodic tls13_real recovery probe on rotation"]
```

</details>

<details>
<summary><strong>۲. کانفیگ دستی YAML و تنظیم گواهی TLS</strong></summary>

نمونه‌های کامل با توضیحات خط‌به‌خط توی [`examples/kharej.example.yaml`](examples/kharej.example.yaml) و [`examples/iran.example.yaml`](examples/iran.example.yaml) آماده شده.

- **تولید PSK سی‌ودو بایتی:**
  ```bash
  openssl rand -hex 32
  ```
- **مسیر گواهی PEM روی سرور خارج (`cert_file` / `key_file` — پس از تمدید خودکار توسط `CertReloader` بدون ری‌استارت آپدیت می‌شه):**
  - **Certbot (Let's Encrypt):** `/etc/letsencrypt/live/tunnel.example.com/fullchain.pem` و `privkey.pem`
  - **Caddy:** `/var/lib/caddy/.local/share/caddy/certificates/.../tunnel.example.com.crt` و `.key`
  - **`acme.sh`:** `/root/.acme.sh/tunnel.example.com_ecc/fullchain.cer` و `tunnel.example.com.key`
  - **Nginx یا گواهی دلخواه:** `/etc/ssl/certs/tunnel.example.com.pem` و `/etc/ssl/private/tunnel.example.com.key`
- **بررسی سلامت کانفیگ و پیش‌نمایش قوانین `nftables`:**
  ```bash
  sudo chmod 0600 /etc/paqet-ir/edge-eu.yaml
  sudo paqet-ir doctor -c /etc/paqet-ir/edge-eu.yaml
  sudo paqet-ir fw show -c /etc/paqet-ir/edge-eu.yaml
  ```

</details>

<details>
<summary><strong>۳. جدول حالت‌های Stealth (<code>tls13_real</code>، <code>stateless_psk</code>، <code>auto</code>) و پروفایل‌های KCP</strong></summary>

#### حالت‌های Stealth (`stealth.mode`)

| حالت | مکانیزم `Handshake` | رمزنگاری و تبادل کلید | رفتار در برابر اسکن فعال (Active Probe) |
|---|---|---|---|
| **`tls13_real`** | Shadow TCP کامل + `uTLS` واقعی `TLS 1.3` | کلیدهای `ExportKeyingMaterial` ← `ChaCha20-Poly1305` | فوروارد شفاف به دکوی HTTPS محلی (`fallback_addr`) |
| **`stateless_psk`** | بدون نیاز به `SYN` و `ClientHello` (داخل TLS AppData) | کلید موقت **X25519 PFS** + `PSK` (`HKDF-SHA256`) ← `ChaCha20-Poly1305` | بررسی MAC زمان‌ثابت و Silent Drop (صفر بایت پاسخ) |
| **`auto`** *(پیشنهادی)* | شروع با `tls13_real` و سوییچ خودکار به `stateless_psk` | مطابق حالت فعال (در هر دو حالت دارای PFS) | دکوی HTTPS برای پروب TLS؛ Silent Drop برای نویز |

#### پروفایل‌های KCP (`transport.profile`)

> در پروفایل‌های دارای FEC (`gaming` و `rescue`) باید هر دو سرور روی یک پروفایل باشند. نتایج تست واقعی مسیر ایران ↔ اروپا و ایران ↔ آمریکا در [`docs/BENCHMARK_REPORT.md`](docs/BENCHMARK_REPORT.md) موجود است.

| پروفایل | تنظیمات KCP | خطایاب FEC | بافر `smux` / Stream | کاربرد اصلی |
|---|---|---|---|---|
| **`eco`** | `nc=1, nd=0, int=35ms, wnd=256` | خاموش | `2 MiB` / `512 KiB` | سرورهای ایران با ترافیک محدود؛ کمترین سربار مصرف |
| **`balanced`** *(پیش‌فرض)* | `nc=1, nd=1, int=20ms, wnd=1024` | خاموش | `4 MiB` / `1 MiB` | استفادهٔ روزمره و چندکاربره |
| **`throughput`** | `nc=1, nd=1, int=15ms, wnd=2048, acknd=true` | خاموش | `8 MiB` / `2 MiB` | بیشترین سرعت روی ترافیک نامحدود |
| **`gaming`** | `nc=1, nd=1, int=10ms, wnd=512, acknd=true` | **4:1** | `4 MiB` / `2 MiB` | کمترین نوسان پینگ (Jitter) برای TCP و UDP |
| **`rescue`** | `nc=1, nd=1, int=15ms, wnd=512, acknd=true` | **10:3** | `4 MiB` / `2 MiB` | پکت‌لاس شدید (`>5%`) یا اختلال سنگین لینک |
| **`custom`** | پایهٔ `balanced` + مقادیر دلخواه `transport.kcp.*` | دلخواه | دلخواه | تیونینگ دستی برای مسیرهای خاص |

</details>

<details>
<summary><strong>۴. بیلد از سورس</strong></summary>

نیازمند Go نسخهٔ `>= 1.27`، `gcc`، `pkg-config` و `libpcap-dev` (یا Docker برای بیلد سازگار با Ubuntu 24.04/26.04):

```bash
git clone https://github.com/lackofleak/paqet-ir.git
cd paqet-ir

# بیلد محلی -> خروجی در dist/paqet-ir-linux-amd64 + فایل sha256:
make build-local

# یا بیلد تکرارپذیر داخل کانتینر Ubuntu 24.04:
make release

# یا بیلد و نصب مستقیم روی همین سرور:
sudo ./scripts/install.sh
```

</details>

<a id="troubleshooting"></a>
<details>
<summary><strong>۵. عیب‌یابی رایج و حذف تمیز</strong></summary>

#### مشکلات رایج
- **`RST Leaks > 0` یا خطای `503` در `/healthz`:** یک فایروال دیگه مثل `ufw`، `firewalld` یا اجرای `nft flush ruleset` جدول `table inet paqet_ir_<instance>` رو پاک کرده. با `sudo nft list table inet paqet_ir_<instance>` بررسی کنید و با `sudo paqet-ir fw apply -c /etc/paqet-ir/<instance>.yaml` یا ری‌استارت سرویس برگردونید.
- **ناپایداری IPv6 یا اختلال MTU:** مطمئن بشید IPv6 سرور ثابت هست (در غیر این صورت با `sudo paqet-ir family <instance> ipv4` برید روی IPv4) و `mtu_ipv6: 1200` رو دست نزنید. دستور `sudo paqet-ir doctor -c /etc/paqet-ir/<instance>.yaml` خطاهای MTU و مسیر رو دقیق نشون می‌ده.
- **دست‌دهی برقرار می‌شه ولی دیتا رد نمی‌شه:** پروفایل FEC هر دو سمت رو یکی کنید (`sudo paqet-ir profile <instance> balanced`).
- **تست زندهٔ ارتباط دو سرور:** از سرور ایران اجرا کنید: `sudo paqet-ir doctor -c /etc/paqet-ir/<instance>.yaml --live`.

#### حذف تمیز یک تونل و پاک‌سازی کامل

```bash
# حذف یک تونل (توقف سرویس، پاک کردن جدول nftables و حذف فایل YAML):
sudo paqet-ir remove edge-eu

# اطمینان از باقی نموندن هیچ جدول paqet_ir_* در nftables:
sudo nft list tables | grep paqet_ir || echo "Clean"

# حذف کامل باینری و فایل سرویس پس از پاک کردن همهٔ تونل‌ها:
sudo rm -f /usr/local/bin/paqet-ir /etc/systemd/system/paqet-ir@.service
sudo systemctl daemon-reload
sudo rm -rf /etc/paqet-ir /var/lib/paqet-ir
```

</details>

---

## مجوز و سلب مسئولیت

- منتشرشده تحت [مجوز MIT](LICENSE)، بر پایهٔ هستهٔ Raw-Packet پروژهٔ [`hanselime/paqet`](https://github.com/hanselime/paqet).
- برای نکات امنیتی (OPSEC) و گزارش مسئولانهٔ آسیب‌پذیری‌ها فایل [`SECURITY.md`](SECURITY.md) را ببینید.
- **سلب مسئولیت:** این ابزار صرفاً برای مدیریت شبکه، حریم خصوصی، پژوهش و ارتباط پایدار سرور به سرور ارائه شده و مسئولیت استفادهٔ قانونی از آن بر عهدهٔ کاربر است.
