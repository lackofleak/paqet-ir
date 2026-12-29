<p align="center">
  <img src="assets/banner.svg" alt="paqet-ir — تونل سرور به سرور مقاوم در برابر DPI" width="100%" />
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-F25C19?style=flat-square" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/Go-1.27+-00ADD8?style=flat-square&logo=go&logoColor=white" alt="Go 1.27+" />
  <img src="https://img.shields.io/badge/Platform-Linux%20%7C%20nftables-22C55E?style=flat-square&logo=linux&logoColor=white" alt="Platform: Linux | nftables" />
  <img src="https://img.shields.io/badge/Release-v1.2.0-161B22?style=flat-square&labelColor=F25C19" alt="Release: v1.2.0" />
</p>

<p align="center">
  <a href="README.md">English</a> &nbsp;|&nbsp; <strong>فارسی</strong>
</p>

---

**`paqet-ir`** یک تونل رمزنگاری‌شدهٔ بومی لینوکس در لایهٔ Raw-TCP/KCP (به‌صورت پل لوپ‌بک `127.0.0.1` ↔ `127.0.0.1`) است که به‌طور اختصاصی برای اتصال پایدار **سرور ایران ↔ سرور خارج** در شرایط اختلال و فیلترینگ DPI طراحی شده است. این ابزار ماشین وضعیت واقعی TCP لینوکس (Shadow TCP)، دست‌دهی واقعی TLS 1.3 با `uTLS` و دکوی HTTPS، حالت بقای بدون `SYN` (`stateless_psk` با محرمانگی پیشرو X25519 PFS)، سوئیچ خودکار IPv6/IPv4 و محافظت ایزولهٔ `nftables` در برابر نشت `RST` را در یک باینری سبک — بدون پنل وب و بدون پورت مدیریتی عمومی — ترکیب می‌کند.

> [!IMPORTANT]
> **محدودهٔ کاربرد — صرفاً اتصال سرور به سرور (Server-to-Server):**
> ابزار `paqet-ir` بسته‌های خام L2/L3/L4 TCP را مستقیماً از طریق `libpcap` تزریق می‌کند و **فقط برای ارتباط بین دو سرور با IP عمومی ثابت** (IPv4 ثابت و/یا IPv6 ثابت روی سرور ایران و سرور خارج) طراحی شده است. این ابزار برای اتصال مستقیم گوشی یا کامپیوتر کاربران پشت NAT خانگی، CGNAT اپراتورهای موبایل یا TCP SYN-Proxy مناسب **نیست**.

> **قدردانی از پروژهٔ بالادستی:** هستهٔ اولیهٔ Raw-Packet KCP / `smux` / `libpcap` بر پایهٔ پروژهٔ [`hanselime/paqet`](https://github.com/hanselime/paqet) ساخته شده و با حفظ [مجوز MIT](LICENSE) منتشر می‌شود.

---

## ویژگی‌های کلیدی

- **ماشین وضعیت Shadow TCP مطابق با کرنل لینوکس:** چرخهٔ کامل `SYN → SYN-ACK → ACK → ESTABLISHED → FIN+ACK` با ترتیب دقیق گزینه‌های TCP لینوکس (`MSS, SACK, TS, NOP, WScale=7`)، تنظیم خودکار پنجرهٔ دریافت تا `6 MiB`، ارسال `ACK` تأخیری، مقدار `DSCP=0` و `FlowLabel` غیرصفر در IPv6.
- **سه حالت پنهان‌سازی قابل انتخاب (`tls13_real`، `stateless_psk`، `auto`):**
  - **`tls13_real`**: دست‌دهی واقعی TLS 1.3 از طریق `uTLS` + احراز هویت HMAC پوشانده‌شده در `SessionID` (مقاوم در برابر Replay) + هدایت شفاف اسکنرها به سرور دکوی HTTPS محلی (`fallback_addr`) + بارگذاری خودکار گواهی‌های تمدیدشده بدون ری‌استارت (`CertReloader`).
  - **`stateless_psk`**: حالت بقا بدون ارسال هیچ بستهٔ `SYN` یا `ClientHello` با تبادل کلید موقت **X25519 PFS** و اشتقاق کلید `HKDF-SHA256`، ضدبازپخش زمانی و نادیده‌گرفتن بی‌صدا (Silent Drop) در برابر اسکن فعال.
  - **`auto`**: سرور خارج هر دو پروتکل را هم‌زمان روی یک `tunnel_port` می‌پذیرد؛ سرور ایران ابتدا `tls13_real` را امتحان می‌کند و در صورت دراپ‌شدن `SYN` یا `ClientHello` به‌صورت خودکار روی `stateless_psk` سوییچ می‌کند.
- **قاب‌بندی ایمن در برابر GRO و رمزنگاری تک‌لایه AEAD:** هر بستهٔ KCP به‌صورت جداگانه در رکورد Application Data استاندارد TLS 1.3 (`0x17 0x03 0x03`) با کلیدهای جهت‌دار `ChaCha20-Poly1305` رمزنگاری می‌شود (بدون رمزنگاری دوبل در KCP) همراه با Padding تصادفی بسته‌های اولیه.
- **سکوت مطلق در زمان بیکاری (Zero-Idle-Chatter):** هنگام نبودن کانکشن فعال، دقیقاً **`0` بسته روی شبکه** ارسال می‌شود؛ با اولین اتصال محلی بیدار شده و پس از اتمام ترافیک با `FIN+ACK` تمیز بسته می‌شود.
- **فیل‌اور دوپشته (IPv6/IPv4) و کشف خودکار شبکه (Split-NIC):** کشف خودکار کارت شبکه و MAC گیت‌وی از طریق `netlink` با پشتیبانی از سرورهای دو کارته (Split-NIC)، گیت‌وی‌های `fe80::`، مسیرهای `nhid` کرنل 7.0 لینوکس و محافظت در برابر MTU نجومی RA.
- **پل لوپ‌بک مستقل از پروتکل (Transport-Agnostic):** انتقال امن ترافیک `TCP` (با پشتیبانی کامل از نیم‌بسته شدن `CloseWrite`) و `UDP` (با قاب‌بندی طول‌دار روی KCP) برای **هر سرویس یا بک‌اندی** (Xray/V2Ray، 3x-ui، Marzban، sing-box، Hysteria، SSH و غیره) همراه با لیست مجاز سخت‌گیرانه (`allowed_targets`) در سرور خارج.
- **فایروال اتمیک `nftables` و نگهبان زندهٔ نشت RST:** ایجاد جدول اختصاصی `table inet paqet_ir_<slug>` (با پشتیبان خودکار `iptables`/`ip6tables`) محدود به IP سرور مقابل و پورت تونل، به همراه **RST-Leak Canary** که در صورت نشت حتی یک `RST` از کرنل، سرویس را ایمن متوقف می‌کند (`/healthz` → `503`).
- **مدیریت حرفه‌ای و بی‌دردسر از طریق SSH:** ویزارد نصب خودکار (`paqet-ir init`)، توکن جفت‌سازی `paqet-ir://` با کنترلسام SHA-256، محیط گرافیکی ترمینال Bubble Tea (`paqet-ir manage`)، دستورات CLI قابل اسکریپت‌نویسی و ابزار عیب‌یابی `paqet-ir doctor --live`.

---

## معماری و مکانیزم بازگشت خودکار (`auto`)

### توپولوژی سرتاسری سرور به سرور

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

### رفتار هوشمند حالت `auto` در مواجهه با اختلال `SYN` / TLS

```mermaid
flowchart TD
    START["New Tunnel Session<br/>(stealth.mode: auto)"] --> TRY_TLS["Try tls13_real<br/>Shadow TCP SYN + uTLS ClientHello<br/>+ Masked SessionID HMAC"]
    TRY_TLS --> CHECK{"Handshake<br/>Succeeded?"}
    CHECK -- "Yes" --> TLS_DATA["Active: tls13_real<br/>ExportKeyingMaterial -> ChaCha20-Poly1305<br/>KCP + smux v2 Data Mode"]
    CHECK -- "No (SYN / ClientHello dropped)" --> FRESH["Close attempt & allocate<br/>fresh ephemeral source port"]
    FRESH --> FALLBACK["Fallback: stateless_psk (Zero-SYN)<br/>TLS AppData Init + Ephemeral X25519 C_pub<br/>Server Confirm S_pub -> HKDF-SHA256 PFS"]
    FALLBACK --> PSK_DATA["Active: stateless_psk<br/>Sticky cooldown (0 SYN emitted)<br/>Periodic tls13_real recovery probe on rotation"]
```

---

## پیش‌نمایش محیط مدیریت TUI و CLI

با اجرای `sudo paqet-ir manage` از طریق SSH وارد محیط تمام‌صفحهٔ تعاملی (Bubble Tea TUI) می‌شوید که پایش زنده (به‌روزرسانی ۲ ثانیه‌ای)، تغییر حالت پنهان‌سازی/پروفایل/IP، ری‌استارت سرویس و فایروال، تست `doctor` و مشاهدهٔ لاگ‌های زنده را یکجا در اختیار می‌گذارد:

<p align="center">
  <img src="assets/tui-preview.svg" alt="پیش‌نمایش محیط تعاملی paqet-ir manage TUI" width="100%" />
</p>

همچنین می‌توانید وضعیت تونل‌ها را مستقیماً از طریق دستورات CLI (`paqet-ir list` و `paqet-ir status`) بررسی کنید:

<p align="center">
  <img src="assets/cli-preview.svg" alt="پیش‌نمایش خروجی دستورات list و status در paqet-ir" width="100%" />
</p>

---

## پیش‌نیازها

| پیش‌نیاز | توضیحات |
|---|---|
| **سیستم‌عامل** | لینوکس `x86_64` یا `arm64` (تست‌شده روی Ubuntu 24.04 LTS و Ubuntu 26.04 LTS؛ کرنل `>= 5.15`) |
| **فایروال** | `nftables` (`nft`، پیشنهادی) — در صورت نبود، به‌طور خودکار از `iptables`/`ip6tables` استفاده می‌شود |
| **کتابخانه `libpcap`** | بستهٔ `libpcap0.8` یا `libpcap0.8t64` (اسکریپت `scripts/install.sh` آن را خودکار نصب می‌کند) |
| **سطح دسترسی** | دسترسی `root` برای نصب؛ سرویس `systemd` با حداقل مجوز لازم (`CAP_NET_RAW` و `CAP_NET_ADMIN`) اجرا می‌شود |
| **شبکه** | IPv4 عمومی ثابت و/یا IPv6 عمومی ثابت روی **هر دو** سرور ایران و خارج |
| **گواهی TLS** | هر گواهی PEM معتبر به همراه کلید خصوصی روی سرور خارج (برای حالت `tls13_real` و `auto`؛ در `stateless_psk` خالص الزامی نیست) |

---

## راهنمای راه‌اندازی سریع (قدم‌به‌قدم)

### ۱. نصب `paqet-ir`

#### روش اول — نصب باینری آماده از GitHub Releases (پیشنهادی)

روی سرور خارج (و روی سرور ایران در صورت دسترسی به گیت‌هاب) اجرا کنید:

```bash
curl -fsSL https://raw.githubusercontent.com/lackofleak/paqet-ir/main/scripts/install.sh -o install.sh
chmod +x install.sh
sudo ./install.sh --from-release lackofleak/paqet-ir --version v1.2.0
```

اسکریپت نصب، باینری `paqet-ir-linux-<arch>` را دانلود و صحت `SHA-256` آن را بررسی می‌کند، `libpcap` را نصب کرده، پوشهٔ `/etc/paqet-ir` را با مجوز `0700` می‌سازد و قالب سرویس `paqet-ir@.service` را در `systemd` ثبت می‌کند.

#### روش دوم — نصب آفلاین (مناسب برای سرورهای ایران با اختلال دسترسی به گیت‌هاب)

فایل‌های `paqet-ir-linux-amd64`، `paqet-ir-linux-amd64.sha256` و `scripts/install.sh` را روی سرور خارج یا سیستم خود دانلود کرده، با `scp` به سرور ایران منتقل کنید و آفلاین نصب نمایید:

```bash
# روی سرور ایران:
cd /tmp
sha256sum -c paqet-ir-linux-amd64.sha256
sudo bash /tmp/install.sh --binary /tmp/paqet-ir-linux-amd64
rm -f /tmp/paqet-ir-linux-amd64 /tmp/paqet-ir-linux-amd64.sha256 /tmp/install.sh
```

#### روش سوم — بیلد از سورس

نیازمند Go نسخهٔ `>= 1.27`، `gcc`، `pkg-config` و `libpcap-dev` (یا Docker برای بیلد سازگار با Ubuntu 24.04/26.04):

```bash
# بیلد محلی (خروجی در پوشه dist/ به همراه فایل sha256):
make build-local

# یا بیلد تکرارپذیر درون کانتینر Ubuntu 24.04:
make release

# یا بیلد و نصب مستقیم روی سرور مقصد:
sudo ./scripts/install.sh
```

---

### ۲. ساخت کلید مشترک ۳۲ بایتی (PSK)

اگر قصد تنظیم دستی فایل YAML را دارید (در ویزارد `paqet-ir init` این کلید به‌طور خودکار تولید می‌شود):

```bash
openssl rand -hex 32
```

همین رشتهٔ ۶۴ کاراکتری Hex (یا ۳۲ بایت Base64) باید دقیقاً به‌طور یکسان در هر دو سرور ایران و خارج قرار گیرد.

---

### ۳. آماده‌سازی گواهی TLS روی سرور خارج (برای حالت `tls13_real` و `auto`)

`paqet-ir` با **هر گواهی PEM معتبری** که دامین آن با `stealth.sni` مطابقت داشته باشد کار می‌کند و به لطف `CertReloader` پس از تمدید گواهی **بدون نیاز به ری‌استارت** آن را به‌صورت خودکار بارگذاری مجدد می‌کند:

| ابزار صدور گواهی | مسیر معمول `cert_file` | مسیر معمول `key_file` |
|---|---|---|
| **Certbot (Let's Encrypt)** | `/etc/letsencrypt/live/tunnel.example.com/fullchain.pem` | `/etc/letsencrypt/live/tunnel.example.com/privkey.pem` |
| **Caddy** | `/var/lib/caddy/.local/share/caddy/certificates/.../tunnel.example.com.crt` | `/var/lib/caddy/.local/share/caddy/certificates/.../tunnel.example.com.key` |
| **`acme.sh`** | `/root/.acme.sh/tunnel.example.com_ecc/fullchain.cer` | `/root/.acme.sh/tunnel.example.com_ecc/tunnel.example.com.key` |
| **Nginx یا گواهی دلخواه** | `/etc/ssl/certs/tunnel.example.com.pem` | `/etc/ssl/private/tunnel.example.com.key` |

*(سرویس `systemd` دارای تنظیم `ProtectHome=read-only` است؛ بنابراین خواندن گواهی‌ها از `/root` یا `/etc/letsencrypt` بدون ریسک امنیتی انجام می‌شود.)*

---

### ۴. پیکربندی سرور خارج (`kharej`) و سرور ایران (`iran`)

> **سریع‌ترین روش — ویزارد تعاملی:** ابتدا روی سرور **خارج** دستور `sudo paqet-ir init` را اجرا کنید. ویزارد به‌صورت خودکار کارت شبکه، گیت‌وی، MTU و پورت‌های اشغال را تشخیص می‌دهد، فایل `/etc/paqet-ir/<slug>.yaml` را با مجوز `0600` ذخیره می‌کند و یک توکن جفت‌سازی **`paqet-ir://...`** چاپ می‌کند. سپس روی سرور **ایران** دستور `sudo paqet-ir init` را بزنید و همان توکن را جای‌گذاری کنید.

در صورت تمایل به پیکربندی دستی، می‌توانید از نمونه‌های زیر استفاده کنید (فایل‌های کامل با توضیحات خط‌به‌خط در [`examples/kharej.example.yaml`](examples/kharej.example.yaml) و [`examples/iran.example.yaml`](examples/iran.example.yaml) موجود است):

#### کانفیگ سرور خارج (`/etc/paqet-ir/edge-eu.yaml`)

```yaml
role: "kharej"
instance: "edge-eu"

network:
  interface: "auto"
  mode: "dual"
  prefer_ipv6: true
  peer_ipv4: "203.0.113.10"      # IPv4 عمومی ثابت سرور ایران
  peer_ipv6: "2001:db8:1::10"    # IPv6 عمومی ثابت سرور ایران
  tunnel_port: 9443

stealth:
  mode: "auto"                   # پذیرش هم‌زمان tls13_real و stateless_psk روی پورت 9443
  sni: "tunnel.example.com"
  psk: "PLACEHOLDER_GENERATE_WITH_OPENSSL"
  cert_file: "/etc/letsencrypt/live/tunnel.example.com/fullchain.pem"
  key_file: "/etc/letsencrypt/live/tunnel.example.com/privkey.pem"
  fallback_addr: "127.0.0.1:8443" # اختیاری: سرور دکوی HTTPS محلی (Nginx / Caddy)
  rst_canary: true

transport:
  profile: "balanced"

allowed_targets:
  - "127.0.0.1:28001"            # پورت(های) مجاز لوپ‌بک بک‌اند در سرور خارج

status:
  enabled: true
  listen: "127.0.0.1:19101"
```

#### کانفیگ سرور ایران (`/etc/paqet-ir/edge-eu.yaml`)

```yaml
role: "iran"
instance: "edge-eu"

network:
  interface: "auto"
  mode: "dual"
  prefer_ipv6: true
  peer_ipv4: "198.51.100.20"     # IPv4 عمومی ثابت سرور خارج
  peer_ipv6: "2001:db8:2::20"    # IPv6 عمومی ثابت سرور خارج
  tunnel_port: 9443

stealth:
  mode: "auto"                   # تلاش با tls13_real و بازگشت خودکار به stateless_psk
  sni: "tunnel.example.com"
  utls_fingerprint: "chrome"
  psk: "PLACEHOLDER_GENERATE_WITH_OPENSSL"
  rst_canary: true

transport:
  profile: "balanced"

forwards:
  - name: "backend-tcp"
    protocol: "tcp"
    listen: "127.0.0.1:18001"    # سرویس محلی ایران به این پورت متصل می‌شود
    target: "127.0.0.1:28001"    # به این پورت لوپ‌بک روی سرور خارج می‌رسد

status:
  enabled: true
  listen: "127.0.0.1:19101"
```

محدود کردن دسترسی فایل کانفیگ روی هر دو سرور:

```bash
sudo chmod 0600 /etc/paqet-ir/edge-eu.yaml
```

---

### ۵. اعمال فایروال، اجرا با `systemd` و بررسی سلامت

سرویس `paqet-ir@.service` به‌صورت خودکار قبل از اجرا `paqet-ir fw apply` و هنگام توقف `paqet-ir fw remove` را فراخوانی می‌کند. برای اطمینان کامل پیش از راه‌اندازی:

```bash
# ۱. بررسی کامل پیش‌نیازها (مجوزها، libpcap، مسیرها، MTU، گواهی و پورت‌ها):
sudo paqet-ir doctor -c /etc/paqet-ir/edge-eu.yaml

# ۲. (اختیاری) مشاهده یا اعمال دستی قوانین ایزوله nftables:
sudo paqet-ir fw show -c /etc/paqet-ir/edge-eu.yaml
sudo paqet-ir fw apply -c /etc/paqet-ir/edge-eu.yaml

# ۳. فعال‌سازی و اجرای سرویس روی هر دو سرور خارج و ایران:
sudo systemctl enable --now paqet-ir@edge-eu.service

# ۴. بررسی وضعیت زنده و اطمینان از صفر بودن RST_LEAKS:
sudo paqet-ir list
sudo paqet-ir status edge-eu
```

برای مدیریت روزمره می‌توانید محیط تعاملی TUI یا دستورات مستقیم CLI را اجرا کنید:

```bash
sudo paqet-ir manage                          # محیط تعاملی تمام‌صفحه Bubble Tea
sudo paqet-ir status edge-eu --watch          # پایش لحظه‌ای (پشتیبانی از خروجی --json)
sudo paqet-ir doctor -c /etc/paqet-ir/edge-eu.yaml --live   # تست زنده دست‌دهی و نگهبان RST
sudo paqet-ir profile edge-eu eco             # تغییر اتمیک پروفایل KCP همراه با بررسی /healthz
sudo paqet-ir family edge-eu dual-v4          # تغییر اولویت IPv4/IPv6 (dual-v6|dual-v4|ipv6|ipv4)
sudo paqet-ir mode edge-eu auto               # تغییر حالت پنهان‌سازی (tls13_real|stateless_psk|auto)
sudo paqet-ir token edge-eu                   # نمایش مجدد توکن جفت‌سازی paqet-ir:// در سرور خارج
sudo paqet-ir logs edge-eu -f                 # مشاهده زنده لاگ‌های journald
```

---

### ۶. اتصال هر نوع بک‌اند (فوروارد لوپ‌بک مستقل از پروتکل)

`paqet-ir` یک لولهٔ رمزنگاری‌شدهٔ خالص میان `127.0.0.1:18001` در ایران و `127.0.0.1:28001` در خارج است و به هیچ پنل یا هستهٔ خاصی وابسته نیست. از آنجا که ترافیک بین دو سرور تماماً با `ChaCha20-Poly1305` رمزنگاری می‌شود و ارتباط محلی از لوپ‌بک خارج نمی‌شود، فعال کردن TLS یا Reality درون خود تونل بین دو سرور فقط باعث رمزنگاری مضاعف و افت سرعت می‌شود و نیازی به آن نیست.

<details>
<summary><strong>نمونه اتصال برای Xray / V2Ray / 3x-ui / Marzban</strong></summary>

**ورودی (Inbound) روی سرور خارج** (فقط روی `127.0.0.1:28001`):

```json
{
  "tag": "paqet-in",
  "listen": "127.0.0.1",
  "port": 28001,
  "protocol": "vless",
  "settings": {
    "clients": [{ "id": "11111111-2222-3333-4444-555555555555" }],
    "decryption": "none"
  },
  "streamSettings": { "network": "tcp", "security": "none" }
}
```

**خروجی (Outbound) روی سرور ایران** (متصل به `127.0.0.1:18001`):

```json
{
  "tag": "paqet-out",
  "protocol": "vless",
  "settings": {
    "vnext": [{
      "address": "127.0.0.1",
      "port": 18001,
      "users": [{ "id": "11111111-2222-3333-4444-555555555555", "encryption": "none" }]
    }]
  },
  "streamSettings": { "network": "tcp", "security": "none" }
}
```

</details>

<details>
<summary><strong>نمونه اتصال برای sing-box</strong></summary>

**ورودی روی سرور خارج:**

```json
{
  "type": "vless",
  "tag": "paqet-in",
  "listen": "127.0.0.1",
  "listen_port": 28001,
  "users": [{ "uuid": "11111111-2222-3333-4444-555555555555" }]
}
```

**خروجی روی سرور ایران:**

```json
{
  "type": "vless",
  "tag": "paqet-out",
  "server": "127.0.0.1",
  "server_port": 18001,
  "uuid": "11111111-2222-3333-4444-555555555555"
}
```

</details>

<details>
<summary><strong>اتصال SSH، Hysteria، WireGuard یا هر سرویس TCP / UDP دیگر</strong></summary>

- **سرویس‌های TCP (مانند SSH):** کافی است `target` را به `127.0.0.1:22` اشاره دهید (و آن را در `allowed_targets` سرور خارج مجاز کنید) و از سرور ایران با `ssh -p 18001 user@127.0.0.1` متصل شوید.
- **سرویس‌های UDP (مانند Hysteria / WireGuard / گیمینگ):** یک ورودی فوروارد با `protocol: "udp"` اضافه کنید (`127.0.0.1:18002` → `127.0.0.1:28002`) تا دیتاگرم‌های UDP به‌صورت مطمئن روی KCP ARQ/FEC منتقل شوند.

</details>

---

## مقایسهٔ حالت‌های پنهان‌سازی و پروفایل‌های انتقال

### حالت‌های پنهان‌سازی (`stealth.mode`)

| حالت | مکانیزم شروع اتصال | تبادل کلید و رمزنگاری | واکنش به اسکن فعال (Active Probe) | زمان مناسب استفاده |
|---|---|---|---|---|
| **`tls13_real`** | Shadow TCP کامل + دست‌دهی واقعی `uTLS` TLS 1.3 | کلیدهای `ExportKeyingMaterial` ← `ChaCha20-Poly1305` | هدایت شفاف به دکوی HTTPS محلی (`fallback_addr`) | شرایط عادی فیلترینگ که TLS 1.3 بدون اختلال عبور می‌کند |
| **`stateless_psk`** | بدون `SYN` و بدون `ClientHello` در قاب TLS AppData | **X25519 PFS** موقت + `PSK` با `HKDF-SHA256` ← `ChaCha20-Poly1305` | بررسی زمان‌ثابت MAC و **دراپ بی‌صدا** (صفر بایت پاسخ) | شرایط بحرانی و مسدودسازی `SYN` یا `ClientHello` / SNI |
| **`auto`** *(پیشنهادی)* | شروع با `tls13_real` و بازگشت خودکار به `stateless_psk` | مطابق حالت فعال (دارای PFS در هر دو حالت) | هدایت دکوی برای پروب TLS و دراپ بی‌صدا برای نویز | محیط عملیاتی برای حداکثر پایداری بدون دخالت دستی |

### پروفایل‌های انتقال KCP (`transport.profile`)

> **نکتهٔ مهم:** هنگام استفاده از پروفایل‌های دارای FEC (`gaming` یا `rescue`)، نام پروفایل در **هر دو سرور** ایران و خارج باید یکسان باشد تا تعداد شاردهای Reed-Solomon با هم تطابق داشته باشد.

| پروفایل | پارامترها (`internal/irconfig`) | خطایاب FEC | بافر `smux` / Stream | کاربرد پیشنهادی |
|---|---|---|---|---|
| **`eco`** | `nc=1, nodelay=0, int=35ms, wnd=256` | خاموش (`0/0`) | `2 MiB` / `512 KiB` | سرورهای ایران با ترافیک محدود؛ جلوگیری از تورم مصرف در مسیرهای دارای ۳ تا ۵٪ پکت‌لاس |
| **`balanced`** *(پیش‌فرض)* | `nc=1, nodelay=1, int=20ms, wnd=1024` | خاموش (`0/0`) | `4 MiB` / `1 MiB` | بهترین گزینهٔ روزمره و چندکاربره با سربار کم (~1.47× در لینک سالم) |
| **`throughput`** | `nc=1, nodelay=1, int=15ms, wnd=2048, acknd=true` | خاموش (`0/0`) | `8 MiB` / `2 MiB` | حداکثر سرعت تک‌تونل در مسیرهای طولانی (High-BDP) و ترافیک نامحدود |
| **`gaming`** | `nc=1, nodelay=1, int=10ms, wnd=512, acknd=true` | **4 : 1** | `4 MiB` / `2 MiB` | کمترین نوسان پینگ (Jitter) برای بازی، تماس صوتی و فوروارد UDP |
| **`rescue`** | `nc=1, nodelay=1, int=15ms, wnd=512, acknd=true` | **10 : 3** | `4 MiB` / `2 MiB` | پکت‌لاس شدید (`>5%`) یا محدودسازی تهاجمی سرعت از سوی دیتاسنتر/ISP |
| **`custom`** | پایهٔ `balanced` + مقادیر دلخواه در `transport.kcp` | قابل تنظیم | قابل تنظیم | تنظیمات تخصصی برای مسیرهای خاص |

برای مشاهدهٔ نتایج بنچمارک واقعی روی مسیرهای ایران ↔ اروپا و ایران ↔ آمریکا، فایل [`docs/BENCHMARK_REPORT.md`](docs/BENCHMARK_REPORT.md) را ببینید.

---

## عیب‌یابی و حذف تمیز

### مشکلات رایج و راه‌حل

۱. **فعال‌شدن نگهبان نشت RST (توقف سرویس / خطای `503` در `/healthz`):**
   - **علت:** ابزار دیگری مثل `ufw`، `firewalld` یا اجرای دستی `nft flush ruleset` جدول ایزولهٔ `paqet-ir` را پاک یا دور زده و باعث شده کرنل لینوکس بستهٔ `RST` روی پورت تونل بفرستد.
   - **راه‌حل:** وجود جدول را با `sudo nft list table inet paqet_ir_<instance>` بررسی کنید، با `sudo paqet-ir fw apply -c /etc/paqet-ir/<instance>.yaml` قوانین را بازگردانی کرده و سرویس را ری‌استارت کنید.

۲. **انقضای IPv6 پویا یا اختلال MTU نجومی RA:**
   - **علت:** برخی ارائه‌دهندگان VPS آدرس IPv6 موقت SLAAC تخصیص می‌دهند یا از طریق RA مقدار MTU را `8900` روی لینک `1500` بایتی تبلیغ می‌کنند.
   - **راه‌حل:** از IPv6 عمومی **ثابت** استفاده کنید (یا در صورت ناپایداری، `network.mode: "ipv4"` را انتخاب نمایید) و مقدار `network.mtu_ipv6: 1200` را تغییر ندهید. دستور `sudo paqet-ir doctor -c /etc/paqet-ir/<instance>.yaml` این مورد را دقیق گزارش می‌دهد.

۳. **عدم اتصال پشت NAT / CGNAT یا SYN-Proxy:**
   - **علت:** `paqet-ir` نیازمند دسترسی مستقیم لایهٔ ۳ بین دو IP عمومی ثابت است و با NAT یا SYN-Proxy اپراتورهای خانگی/موبایل سازگار نیست.
   - **راه‌حل:** صرفاً بین دو سرور با IP عمومی ثابت اجرا شود. اگر در مسیر بین دو سرور عمومی بسته‌های `SYN`/`ClientHello` مسدود می‌شوند، هر دو سمت را روی `stealth.mode: "auto"` یا `"stateless_psk"` قرار دهید.

۴. **برقراری دست‌دهی بدون عبور دیتا (عدم تطابق FEC):**
   - **علت:** یک سرور روی پروفایل دارای FEC (`gaming` یا `rescue`) و سرور مقابل روی پروفایل بدون FEC است.
   - **راه‌حل:** پروفایل هر دو سرور را با `sudo paqet-ir profile <instance> <profile>` یکسان کنید.

### حذف تمیز نمونه و پاک‌سازی کامل

```bash
# ۱. حذف یک نمونه (توقف و غیرفعال‌سازی سرویس، پاک‌کردن جدول nftables و حذف YAML):
sudo paqet-ir remove edge-eu

# ۲. اطمینان از باقی نماندن هیچ جدول paqet_ir_* در nftables:
sudo nft list tables | grep paqet_ir || echo "Clean"

# ۳. حذف کامل باینری و فایل سرویس پس از حذف تمام نمونه‌ها:
sudo rm -f /usr/local/bin/paqet-ir /etc/systemd/system/paqet-ir@.service
sudo systemctl daemon-reload
sudo rm -rf /etc/paqet-ir /var/lib/paqet-ir
```

---

## امنیت، سلب مسئولیت و مجوز

- برای نحوهٔ گزارش مسئولانهٔ آسیب‌پذیری‌ها و نکات امنیتی (OPSEC)، فایل [`SECURITY.md`](SECURITY.md) را مطالعه کنید.
- **سلب مسئولیت:** این نرم‌افزار صرفاً برای مدیریت شبکه، حفظ حریم خصوصی، پژوهش و ایجاد ارتباط پایدار سرور به سرور ارائه شده است. مسئولیت استفادهٔ قانونی از آن بر عهدهٔ کاربر است.
- **مجوز انتشار:** منتشرشده تحت [مجوز MIT](LICENSE).
