# Patrolon: Mimari

Son güncelleme: 2026-12-26 · Durum: onaylı kararlar işlendi. Uygulama kodu henüz yazılmadı; "başla" onayı bekleniyor.

Patrolon bir izleme platformudur, konteyner yönetim aracı değildir. Hiçbir bileşen start/stop/restart/deploy yapmaz.

## 1. Sistem diyagramı

```mermaid
flowchart LR
  subgraph Host["İzlenen host (N adet)"]
    D[Docker Engine] --- P[Salt okunur Docker proxy]
    P --> A[patrolon-agent-linux]
    OS["/proc, /sys"] --> A
  end
  S[Custom agent / script] -- HTTP ingest --> C
  A -- "WebSocket (agent başlatır)" --> C[patrolon-core]
  C --- DB[(PostgreSQL)]
  M[patrolon-mobile] -- "REST + WebSocket" --> C
  AD[patrolon-admin] -- "REST + WebSocket" --> C
  C -- "ntfy / webhook / Telegram" --> N[Kullanıcının kanalları]
  C -- "Native Push: imzalı + şifreli" --> R["patrolon-relay (yayıncı işletir)"] --> APNS[APNs / FCM] --> M
  M --- L[(Yerel SQLite)]
```

`patrolon-protocol` çalışan bir servis değil, Go bileşenlerinin ortak kütüphanesidir.

## 2. Sorumluluklar

| Bileşen | Yapar | Yapmaz |
|---|---|---|
| **Core** | API, cihaz ve agent eşleştirme, ingest, normalizasyon, incident, metrik saklama, HTTP/TCP kontrolleri, bildirim | Docker soketine dokunmaz |
| **Agent** | Host ve Docker metrikleri, Docker olayları, çevrimdışı tampon, yeniden bağlanma | Port dinlemez, komut çalıştırmaz |
| **Mobile** | İzleme ekranları, son durumu saklama, bildirim tercihleri, uygulama kilidi | Altyapıya doğrudan bağlanmaz, arka planda izleme yapmaz |
| **Admin** | Eşleştirme kodu ve QR, cihaz ve agent silme, anlık bağlantılar, bildirim kanalları, API anahtarları | İzleme dashboard'u değildir, veritabanına bağlanmaz |
| **Relay** | Davetli kayıt, imza ve kota doğrulama, şifreli bildirimi APNs/FCM'e iletme, bağlantı kaydı | İçerik ve token saklamaz, içeriği okuyamaz, Core veritabanına bağlanmaz |

## 3. Depolar

`patrolon/` yalnızca yerel bir çalışma klasörüdür. Altındaki her klasör bağımsız bir git deposudur.

```
patrolon/
├── go.work                 # yalnız yerel geliştirme, hiçbir depoda değil
├── patrolon-core/          src/{cmd,internal,migrations} · Makefile · docs/
├── patrolon-agent-linux/   src/{cmd/agent,internal}
├── patrolon-dockerproxy/   src/  (salt okunur Docker proxy)
├── patrolon-agent-truenas/ TrueNAS API'sini okuyan agent (bkz. docs/TRUENAS.md)
├── patrolon-protocol/      ortak Go tipleri + JSON şemaları (Apache-2.0)
├── patrolon-mobile/        src/
├── patrolon-admin/         src/ (React, TypeScript, Vite)
└── patrolon-relay/         src/{cmd,internal,migrations}
```

- Yeni agent türleri `patrolon-agent-<ad>` olarak ayrı depo olur (ör. `patrolon-agent-homeip`).
- Core, agent ve relay `patrolon-protocol`'ü sürümlü Go modülü olarak kullanır. Yerelde `go.work` bağlar.
- **Bedeli:** protokol değişikliği birden fazla depoda koordine edilir ve protocol için etiket basmak gerekir. Monorepo'ya göre kazanç bağımsız sürüm ve katkıdır.

### Adlar ve adresler

| Konu | Değer |
|---|---|
| GitHub organizasyonu | `github.com/patrolon` (depolar MVP'ye kadar private) |
| Lisans | AGPL-3.0-or-later + App Store için §7 ek izni; `patrolon-protocol` Apache-2.0 |
| Go modül yolları | `github.com/patrolon/patrolon-{core,agent-linux,dockerproxy,protocol,relay}` |
| Domain | `patrolon.dev` (Cloudflare) |
| Landing | `patrolon.dev`; `patrolon-docs` içinde (ana sayfa; kılavuz `/docs/`) |
| Relay | `relay.patrolon.dev`; şimdilik yalnız yayıncının kendi kullanımı (`registration = invite`) |
| Uygulama kimliği | `com.patrolon.app`, yayıncı: kişisel Apple hesabı |
| İletişim | `contact@patrolon.dev` (yönlendirme) |
| İmajlar | `ghcr.io/patrolon/…` |

## 4. Araçlar

| Araç | Sürüm / kullanım |
|---|---|
| Go | 1.27, dev modunda `air` |
| Node | 24.24.0 LTS, `fnm` ile; her JS deposunda `.node-version` |
| Bun | paket yöneticisi ve script çalıştırıcı; Metro Node ile çalışır |
| Mobil derleme | Xcode, Gradle; EAS ve Expo Go yok. Önce iOS (simülatör açık), Android sonra |
| Kalite | lefthook, golangci-lint, gofumpt, gitleaks, Biome |

## 5. Core (Go, modüler monolit)

| Paket (`src/internal/`) | Görev |
|---|---|
| `config`, `logging` (slog), `database` | Altyapı |
| `httpapi`, `wshub` | REST ve canlı yayın |
| `pairing`, `auth`, `audit` | Cihaz/agent eşleştirme, token, denetim izi |
| `ingest`, `normalize` | Agent ve custom kaynaklardan gelen veri |
| `incident` | Saf kural motoru ve yaşam döngüsü |
| `metrics` | Yazma, rollup, sorgu |
| `checks` | HTTP/TCP zamanlayıcı ve worker pool |
| `outbox`, `notify`, `push` | Güvenilir bildirim; Native Push (relay istemcisi), ntfy, webhook, Telegram |
| `admin`, `presence` | Yönetici işlemleri, anlık bağlantı durumu |
| `integration` | Entegrasyon arayüzü ve kayıt listesi |

Kurallar: arayüzü kullanan paket tanımlar; kanallar sınırlıdır; her goroutine `context` ile kapanır. Kuyruk dolunca metrik örneği atılır ve sayılır, olay ise ACK verilmeden bekletilir.

## 6. PostgreSQL veri modeli

| Tablo | Ana alanlar |
|---|---|
| `integrations` | tür (`nut`), ad, host, port, durum; kimlik bilgisi yok. Core 15 sn'de bir yalnız okur, UPS'ler `ups` kaynağıdır |
| `devices` | ad, platform, açık anahtar, rol, push_token, şifreli push anahtarı, tercihler, son görülme, iptal zamanı |
| `pairing_codes` | tür (device, agent), kod hash'i, son kullanma, deneme sayısı |
| `agents` | açık anahtar, tür, sürüm, son görülme |
| `hosts` | agent, etiketler, durum |
| `resources` | `kind` (container, disk, interface, check, custom), `external_id`, `attributes jsonb` |
| `events` | `id` (kaynak üretir, tekil), resource, tür, önem, zaman, payload |
| `incidents`, `incident_events` | `fingerprint`, durum, açılış, onay, kapanış; açık kayıtlarda kısmi tekil indeks |
| `metric_samples` | entity, zaman, `values jsonb`; güne göre bölümlü |
| `metric_rollups` | 1 dk ve 15 dk min/ort/maks |
| `checks`, `views` | HTTP/TCP tanımları, custom görünüm şeması |
| `api_keys` | custom ingest anahtarının hash'i, kapsam, son kullanım, iptal |
| `notification_channels` | tür, şifreli ayarlar, açık/kapalı |
| `outbox`, `notification_log`, `audit_log` | teslim, tekilleştirme, denetim |

Kullanıcı tablosu yoktur; yalnız yöneticinin parola özeti tek satır olarak tutulur (`admin_password`). Saklama: ham veri (10 sn) 24 saat, 1 dk'lık 7 gün, 15 dk'lık 30 gün. 10 host / 100 container için günde yaklaşık 1 milyon ham satır.

### Saklama şifrelemesi

Veritabanının tamamı değil, yalnız sırlar şifrelenir.

| Veri | Nasıl |
|---|---|
| Push anahtarları, Telegram token'ı, ntfy/webhook parolaları, entegrasyon kimlik bilgileri | AES-256-GCM |
| Eşleştirme kodları, API anahtarları | Yalnız hash |
| Açık anahtarlar, metrik, olay, incident, host adları | Düz |

Ana anahtar veritabanı dışında bir dosyadadır ve `pg_dump` yedeğinden ayrı saklanır. Kaybolursa şifreli alanlar açılamaz. Disk şifrelemesi (TrueNAS dataset) kullanıcıya bırakılır.

## 7. Olay ve incident yaşam döngüsü

```
kaynak → normalize → tekilleştir (event id) → [tek transaction: events + incident + outbox]
       → WebSocket yayını  |  outbox worker → açık bildirim kanalları
```

- Durumlar: `open → acknowledged → resolved`. Onaylamadan da kapanabilir.
- Açma: sıfır dışı `die`, `oom`, `unhealthy`, başarısız kontrol, eşik aşımı, agent çevrimdışı.
- Kurtarma: `start` + (varsa) `healthy`, ardışık başarılı kontrol, eşiğin altında geçen süre.
- Flapping için N/M eşiği ve bekleme süresi. Host çevrimdışıysa altındaki kaynaklar için ayrı bildirim gitmez.
- Elle durdurulan container varsayılan olarak incident açmaz.
- Outbox `FOR UPDATE SKIP LOCKED`, üstel geri çekilme, en az bir kez teslim.

## 8. Eşleştirme, kimlik ve uygulama kilidi

Hesap ve kullanıcı adı **yoktur**. Telefon ve agent için kimlik eşleştirilmiş cihazdır; parola yalnız admin sayfasında vardır.

1. Sunucuda `patrolon-core pair` çalıştırılır; terminale QR ve 8 karakterlik kod basılır. Kod tek kullanımlık, 5 dakika geçerli, 5 denemeyle sınırlıdır. Açılış loglarına yazılmaz.
2. Uygulama QR'ı okur (adresler + kod + push şifreleme anahtarı) ya da adres ve kod elle girilir.
3. Telefon Ed25519 anahtar çifti üretir, açık anahtarı kaydeder. Özel anahtar Keychain/Keystore'da kalır.
4. Sonraki istekler imzayla alınan 15 dakikalık erişim token'ıyla yapılır.

- Kod üretme, iptal ve silme işlemleri `patrolon-admin` veya CLI ile yapılır. Kullanılmamış kod "iptal et" ile hemen geçersiz olur.
- İptal edilen cihazın açık WebSocket'i kapatılır, push token'ı ve anahtarı silinir.
- Agent'lar aynı akışı kullanır (`patrolon-core pair --agent` veya admin).
- Custom ingest anahtarı admin veya `patrolon-core apikey create` ile üretilir.
- **Admin girişi:** ilk girişte `PATROLON_ADMIN_TOKEN` kullanılır ve parola belirlenir (12-128 karakter, argon2id). Parola varken token yalnız `PATROLON_ADMIN_RECOVERY=true` iken geçer. Sonuç 15 dakikalık erişim token'ıdır; çıkış, süre dolumu ve parola değişikliği o oturumun WebSocket'ini kapatır. Deneme sayısı adres başına ve toplamda sınırlıdır; daha önce giriş yapmış tarayıcı (imzalı HttpOnly çerez) kendi sınırını kullanır. Başarılı girişler `audit_log`'a yazılır. Düz HTTP'de parola ağda okunabilir.
- **Uygulama kilidi:** Face ID / Touch ID / parmak izi (`expo-local-authentication`), cihaz parolasına düşer. Ayarlardan açılır; kilit süresi seçilebilir (hemen, 1 dk, 5 dk). Ayar yerel veritabanında tutulur. Bu yalnızca ekran kilididir, sunucu kimliğinin yerine geçmez.

### Anlık bağlantılar

- Core açık WebSocket'leri bellekte tutar, ping ile ölü bağlantıyı düşürür; veritabanına yalnız "son görülme" yazılır.
- Admin; ad, platform veya host adı, sürüm, IP ve durumu görür.
- Telefonda bağlantı yokluğu sorun sayılmaz ("son görülme"); agent çevrimdışılığı incident açar.

## 9. Agent protokolü

- Taşıma: `wss://…/api/v1/agent/connect`, JSON zarf:

```json
{"v":1,"type":"events.batch","id":"…","seq":1842,"sentAt":"…","payload":{}}
```

- Mesajlar: `hello`, `welcome`, `inventory.snapshot`, `events.batch`, `metrics.batch`, `heartbeat`, `ack`, `config.update`, `error`.
- Kopmada: diskte sınırlı tampon (olaylar öncelikli), jitter'lı geri çekilme, bağlanınca tam envanter ve tampon.

## 10. REST API (`/api/v1`)

İstemcilerde REST yalnızca WebSocket'in yapamayacağı işler içindir. Aynı iş iki yoldan sunulmaz.

| Uç | Neden REST |
|---|---|
| `GET /info` | Bağlanmadan önce sürüm uyumluluğu |
| `POST /pairing` | Cihaz henüz kimliksiz |
| `POST /auth/challenge`, `/auth/token` | WebSocket açmak için token gerekir |
| `GET /auth/admin/status` | Girişten önce parola ve kurtarma durumu |
| `POST /auth/admin` | Yönetici parolası (ilk kurulum ve kurtarmada token) ile kısa ömürlü erişim token'ı |
| `PUT /auth/admin/password` | Parola belirleme ve değiştirme (admin erişim token'ı ile) |
| `GET /healthz`, `/readyz` | Docker healthcheck |
| `POST /ingest/events`, `/ingest/metrics`, `PUT /ingest/resources` | Script'ler `curl` ile yollar; mobil kullanmaz |

## 11. WebSocket (`GET /api/v1/stream`)

Mobilin ve admin'in kimlik sonrası tüm işleri buradan yürür.

- **İstek/yanıt:** `{"v":1,"id":"…","type":"incidents.list","payload":{}}`; yanıt aynı `id` ile döner, hata `error.code` taşır. İstemci zaman aşımı uygular.
- **İstekler:** `overview.get`, `hosts.list|get`, `resources.list|get`, `metrics.query`, `metrics.latest`, `availability.get`, `integrations.list`, `events.list`, `incidents.list|ack`, `devices.revoke` (cihaz yalnız kendi kimliğini), `push.register|unregister`, `preferences.get|set`, `checks.list|create|update|delete`.
- **Yayınlar:** `incident.opened|updated|resolved`, `host.status`, `resource.upserted|removed`, `event.created`, `metrics.sample`, `resync.required`.
- **Yalnız yönetici:** `integrations.create|remove`, `devices.list`, `devices.revoke` (başka cihaz), `agents.list|remove`, `pairing.create|cancel`, `channels.list|set|test`, `apikeys.create|list|revoke`, `presence.list`, `presence.changed`.
- Listeler cursor ile sayfalanır, mesaj boyutu sınırlıdır. Yayınlarda `seq` bulunur; boşlukta istemci listeyi yeniden ister.
- v1 içinde yalnızca ekleme yapılır; Core bir önceki minor sürümdeki istemcileri destekler.

## 12. Bildirimler

### Kanallar

| Kanal | Not |
|---|---|
| Native Push | Relay üzerinden; ilk aşamada yalnız yayıncının kurulumu, en son fazda gelir |
| ntfy | Kendi sunucusu veya `ntfy.sh`; `ntfy.sh` seçilirse içerik oraya açık gider |
| Webhook, Telegram | Kullanıcının kendi adresi veya botu |

Kanallar sunucu ayarıdır, admin'den girilir ve "test gönder" ile denenir; birden fazlası birlikte açılabilir. Her telefon yalnız hangi olayları almak istediğini seçer.

### Native Push

Uygulama mağazadan tek yayıncıyla dağıtılır; herkes geri kalan her şeyi kendi sunucusunda çalıştırır. **Tek istisna relay'dir:** APNs/FCM anahtarları yayıncıda kalır ve kullanıcılara dağıtılmaz.

```
Core outbox → şifrele → relay (HTTPS) → APNs/FCM → telefon çözer
```

- Relay yalnızca platform, push token, şifreli içerik, gönderen IP ve zamanı görür.

### Push şifrelemesi

- Algoritma **AES-256-GCM**; platform kütüphaneleri (CryptoKit, `javax.crypto`, Go `crypto/cipher`) kullanılır, kendi algoritmamız yazılmaz.
- Core her telefon için ayrı, rastgele 256 bit anahtar üretir. Anahtar eşleştirme QR'ı ile geçer; relay'e hiç gitmez.
- Kod elle girilirse anahtar ağdan geçer, bu yol şifreli bağlantı ister.
- Her mesajda yeni nonce; sürüm, anahtar numarası, `notification_id` ve zaman damgası bulunur.
- Telefonda Keychain/Keystore'da saklanır; bildirim eklentisi kilitli ekranda erişebilmelidir. Core'da diğer sırlar gibi şifreli tutulur.
- Cihaz iptalinde anahtar silinir. Testler: nonce tekrarı yok, anahtar loga yazılmıyor, bozuk veya tekrar gönderilen mesaj reddediliyor.

- iOS'ta çözme Notification Service Extension, Android'de FCM data mesajı ile yapılır; ikisi de native kod gerektirir.
- Relay içerik ve token saklamaz; bağlantı kaydı tutar (aşağıda). Sonucu (gitti, token geçersiz, hata) yanıtta döner.
- Token bazlı gönderim, topic yok, Expo push servisi yok.
- Core uygulamanın açık olup olmadığına bakmaz; her zaman push yollar ve WebSocket'e yazar. Ön plandaki uygulama banner'ı bastırır. `notification_id` tekilleştirir.
- Token'ları Core yönetir: eşleştirmede ve her açılışta kayıt, profil silinince kaldırma, APNs/FCM geçersiz derse otomatik silme.
- Relay adres randevusu yapmaz; değişen ev IP'si domain/DDNS veya VPN ile çözülür.

### Core ile relay el sıkışması (davetli kayıt)

1. Relay yöneticisi `patrolon-relay invite` ile tek kullanımlık, süreli bir davet kodu üretir.
2. Core Ed25519 anahtar çifti üretir; davet kodu ve açık anahtarla kayıt olur. Özel anahtar Core'dan çıkmaz.
3. Relay yalnızca açık anahtarı ve kurulum durumunu saklar; sızsa da taklit için kullanılamaz.
4. Her gönderim zaman damgası ve nonce ile imzalanır. Relay imzayı, durumu ve kotayı doğrular.
5. Yönetici kurulumu askıya alabilir veya iptal edebilir.

- **IP beyaz listesi zorunlu değildir;** statik IP istenmez. Kurulum bazında isteğe bağlı açılabilir.
- `registration = invite | open`. İlk aşamada `invite` (yalnız yayıncı ve davetliler); `open` modunda davet kodu istenmez, geri kalan akış aynıdır.
- Daveti olmayan kullanıcı ntfy, webhook veya Telegram kullanır.
- Geçici olarak relay'e IP beyaz listesi eklenebilir (birden fazla WAN adresi yazılabilir).

**Gönderim tutamacı** (`open` moduna geçmeden önce eklenir): telefon push token'ını relay'e bir kez verir, relay şifreleyip geri döner; Core token yerine bu kapalı zarfı saklar ve yollar.

### Relay iç yapısı

Ayrı servis (`patrolon-relay`), tek binary, kendi veritabanı.

| Parça | İçerik |
|---|---|
| API | `POST /v1/instances` (kayıt), `POST /v1/notifications` (gönderim), `/healthz` |
| CLI | `invite`, `instances list`, `instances suspend`, `instances revoke` |
| Veritabanı (SQLite) | `invites` (kod hash'i, son kullanma), `instances` (açık anahtar, durum, kota), `connection_logs` |
| Bellekte | hız sınırı sayaçları, kullanılmış nonce'lar |

- Core kaydı `patrolon-core relay register <davet-kodu>` ile yapılır.
- İmzalar kısa bir zaman penceresi içinde geçerlidir; tekrar gönderilen istek reddedilir.
- Outbox tekrarında aynı bildirim iki kez görünmesin diye APNs `apns-collapse-id` ve FCM `collapse_key`, `notification_id`'den türetilir.
- Gönderim senkrondur: relay APNs/FCM yanıtını bekler ve sonucu Core'a döner.
- Relay'de kuyruk yoktur; eşzamanlı gönderim sınırlıdır. Doluysa `429` döner, bildirim Core outbox'ında bekler.
- Trafik büyürse SQLite'tan PostgreSQL'e geçilir.

### Push modülü ve kuyruk

Push, Core içinde ayrı bir modüldür; kuyruk PostgreSQL `outbox` tablosudur. Kafka veya RabbitMQ **kullanılmaz**: bildirim hacmi düşüktür, outbox zaten kalıcılık ve tekrar deneme sağlar, ek servis ev sunucusuna yük olur. Birden fazla Core kopyası, ölçülmüş bir outbox gecikmesi veya relay'de APNs beklemesinin darboğaz olması halinde yeniden değerlendirilir.

### Relay bağlantı kaydı

| Tutulur | Tutulmaz |
|---|---|
| zaman, kaynak IP ve port | bildirim içeriği, şifreli hali dahil |
| `instance` kimliği, açık anahtar parmak izi | şifreleme anahtarı |
| token'ın HMAC özeti (anahtarı veritabanı dışında) | ham push token |
| olay türü (kayıt, gönderim, red), boyut, sonuç | host, container, kullanıcı adı |

- Kayıtlar yalnızca eklenir, hash zinciriyle bütünlüğü korunur, diskte şifrelidir, erişim kısıtlıdır.
- Bağlantı kaydı ayarlanabilir; ilk aşamada relay yalnız yayıncının kendi kurulumuna hizmet ettiği için kapalı veya kısa süreli tutulabilir, `open` öncesi açılır.
- Saklama süresi ayarlanabilir; süre dolunca otomatik silinir. Varsayılan 1 yıl **geçicidir**, yayından önce bilişim avukatıyla netleştirilir (5651, KVKK).
- Gizlilik politikasında açıkça yazılır. Bu tasarım tek başına yasal uyum garantisi değildir.

### Bildirim kayıtları

- Core `outbox` (bekleyen, deneme) ve `notification_log` (cihaz, olay, sonuç; 30 gün) tablolarını tutar. Uygulamadaki geçmiş `events` ve `incidents`'tan gelir.
- Relay, Core'un veritabanına **bağlanmaz**. HTTP isteği alır, APNs/FCM'e iletir, sonucu yanıtta döner; tekrar denemeyi Core'un outbox'ı yapar.
- Relay bağlantı kayıtlarını **kendi ayrı veritabanında** tutar.

## 13. Entegrasyonlar ve custom agent

- **Yerleşik:** Core içinde Go arayüzü. MVP: Docker, Linux, HTTP, TCP.
- **Harici:** dil bağımsız HTTP ingest API. Go plugin veya WASM yok.
- **Görünüm şeması:** kaynak `stat`, `gauge`, `chart`, `list`, `status` bloklarını tanımlar; mobil genel renderer ile çizer.
- **Örnek:** `patrolon-agent-homeip` public IP'yi ölçüp ingest ile yollar; değişince olay oluşur.

## 14. Dağıtım

Yayımlanan imajlar (`ghcr.io/patrolon/*`) ile kurulur; depoda compose dosyası tutulmaz, örnek `patrolon-core/docs/USAGE.md` içindedir: `core`, `postgres`, `agent`, `dockerproxy`, `admin`. Healthcheck, kalıcı volume, `.env`, advisory lock'lu migration. Uzak host için ayrı agent compose dosyası. Yedek: `pg_dump` + ayrı saklanan anahtar dosyası.

Relay ayrı dağıtılır. Evde çalıştırıp Cloudflare Tunnel ile yayınlamak ücretsizdir; Go servisi Cloudflare Workers ücretsiz planında doğrudan çalışmaz. Karar relay fazında verilir.

**Docker erişimi:** hazır socket proxy'ler konteyner dışa aktarma ve log okumaya izin verebildiği için kendi proxy'miz yalnızca ping, version, info, list, inspect, stats ve events uçlarını geçirir; inspect yanıtındaki `Env`, komut argümanları ve izin listesi dışındaki etiketler silinir.

## 15. Mobil

Expo development build (prebuild), TypeScript strict, Expo Router, Zustand, TanStack Query, Reanimated, Gesture Handler, SecureStore, expo-sqlite, victory-native (Skia).

```
patrolon-mobile/src/
├── routes/        # ince Expo Router dosyaları
├── views/         # Dashboard/index.tsx + bölümler
├── components/    # PascalCase, dosya başına tek default export
├── hooks/  stores/  utils/  config/
├── db/            # SQLite şeması, migration, sorgular
├── types/         # tüm tipler .d.ts
├── translations/  # en, tr
└── assets/
```

- Çoklu Core profili; her profilde öncelik sıralı birden fazla adres (LAN, VPN, public) ve otomatik geçiş.
- Koyu tema öncelikli, açık tema destekli.

### Çevrimdışı davranış

- **Dashboard'un son verisi her zaman yerelde tutulur** ve yaşı ne olursa olsun gösterilir: host ve servis özeti, açık incident'lar, son olaylar, özet metrikler, son güncelleme zamanı.
- **Detay sayfaları** için saklama garantisi yoktur. Kayıt yoksa ekran "bağlantı kurulamadı" durumunu gösterir.
- Bağlantı kurulamadığı her ekranda açıkça yazılır: "Core'a ulaşılamıyor · son güncelleme 14:32" ve yeniden dene.
- Durum renkleri griye döner, özet "Durum bilinmiyor" der. Grafiklerde boşluk doldurulmaz.
- Yazma işlemleri (onaylama vb.) kapalıdır, kuyruğa alınmaz.
- Sırlar veritabanında değil SecureStore'da. Core profili silinince verisi de silinir.

## 16. Güvenlik

Rate limit, istek boyutu sınırı, sıkı doğrulama, denetim kaydı.

**TLS:** Core sertifika üretmez. TLS kullanıcının reverse proxy'siyle (ör. Traefik) sağlanır; bu yalnız dokümanda anlatılır. Yerel adreslerde uygulama ve admin, uyarı onaylandıktan sonra düz HTTP ile bağlanır; bu durumda trafik ağdan okunabilir ve kod elle girilirse push anahtarı da açık geçer.

## 17. Test, CI/CD

Incident, dedup ve outbox için tablo testleri (`-race`), gerçek PostgreSQL ile entegrasyon, `patrolon-protocol` örnek mesajlarıyla sözleşme testi, sahte Docker API ile agent testi, sahte APNs/FCM ile relay testi (davet, imza, tekrar, kota, kayıt), mobilde ve admin'de Jest/Vitest + Testing Library. Her depoda kendi GitHub Actions'ı; `vX.Y.Z` etiketiyle amd64/arm64 imajlar GHCR'a.

### Commit kontrolleri (lefthook)

Her deponun kendi `lefthook.yml` dosyası vardır.

| Aşama | Go depoları | mobile ve admin |
|---|---|---|
| `pre-commit` (yalnız staged) | `gofumpt`, `golangci-lint`, `gitleaks` | Biome (`@mr.karakus/biome-config/react`), `gitleaks`, yapı kontrolü |
| `commit-msg` | Conventional Commits | Conventional Commits |
| `pre-push` | `go build`, `go test -race` | `tsc --noEmit`, `jest` / `vitest` |

- Go'da tip kontrolü derlemedir; `go vet` `golangci-lint` içinde çalışır.
- Yapı kontrolü küçük bir script'tir: `components/` altında dosya başına yalnız bir default export, tip tanımları yalnız `types/*.d.ts` içinde.
- CI aynı komutları tekrar çalıştırır; hook atlansa da hata yakalanır.

### Hash ve imza algoritmaları

| Kullanım | Algoritma |
|---|---|
| Relay kaydında push token özeti | HMAC-SHA-256 (anahtar veritabanı dışında) |
| Davet ve eşleştirme kodu | HMAC-SHA-256 (sunucu sırrıyla), kısa ömür ve deneme sınırı |
| API anahtarı gibi uzun rastgele sırlar | SHA-256 |
| Bağlantı kaydı hash zinciri, sertifika parmak izi | SHA-256 |
| İmza | Ed25519 |

Admin parolası argon2id ile özetlenir (64 MiB, t=2, p=1; aynı anda en fazla 2 özetleme).

## 18. MVP yol haritası

| Faz | İçerik | Aynı anda çalışan worker | Bitti sayılır |
|---|---|---|---|
| 0 | İskeletler, `patrolon-protocol` sözleşmesi, air, lefthook, lisans | core, agent, mobile, admin | Depolar derleniyor, uygulama simülatörde açılıyor |
| 1 | Eşleştirme, bağlantı, envanter, olaylar | core, agent, admin | Gerçek host Core'da görünüyor |
| 2 | Incident, metrikler, HTTP/TCP kontrolü | core, agent | Container ölünce incident açılıp kapanıyor |
| 3 | Mobil: QR, dashboard, host, container, incident, yerel DB, kilit | mobile, core | Simülatörde canlı ve çevrimdışı veri |
| 4 | Outbox, ntfy, webhook, Telegram, admin ayarları | core, mobile, admin | Seçilen kanaldan bildirim |
| 5 | Custom ingest, görünüm şeması, paketleme, dokümanlar | core, mobile, admin | `docs/USAGE.md` örneğiyle `docker compose up -d` kurulumu |
| 6 | Relay ve Native Push | relay, core, mobile | Gerçek cihazda kapalı uygulamaya bildirim |
| 7 | Landing (`patrolon-docs`) | docs | `patrolon.dev` yayında |

### Alt agent düzeni

| Rol | Depo | Dil |
|---|---|---|
| Manager (ana oturum): sözleşme, dağıtım, birleştirme, doğrulama | `patrolon-protocol` | Go, JSON Schema |
| Core worker | `patrolon-core` | Go, SQL |
| Agent worker | `patrolon-agent-linux`, `patrolon-dockerproxy` | Go |
| Mobile worker | `patrolon-mobile` | TypeScript, React Native |
| Admin worker | `patrolon-admin` | TypeScript, React, Vite |
| Relay worker (en son) | `patrolon-relay` | Go; native eklenti Swift, Kotlin |
| Reviewer (yalnız okur) | hepsi | Go, TypeScript |

Her worker yalnız kendi deposuna yazar ve commit atmaz. Her faz sonunda reviewer çalışır, manager doğrular ve graphify güncellenir.

**TrueNAS:** `patrolon-agent-truenas` ve Core desteği vardır ([TRUENAS.md](TRUENAS.md)); TrueNAS SCALE 25.04.2.6 ile denendi.

**MVP dışı:** UniFi, Uptime Kuma, Podman, Kubernetes, roller, web izleme dashboard'u, OTA.

## 19. Riskler ve açık noktalar

- **App Store ek izni** metni yayından önce hukuken gözden geçirilmeli.
- **Relay tek ortak bağımlılıktır:** çökerse Native Push durur; barındırma ve kötüye kullanım sorumluluğu yayıncıdadır.
- **Core evle birlikte düşer:** elektrik veya internet kesilince bildirim gidemez.
- **Düz HTTP:** yerel ağdaki biri token ve verileri okuyabilir.
- **Telefon kaybı:** cihaz admin'den veya CLI'dan silinmeli; uygulama kilidi önerilir.
- Sonraya bırakılan: relay barındırma yöntemi, relay kayıt süresi ve yasal sınıflandırma (`open` öncesi avukat).

## 20. Uygulama sırasında netleşenler

- Core doğrudan `pgx` kullanır (sqlc ve `queries/` yok); custom görünüm şeması ayrı `views` tablosunda değil, `resources.view` sütunundadır. Compose PostgreSQL 17 kullanır ve portu dışarı açmaz.
- Varsayılan `docker compose up` yalnız Core ve PostgreSQL başlatır; admin ve yerel agent `--profile full` ile gelir.
- Core'un Ed25519 kimlik anahtarı eşleştirmede telefona sabitlenir ve her token alımında doğrulanır. Bu, düz HTTP'de gerçek Core'a canlı aktarım yapan bir aradaki sunucuyu engellemez; çözüm TLS'tir.
- Relay'de `RELAY_REGISTRATION=open`, gönderim tutamacı eklenene kadar reddedilir.
- Bildirim teslimi 24 saat boyunca yeniden denenir; her kanal ve telefon ayrı sırada işlenir.
- Custom kaynak `DELETE /api/v1/ingest/resources/{externalId}` ile silinir; API anahtarı başına 500 kaynak sınırı vardır.
- iOS push çözümü Notification Service Extension ile, Android'de `FirebaseMessagingService` ile yapılır. Şifreli alanın adı `ciphertext`.
- Açık: push içeriğinde sürüm ve anahtar numarası alanları sözleşmede yok; Core bildirim metinleri yalnız İngilizce; etkin olmayan profilde push token yenilemesi yapılmaz.
