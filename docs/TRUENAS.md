# TrueNAS entegrasyonu

Durum: TrueNAS SCALE 25.04.2.6 ile uçtan uca denendi (agent, Core, mobil: pool, disk, sıcaklık,
uyarı, olay).

## Yaklaşım

TrueNAS için **ayrı bir agent** vardır: `patrolon-agent-truenas`. TrueNAS'ın JSON-RPC 2.0
WebSocket API'sini **yalnız okur**, Core'a diğer agent'lar gibi eşleşir
(`patrolon-core pair --agent`) ve aynı mesajlarla (`hello`, `inventory.snapshot`,
`metrics.batch`, `heartbeat`) gönderir. Core TrueNAS'a bağlanmaz ve API anahtarını görmez.

## Bağlantı ve güvenlik

- Yalnız `wss://`. TrueNAS, düz HTTP üzerinden gönderilen kullanıcıya bağlı API anahtarını
  iptal eder. Agent `ws://` ve `http://` adreslerini hiç kabul etmemeli.
- Kendinden imzalı sertifika yaygın: sertifika parmak izi sabitleme (ilk bağlantıda gösterilir,
  kullanıcı onaylar). Doğrulamayı tümden kapatan bir seçenek olmaz.
- TrueNAS'ta bu iş için ayrı bir **yerel kullanıcı** (SMB, SSH ve sudo kapalı, shell `nologin`);
  *Credentials > Groups > Privileges* ile yalnız `POOL_READ`, `DISK_READ`, `REPORTING_READ`,
  `ALERT_LIST_READ`. Read-Only Admin kullanılmaz. API anahtarı `numara-metin` biçimindedir.
- Agent TrueNAS'ın **kendi** HTTPS portuna bağlanmalı. TLS'i sonlandırıp TrueNAS'a HTTP ile giden
  ters proxy üzerinden bağlanılırsa TrueNAS anahtarı iptal eder (Revoked).
- Giriş: `TRUENAS_USERNAME` varsa `auth.login_ex` (`API_KEY_PLAIN`), yoksa
  `auth.login_with_api_key` (TrueNAS kaldırmayı planlıyor).
- Agent'ta sabit bir yöntem izin listesi: aşağıdaki okuma yöntemleri dışında hiçbir çağrı yapılmaz.
- Anahtar yalnız agent'ın yapılandırmasındadır; Core'a gönderilmez, loglanmaz.

## Kullanılacak yöntemler 

| Yöntem | Rol | Kullanım | Sıklık |
|---|---|---|---|
| `system.info` | verilen rollerle yetkisiz (normal) | sürüm, ad, çalışma süresi | 5 dk |
| `pool.query` | `POOL_READ` | durum, sağlık, doluluk, scan (scrub/resilver), topoloji | 60 sn |
| `disk.query` | `DISK_READ` | disk adı, model, seri, boyut, pool | 5 dk |
| `disk.temperatures` | `REPORTING_READ` | sıcaklık (en sık 5 dk'da bir yenilenir) | 5 dk |
| `alert.list` | `ALERT_LIST_READ` | TrueNAS uyarıları | 60 sn |

`system.info` yetkisizse NAS sürüm, model ve çalışma süresi olmadan, `PATROLON_HOST_NAME` ya da
adresteki adla görünür.

## Sözleşme

Kaynak türleri `pool`, `drive`, `alert`, `system`; alanlar `patrolon-protocol`
(`domain`, `agentmsg`, `examples/truenas-*.json`) içindedir. Snapshot sınırı: 64 pool,
512 disk, 100 uyarı, 1 sistem. Listede olmayan kaynak silinir: API okunamazsa agent sistem
kaynağını `down` yapıp son bildiği kaynakları gönderir.

## Olaylar

| Koşul | Önem |
|---|---|
| Pool `healthy=false` veya durum `ONLINE` değil | kritik |
| Scan hatası > 0 | uyarı |
| Doluluk `PATROLON_POOL_THRESHOLD` (80) üstünde, 5 dk | uyarı |
| Disk sıcaklığı `PATROLON_DRIVE_TEMPERATURE_THRESHOLD` (55 °C) üstünde, 5 dk | uyarı |
| Sistem `down` (API okunamıyor), 5 dk | kritik |
| Agent sessiz | mevcut çevrimdışı olayı |

TrueNAS'ın kendi uyarıları yalnız listelenir; ayrıca olay açılmaz (çift bildirim olmasın).

## Mobil widget

Her TrueNAS widget'ı adında, başlığında ve widget ekleme listesinde **TrueNAS** etiketini ve kendi
ikonunu taşır (örnek: "TrueNAS · tank"). Ekleme listesinde ayrı bir TrueNAS grubu vardır; linux agent
widget'larıyla karışmaz.

Birden fazla widget türü vardır; her biri panele birden çok kez eklenebilir ve hangi pool'u,
diski ya da verileri göstereceği widget ayarında seçilir.

| Widget | Gösterir | Seçilebilenler |
|---|---|---|
| Pool | durum, doluluk halkası | pool; boş alan, son scrub, hata sayısı |
| Diskler | disk listesi | pool ya da tek tek diskler; model, boyut, sıcaklık |
| Sıcaklık | disk sıcaklıkları | diskler |
| Uyarılar | TrueNAS uyarıları | önem düzeyi |
| Özet | tüm pool'lar satır satır | pool'lar ve sütunlar |

- **Detay ekranı:** pool başlığı; kapasite (dolu, boş, toplam); scrub/resilver ilerlemesi ve hata sayısı;
  diskler (model, boyut, sıcaklık); TrueNAS uyarıları.

## Doğrulanmayanlar

- Vdev ve disk bazında okuma, yazma, checksum hata alanları.
- `scan` yalnız son taramayı gösterir; resilver sonrasında son scrub bilgisi kaybolabilir.
- 25.04.2.6 dışındaki sürümler.

## Kaynaklar

- https://api.truenas.com/v25.10/
- https://api.truenas.com/v26.0/rbac.html
- https://www.truenas.com/docs/scale/26/api/
