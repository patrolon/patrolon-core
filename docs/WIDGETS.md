# Widget mimarisi

Durum: **tasarım, onay bekliyor.** Henüz kod yazılmadı.

## 1. Kapsam

Panel ekranı, kullanıcının elle seçip sıraladığı widget'lardan oluşur. İzleme salt okunurdur: hiçbir widget bir şeyi başlatmaz, durdurmaz ya da değiştirmez.

Bu tasarımda yok: InfluxDB kaynağı (ayrıca konuşulacak), ZFS havuz sağlığı ve disk sıcaklığı (sonraki faz), telefonun ana ekran widget'ları.

## 2. Teknoloji

| İş | Kullanılan | Not |
|---|---|---|
| Animasyon, sürükle-bırak | Reanimated 4 + Gesture Handler | Kurulu |
| Gauge, sparkline, grafik | Skia + victory-native | Kurulu; Reanimated değerleri Skia'ya doğrudan bağlanır |
| Yerleşimin saklanması | expo-sqlite | Kurulu |

Yeni native bağımlılık yoktur. Sürükle-bırak ızgarası kendi kodumuzdur.

## 3. Izgara ve boyutlar

İki sütunlu ızgara. Satır birimi 148 pt, aralık 12 pt.

| Boyut | Kapladığı | İçerik |
|---|---|---|
| `S` | 1×1 | Tek değer ya da tek durum |
| `M` | 2×1 | Değer + grafik ya da küçük liste |
| `L` | 2×2 | Büyük grafik ya da uzun liste |

Her tür yalnız anlamlı olduğu boyutları sunar. Yerleşim sıralı bir listedir; konumlar listeden hesaplanır (soldan sağa, boş yer bırakmadan). Bu yüzden x/y saklanmaz.

## 4. Widget kataloğu

| Tür | Gösterdiği | Boyut | Seçilen hedef | Kaynak |
|---|---|---|---|---|
| `summary` | Genel durum, sorun sayısı | M | — | Core |
| `host` | CPU, RAM, yük, çalışma süresi | M, L | Sunucu | Agent |
| `cpu` | CPU gauge + sparkline | S, M | Sunucu veya container | Agent |
| `memory` | RAM gauge; TrueNAS'ta uygulama / ZFS önbelleği / boş | S, M | Sunucu veya container | Agent |
| `disk` | Doluluk halkası, kullanılan / toplam | S, M | Disk | Agent |
| `network` | İndirme ve yükleme, iki çizgi | M, L | Arayüz | Agent |
| `container` | Çalışıyor mu, sağlık, süre | S | Container | Agent |
| `containerGroup` | Seçilen container'lar, renkli karolar | M, L | 2–24 container | Agent |
| `availability` | 24 saatlik sağlık sütunları, uptime % (24 saat, 7 gün) | M, L | İsteğe bağlı sunucu | Core |
| `incidents` | Açık incident'lar | M, L | İsteğe bağlı sunucu | Core |
| `events` | Son hareketler | M, L | İsteğe bağlı sunucu | Core |
| `check` | HTTP/TCP kontrolü, yanıt süresi | S, M | Kontrol | Core |
| `kuma` | Monitör durumu, yanıt süresi (WAN 1/2 dahil) | S, M, L | 1–12 monitör | Uptime Kuma |
| `ups` | Şebeke/pil, pil %, kalan süre, yük | S, M | UPS | NUT |
| `custom` | Script'in tanımladığı bloklar | S, M, L | Custom kaynak | Ingest |

## 5. Widget durumları

Her widget aynı altı durumu tek bir kabuktan (`WidgetCard`) alır; widget'lar yalnız "hazır" halini çizer.

| Durum | Görünüm |
|---|---|
| Yükleniyor | İskelet, hafif parıltı |
| Hazır | İçerik |
| Bayat (Core'a ulaşılamıyor) | Son değer gri, saat damgası; nabız ve canlı çizim durur |
| Entegrasyon yapılmamış | "Uptime Kuma entegrasyonu yapılmamış. Admin sayfasından bağlayabilirsin." |
| Entegrasyona ulaşılamıyor | "Kuma'ya ulaşılamıyor", son değer gri |
| Hedef silinmiş | "Bu container artık yok" + Değiştir / Kaldır |

"Bilinmiyor" asla yeşil gösterilmez. Renk tek başına anlam taşımaz; her durumun simgesi ve metni vardır.

## 6. Düzenleme

1. Bir widget'a uzun bas ya da "Düzenle": düzenleme modu açılır.
2. Sürükle: kart hafif yükselir (ölçek 1.04, gölge), diğerleri yaylanarak yer açar, bırakınca dokunsal geri bildirim. Kenara yaklaşınca liste kayar.
3. Sol üstteki "−" kaldırır (geri al seçeneğiyle). Sağ alttaki tutamaç desteklenen boyutlar arasında geçirir.
4. "+" alttan açılan sayfa: tür (gerçek veriyle önizleme) → hedef → boyut → Ekle.
5. "Bitti" kaydeder.

Erişilebilirlik: sürüklemeye alternatif olarak "Yukarı taşı / Aşağı taşı" eylemleri. "Hareketi azalt" açıkken yaylanma, ölçek ve nabız kapanır.

## 7. Görsel dil

- Kart: 20 pt köşe, tek yüzey rengi, ince kenarlık; koyu tema önceliklidir.
- Üstte küçük başlık + durum simgesi, ortada büyük sayı (tabular rakam), altta grafik kart kenarına kadar.
- Gauge: 270° yay, eşik aşılınca renk yumuşak geçer (normal → uyarı → kritik; eşikler Core'daki %90 ile aynı).
- Sparkline: gradyan dolgulu yumuşak çizgi, son noktada küçük işaret.
- Büyük grafik: parmakla gezince dikey imleç, değer ve saat (UI thread'de).
- UPS: dolan pil şekli; pildeyken kalan süre öne çıkar.
- Container grubu: her karo bir container; sorunlu olanlar öne sıralanmaz (yer değiştirmesin), yalnız rengi ve simgesi değişir.

### Sayı yerine gösterge

Oran olan her değer görsel gösterge ile verilir; sayı ikincildir.

| Değer | Gösterge |
|---|---|
| CPU, RAM, disk | 270° halka gauge (büyük) ya da dolan ilerleme çubuğu (liste ve küçük kart) |
| Yük (1/5/15 dk) | Çekirdek sayısına (`cpuCount`) oranlı üç çubuk; %100 üstü taşma rengiyle |
| Container grubu, sunucu/servis oranı | Dilimli halka |
| Ağ hızı | Çizgi grafik ve son değere göre ölçekli çubuk |
| Pil | Dolan pil şekli |

Panelin en üstünde genel sağlık halkası ve sunucu kaynaklarının büyük göstergeleri bulunur. Koyu tema önceliklidir; gösterge değişimleri yaylanarak canlanır.

## 8. Telefon yapısı

```text
src/
├── views/Dashboard/          # Izgara, düzenleme modu
├── views/WidgetPicker/       # Ekleme sayfası
├── components/widgets/       # WidgetCard, WidgetGrid, her tür için bir bileşen
├── components/charts/        # Gauge, Sparkline, AreaChart, Battery
├── stores/useDashboardStore.ts
├── config/widgets.ts         # Kayıt defteri
├── hooks/                    # useWidgetData, useLiveMetric, useGridDrag
├── utils/layout.ts           # Liste -> konum (saf, testli)
└── types/widgets.d.ts
```

Her bileşen dosyası tek default export verir.

```ts
type WidgetSize = "S" | "M" | "L";

interface Widget {
	id: string;
	type: WidgetType;
	size: WidgetSize;
	targets: string[]; // entity, check, monitör ya da UPS kimlikleri
	style?: "ring" | "bar"; // CPU, bellek ve yük göstergesi; yoksa "ring"
}

interface WidgetDefinition {
	sizes: WidgetSize[];
	targetKind: TargetKind | null;
	targetLimit: [min: number, max: number];
	needs: (widget: Widget) => DataNeed[]; // hangi veri gerekiyor
	component: React.ComponentType<WidgetProps>;
}
```
Sunucu listesi ve detay ekranları her zaman halka gösterge kullanır; `style` yalnız widget başına seçimdir.


Yeni widget eklemek: bir bileşen + kayıt defterine bir satır.

**Saklama:** SQLite'ta `dashboard_layout(profile_id, version, widgets_json, updated_at)`. Her Core profilinin kendi paneli vardır. Profil silinince silinir. İlk açılışta bugünkü panele denk gelen varsayılan yerleşim üretilir. Bilinmeyen tür (eski uygulama sürümü) atlanır, silinmez.

## 9. Veri akışı

Widget'lar kendi başına istek atmaz.

1. Her widget `needs` ile ihtiyacını bildirir.
2. Tek bir veri katmanı bunları birleştirir: aynı container'ı kullanan üç widget tek sorgu demektir.
3. İlk yükleme toplu istekle: `metrics.latest {entityIds}` ve grafikler için `metrics.query`.
4. Sonrası tek WebSocket üzerindeki `metrics.sample`, `resource.upserted`, `incident.*` yayınları.
5. Canlı sayısal değerler Reanimated shared value'ya yazılır; kart yeniden render edilmez.
6. Kopmada `resync.required` ile aynı ihtiyaç listesi yeniden çekilir.

## 10. Performans bütçesi

| Kural | Hedef |
|---|---|
| Sürükleme ve grafik gezinme | UI thread; 60 fps, destekleyen cihazda 120 fps |
| Canlı ölçüm geldiğinde | Kartta React render yok |
| Panel başına widget | En çok 30 |
| Sparkline / büyük grafik noktası | En çok 60 / 300 (seyreltilir) |
| Ekran dışı kart, arka plan | Nabız ve çizim durur |
| Panel açılışı (yerel veriden) | 300 ms altında içerik |

Ölçüm gerçek cihazda release derlemesiyle yapılır; simülatör sonucu ölçü sayılmaz.

## 11. Core tarafı

### Entegrasyonlar (yeni modül)

Admin sayfasında "Entegrasyonlar": adres, gerekiyorsa anahtar, "Bağlantıyı sına", kaydet. Sırlar AES-GCM ile şifreli, geri okunmaz.

| Entegrasyon | Nasıl okunur | Sıklık | Ürettiği |
|---|---|---|---|
| Uptime Kuma | `GET /metrics`, API anahtarıyla | 30 sn | `monitor` kaynakları, `responseMs` metriği |
| NUT | TCP 3493, `LIST UPS` / `LIST VAR` | 15 sn | `ups` kaynakları: `batteryPercent`, `runtimeSeconds`, `loadPercent`, durum |

İkisi de yalnız okur. Kuma'nın metrik ve etiket adları sürüme göre uygulama sırasında gerçek kurulumda doğrulanır; kararlı bir monitör kimliği yoksa ad kimlik olur (ad değişirse yeni monitör sayılır).

Incident kuralları: monitör düşünce kritik; UPS pile geçince uyarı, pil azalınca kritik, şebeke dönünce çözülür; entegrasyona 5 dakika ulaşılamazsa tek bir uyarı (monitörlerin her biri için değil).

### Sözleşme eklemeleri (yalnız ekleme)

- `ResourceKind`: `monitor`, `ups`.
- Metrikler: `responseMs`, `batteryPercent`, `runtimeSeconds`, `loadPercent`, `zfsArcBytes`.
- İstekler: `metrics.latest`; `integrations.list` (telefon yalnız tür ve durum görür); yönetici için `integrations.set|test|delete`.

### Diğer

- `integrations` tablosu (yeni migration).
- Agent: `/proc/spl/kstat/zfs/arcstats` okuyup ZFS önbelleğini ayrı bildirir.
- Admin: HTTP/TCP kontrol oluşturma ekranı (bugün eksik).

## 12. Fazlar

| Faz | İçerik | Bitiş ölçütü |
|---|---|---|
| W1 | Izgara, kayıt defteri, veri katmanı, `summary`, `host`, `cpu`, `memory`, `disk`, `network`, `container`, `containerGroup`, `incidents`, `events` | Bugünkü panel widget'larla aynı bilgiyi verir |
| W2 | Düzenleme modu, sürükle-bırak, ekleme sayfası, görsel cila | Simülatörde ekle/sil/sırala kalıcı |
| W3 | ZFS ARC, admin kontrol ekranı, `check`, `custom` | Kontrol admin'den oluşturulup widget'ta görünür |
| W4 | Uptime Kuma (core + admin + widget) | Gerçek Kuma'ya karşı denenir |
| W5 | NUT / UPS | Gerçek UPS'e karşı denenir |

W1–W2 birlikte teslim edilir.

## 13. Onay bekleyenler

1. Katalog ve boyutlar uygun mu?
2. Panel yerleşimi yalnız telefonda saklansın (telefon değişince yeniden kurulur). Uygun mu?
3. Olay ve incident geçmişine saklama süresi (öneri: 90 gün) eklensin mi?
4. W4 için Kuma adresi ve sürümü, W5 için UPS modeli ve bağlantı şekli.
