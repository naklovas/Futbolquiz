// ---------------------------------------------------------------------------
// İşlem yetkileri (sayfayı görme yetkisi AppSettings:CurrentSiteName ile ayrıca kontrol edilir). DokuPanel'de kod değişmeden her
// yetki için ayrı bir site kaydı açılır, kişi / AD grupları oraya eklenir; site adı Yetki:<Ad> ayarına yazılır.
// KURAL (kullanıcı: "yetki ayarı boşsa bağlanmasın, yetkisi olmasın"): Yetki:<Ad> BOŞSA O YETKİ KİMSEDE YOKTUR — başka yetkiye düşmez,
// liste (Etiket:Yazanlar, Eksik:TopluYetkililer) kullanılmaz. Tek takma ad: Yazma için eski Etiket:YazmaSiteAdi. Auth:Enabled=false (yerel) → hepsi açık.
// Aşağıdaki "(boşsa …)" notları ESKİ davranıştır, artık geçerli değil. Açılışta tanımsız yetkiler log'a yazılır.
//   Yazma    — etiketleme, etiket açıklaması, işlev haritası (AI sınıflandırma, ad değiştirme, taşıma), versiyon kaydet / sil,
//              ERT eksikleri (AI önerisi, onay / ret)                    (boşsa eski Etiket:YazmaSiteAdi, o da boşsa Etiket:Yazanlar)
//   Topoloji — küme topolojisi ve etiket bağımlılık çizimi (trafik sorgusu)                       (boşsa Yazma ile aynı)
//   Disari   — Excel (CSV) / SVG / PNG dışa aktarma                                             (boşsa Yazma ile aynı)
//   Toplu    — ERT eksiklerinde tüm boşları tahmin ettirme, 50'den çok sunucu      (boşsa Eksik:TopluYetkililer, varsayılan visikhan)
//   Tls      — TLS toplu sorgu sekmesi (Excel'den IP listesi, AppResponse)                         (boşsa Topoloji ile aynı)
//   Fiziksel — Fiziksel envanter sekmesi (nlyte kabin / host / VM; IP kartındaki konum satırı serbest)   (boşsa Topoloji ile aynı)
//   FizikselDeger — fiziksel cihaz değerlerini kaydetme (denetim kaydı) ve elle değer girme; Fiziksel de gerekir   (boşsa Yazma ile aynı)
//   Zafiyet  — Açıklık taraması sayfası: görme, tarama, kural / kayıt, tanı (/api/zafiyet*, /api/birim*); uygulama / birim tahmini ve onayı
//              ayrıca Yazma, Excel ayrıca Disari ister                                              (boşsa Topoloji ile aynı)
// SAYFA (görme) yetkileri — IP sorgula ve Uygulama sorgula dışındaki her alt sayfa (kullanıcı: "IP sorgulama ve Uygulama sorgulama dışındaki tüm
// alt sayfalarda yetkilendirme olmalı"). Sayfanın okuma uçları dahil (Program.cs SayfaYetkisi ara katmanı); yazma işleri ayrıca Yazma ister:
//   Erisim   — Erişim sorgula sekmesi (/api/erisim, /api/opinnate)                                 (boşsa Topoloji ile aynı)
//   Islev    — Topoloji sekmesi: işlev haritası, küme topolojisi, versiyonlar (/api/islev, /api/tenantlar) (boşsa Topoloji ile aynı)
//   Etiket   — Sunucu etiketleme sekmesi (/api/etiket/*; IP kartındaki "+ Etiket" yalnız Yazma ister)   (boşsa Topoloji ile aynı)
//   Eksik    — ERT eksikleri sayfası (/api/eksik; IP kartındaki AI önerisi kolonu serbest)          (boşsa Topoloji ile aynı)
//   Imza     — Servis imzası sayfası (/api/imza)                                                   (boşsa Topoloji ile aynı)
//   Segment  — Segment / etiket tarama sayfası (/api/segment)                                      (boşsa Topoloji ile aynı)
//   DisErisim — İnternetten erişilen servisler raporu (/api/diserisim; DisErisimServisi'nin tabloları) (boşsa Topoloji ile aynı)
//   Kripto   — Kripto envanteri sayfası (/api/kripto; Nessus sertifika / şifre / SSH sonuçları)      (boşsa Topoloji ile aynı)
//   Update   — Zafiyet vs Güncelleme (/api/update; KB ↔ CVE, Windows Update kurulum olayları) + Yama kontrol (/api/yama)  (açıklık taraması yetkisi olan da görür)
//   Dmz      — DMZ sayfası (/api/dmz; firewall zonuna göre DMZ, zon kararı ayrıca Yazma, tarama Topoloji)
//   Waf      — WAF raporu sayfası (/api/waf; WAF VIP'leri, havuz üyeleri)                         (dış erişim yetkisi olan da görür)
//   DisInceleme — Dış erişim inceleme sayfası (/api/diserisim/inceleme/{id}, olaylar; listesi rapor sayfasında da görünür)  (boşsa DisErisim ile aynı)
//   Dislama  — Dış erişim dışlamalar sayfası (/api/diserisim/dislama)                              (boşsa DisErisim ile aynı)
//   WebConfig — config taraması sayfası (/api/ucmdb/tara, segmentler, kurallar, dosyaturleri)       (boşsa Tls ile aynı)
// İŞLEM: DisErisimKarar — dış erişimde KARAR işlemleri: "sorun yok" ekle / kaldır, dışla / geri al, incelemeye taşı, inceleme notu / durumu
//              (kim ne yaptı işlem geçmişine yazılır; görmek için sayfa yetkisi ayrıca gerekir)    (boşsa DisErisim ile aynı)
// Auth ara katmanı /api isteklerinde gereken siteleri sorar (kullanıcı + site başına Auth:CacheMinutes önbellek; aynı ad tek sorgu),
// sonuç context.Items["Yetki"]. DokuPanel'e ulaşılamazsa o işlem kapalı. Auth kapalıysa (yerel) yalnız listeler geçerli.
// ---------------------------------------------------------------------------
static class Yetki
{
    public const string Yazma = "Yazma", Topoloji = "Topoloji", Disari = "Disari", Toplu = "Toplu", Tls = "Tls", Fiziksel = "Fiziksel", FizikselDeger = "FizikselDeger",
        Zafiyet = "Zafiyet", Erisim = "Erisim", Islev = "Islev", Etiket = "Etiket", Eksik = "Eksik", Imza = "Imza", Segment = "Segment", DisErisim = "DisErisim", Kripto = "Kripto",
        DisInceleme = "DisInceleme", Dislama = "Dislama", DisErisimKarar = "DisErisimKarar", WebConfig = "WebConfig", Waf = "Waf", Update = "Update", Dmz = "Dmz";
    public static readonly string[] Turler = [Yazma, Topoloji, Disari, Toplu, Tls, Fiziksel, FizikselDeger, Zafiyet, Erisim, Islev, Etiket, Eksik, Imza, Segment, DisErisim, Kripto,
        DisInceleme, Dislama, DisErisimKarar, WebConfig, Waf, Update, Dmz];

    // Yetkinin DokuPanel site adı; ayar boşsa null = yetki kimsede yok (başka yetkiye düşmez)
    public static string? Site(IConfiguration cfg, string tur)
    {
        string? s = cfg[$"Yetki:{tur}"];
        if (string.IsNullOrWhiteSpace(s) && tur == Yazma) s = cfg["Etiket:YazmaSiteAdi"];
        return string.IsNullOrWhiteSpace(s) ? null : s.Trim();
    }

    // Ayarı boş (kimsede olmayan) yetkiler — açılışta log'a yazılır
    public static List<string> Tanimsiz(IConfiguration cfg) => Turler.Where(t => Site(cfg, t) == null).ToList();

    public static bool Var(IConfiguration cfg, HttpContext ctx, string tur)
    {
        if (!cfg.GetValue("Auth:Enabled", true)) return true;          // yerel / kimliksiz çalışma
        if (tur is Toplu && !Var(cfg, ctx, Yazma)) return false;        // toplu tahmin yazma yetkisi de ister
        if (tur is FizikselDeger && !Var(cfg, ctx, Fiziksel)) return false;
        return Site(cfg, tur) is { } site && Doku(cfg, ctx, site);
    }

    // Sayfa yetkisi: istenen /api yolu hangi alt sayfaya ait (gerekenlerden BİRİ yeterli; birden çok sayfanın kullandığı uçlar). null = sayfa
    // yetkisi gerekmez (IP / Uygulama sorgula ve IP kartının kullandığı uçlar: /api/eksik/ip|durum|calistir, POST /api/etiket, /api/etiketler,
    // /api/fiziksel/ip, /api/tls …). Uçların kendi işlem yetkisi (Yazma, Topoloji, Toplu, Disari) ayrıca geçerli.
    public static (string[] Turler, string Ad)? SayfaYetkisi(PathString yol, string metot)
    {
        bool B(string p) => yol.StartsWithSegments(p);
        if (B("/api/zafiyet") || B("/api/birim") || B("/api/nessus/assetler")) return ([Zafiyet], "Açıklık taraması");
        if (B("/api/erisim") || B("/api/opinnate")) return ([Erisim], "Erişim sorgula");
        if (B("/api/islev") || B("/api/tenantlar")) return ([Islev], "Topoloji (işlev haritası)");
        if (B("/api/etiket/aciklama")) return ([Etiket, Islev], "Sunucu etiketleme");
        if (B("/api/etiket")) return yol.Value!.TrimEnd('/').Equals("/api/etiket", StringComparison.OrdinalIgnoreCase) && metot == "POST"
            ? null : ([Etiket], "Sunucu etiketleme");
        if (B("/api/eksik/ip") || B("/api/eksik/durum") || B("/api/eksik/calistir")) return null;
        if (B("/api/eksik/csv") || yol.Value!.TrimEnd('/').Equals("/api/eksik", StringComparison.OrdinalIgnoreCase)) return ([Eksik], "ERT eksikleri");
        if (B("/api/eksik")) return ([Eksik, Imza, Segment, Zafiyet], "ERT eksikleri");
        if (B("/api/imza")) return ([Imza], "Servis imzası");
        if (B("/api/segment/exeag")) return ([Segment, Etiket, Islev], "Segment / etiket tarama");
        if (B("/api/segment")) return ([Segment, Etiket], "Segment / etiket tarama");
        if (B("/api/tls/toplu")) return ([Tls], "TLS toplu sorgu");
        if (B("/api/diserisim/dislama")) return ([Dislama], "Dış erişim dışlamalar");
        // inceleme listesi ve "incelemeye taşı" rapor sayfasından da kullanılır; ayrıntı / olaylar yalnız inceleme sayfası
        if (B("/api/diserisim/inceleme")) return yol.Value!.TrimEnd('/').Equals("/api/diserisim/inceleme", StringComparison.OrdinalIgnoreCase)
            ? ([DisInceleme, DisErisim], "Dış erişim inceleme") : ([DisInceleme], "Dış erişim inceleme");
        // inceleme sayfasının kullandığı AI görüşme / risk / SM uçları; dışlamalar sayfasının önizlemesi (servis listesi)
        if (B("/api/diserisim/ai/sohbet") || B("/api/diserisim/sm") || (B("/api/diserisim/ai/risk") && metot == "GET"))
            return ([DisErisim, DisInceleme], "İnternetten erişilen servisler");
        if (yol.Value!.TrimEnd('/').Equals("/api/diserisim", StringComparison.OrdinalIgnoreCase)) return ([DisErisim, Dislama], "İnternetten erişilen servisler");
        if (B("/api/diserisim")) return ([DisErisim], "İnternetten erişilen servisler");
        if (B("/api/kripto")) return ([Kripto], "Kripto envanteri");
        if (B("/api/waf")) return ([Waf, DisErisim], "WAF raporu");
        if (B("/api/update")) return ([Update, Zafiyet], "Zafiyet vs Güncelleme");
        if (B("/api/yama")) return ([Update, Zafiyet], "Yama kontrol");
        if (B("/api/surumkontrol")) return ([Update, Zafiyet], "Sürüm kontrol");
        if (B("/api/guvenlik")) return ([Zafiyet], "Güvenlik ilanları");
        if (B("/api/dmz")) return ([Dmz], "DMZ");
        if (B("/api/ucmdb/tara") || B("/api/ucmdb/segmentler") || B("/api/ucmdb/kurallar") || B("/api/ucmdb/dosyaturleri")) return ([WebConfig], "config taraması");
        if (B("/api/ucmdb/belge") && !B("/api/ucmdb/belgeler")) return ([Tls, WebConfig], "UCMDB web.config");
        if (B("/api/ucmdb")) return ([Tls], "UCMDB web.config");
        if (B("/api/fiziksel") && !B("/api/fiziksel/ip")) return ([Fiziksel], "Fiziksel envanter");
        if (B("/api/envanter/yenile")) return ([Yazma], "Envanteri yeniden yükleme");
        return null;
    }

    // Arayüz için tüm yetkiler (/api/me)
    public static Dictionary<string, bool> Hepsi(IConfiguration cfg, HttpContext ctx) =>
        Turler.ToDictionary(t => t.ToLowerInvariant(), t => Var(cfg, ctx, t));

    public static IResult Red(HttpContext ctx, string ne) =>
        Results.Json(new { error = $"{ne} yetkiniz yok ({ctx.User?.Identity?.Name}). Yetki DokuPanel'den verilir." }, statusCode: 403);

    static bool Doku(IConfiguration cfg, HttpContext ctx, string site)
    {
        if (!cfg.GetValue("Auth:Enabled", true)) return true;
        return ctx.Items["Yetki"] is Dictionary<string, bool> d && d.TryGetValue(site, out bool ok) && ok;
    }

    // Ara katman: bu istek için gereken (yapılandırılmış) site adlarını DokuPanel'e sorar, önbellekler
    public static async Task YukleAsync(HttpContext ctx, IConfiguration cfg, Microsoft.Extensions.Caching.Memory.IMemoryCache cache, ILogger log)
    {
        var sites = Turler.Select(t => Site(cfg, t)).OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (sites.Count == 0) return;
        string user = ctx.User?.Identity?.Name ?? "?";
        var d = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
        foreach (var site in sites)
        {
            string key = $"yetki2:{user.ToLowerInvariant()}:{site.ToLowerInvariant()}";
            if (!Microsoft.Extensions.Caching.Memory.CacheExtensions.TryGetValue(cache, key, out bool ok))
            {
                var hataOnce = ctx.Items["AuthHata"];
                ok = await AppRel.AuthHelper.YetkiKontrol(ctx, cfg, site);
                if (!ok) log.LogInformation("İşlem yetkisi yok: {User} ({Site}) - {Hata}", user, site, ctx.Items["AuthHata"]);
                ctx.Items["AuthHata"] = hataOnce;
                Microsoft.Extensions.Caching.Memory.CacheExtensions.Set(cache, key, ok, TimeSpan.FromMinutes(cfg.GetValue("Auth:CacheMinutes", 5)));
            }
            d[site] = ok;
        }
        ctx.Items["Yetki"] = d;
    }
}
