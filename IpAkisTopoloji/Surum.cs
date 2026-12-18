using System.Globalization;
using System.Text.RegularExpressions;

// ---------------------------------------------------------------------------
// SÜRÜM KONTROL (wwwroot/surum.html). Kullanıcı: "java, php, node.js, nginx, .net … bunları bulacak, versiyonlarını ve sunucuları getirecek; MSY / ÇSY klasik
// bilgilerimiz; zafiyet sayfasında php yazınca karmaşık sonuçlar geliyor" (orada adında php geçen her Nessus plugin'i — zafiyetler, phpMyAdmin — geliyor).
// Kaynak 1 (Windows, ana): Splunk Windows eklentisinin kurulu program listesi (Surum:Index = windows, Surum:Sourcetype = Script:InstalledApps): kayıt defteri
//   Uninstall girdileri, her gün tüm sunuculardan; alanlar DisplayName, DisplayVersion, Publisher, InstallLocation (canlıda Splunk ayırıyor).
//   Düz ad araması gürültülü (canlı: "Java" → "Java Auto Updater", "Visual Studio Extensions for Windows Library for JavaScript"; ".NET" → Targeting Pack, SDK,
//   Templates, Multi-Targeting Pack, AppHost Pack) → ürün başına KESİN ad kuralı (Desen) + Haric; Splunk'a yalnız kaba ön süzgeç (Kelime) gider.
// Kaynak 2 (isteğe bağlı, Surum:Nessus): Nessus tespit / kurulum plugin'leri — adı ürünün NessusDesen'ine uyan, zafiyet olmayan ("<", Unsupported, Vulnerab…
//   içermeyen, Detection / Installed geçen) plugin'ler; sürüm plugin çıktısından (Path / Version satırları, NessusService.KurulumOku). Zip ile kurulan PHP / nginx ve
//   Linux sunucular bu kaynaktan gelir. Plugin numarası tahmin edilmez: Tenable'ın plugin özetinden adla seçilir.
// Sunucu bilgisi Zafiyet vs Güncelleme ile aynı (UpdateService.OrtakAsync): ad → IP (MSY / ÇSY önce, sonra ERT), OS (MSY / ÇSY), ERT uygulaması, segment, internete açık.
// Yalnız okur; DeltaFlow sunuculara bağlanmaz. Sonuç Surum:OnbellekDakika (60) önbellekte.
// ---------------------------------------------------------------------------
record SrmKurulum(string Urun, string Surum, string Ad, string? Yol, string Kaynak, DateTime? Son, string? Uretici);
record SrmSunucu(string Host, List<string> Ipler, string? Os, string? OsKaynak, string? IpKaynak, List<string> Uygulamalar, string? Segment, string? Domain,
    string? DisAcik, bool ErtteYok, List<SrmKurulum> Kurulumlar);
record SrmSurumSay(string Surum, int Sunucu);
record SrmUrunOzet(string Urun, int Sunucu, List<SrmSurumSay> Surumler);
record SrmRapor(DateTime Tarih, List<SrmUrunOzet> Urunler, List<SrmSunucu> Sunucular, List<string> Uyarilar, string Kaynak, List<string> Kurallar);

sealed class SurumService(IConfiguration cfg, IHttpClientFactory factory, NessusService nessus, UpdateService update, ILogger<SurumService> log)
{
    IConfigurationSection C => cfg.GetSection("Surum");

    // Ürün kuralı: Kelime = Splunk ön süzgeci (DisplayName="*kelime*"), Desen = DisplayName'in tamamına uyması gereken kesin kural, Haric = atılacaklar,
    // SurumAd = sürümü addan alan desen (s grubu; Java için j + u grupları → "8u251"), yoksa DisplayVersion. NessusDesen = Nessus plugin adı.
    sealed record Kural(string Urun, string[] Kelime, Regex? Desen, Regex? Haric, Regex? SurumAd, Regex? NessusDesen);

    static Regex? R(string? d) => string.IsNullOrWhiteSpace(d) ? null : new Regex(d, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(200));

    // Varsayılan kurallar: canlıdaki gerçek adlara göre (Splunk InstalledApps, 18.12.2026): "Java 8 Update 251 (64-bit)", "Java(TM) SE Development Kit 17.0.3.1 (64-bit)",
    // "Java SE Development Kit 8 Update 331 (64-bit)", "Microsoft .NET Runtime - 6.0.13 (x64)", "Microsoft ASP.NET Core 6.0.13 Shared Framework (x64)",
    // "Microsoft .NET Host - 8.0.8 (x86)" (runtime'ın parçası, ayrı sayılmaz). Surum:Urunler verilirse bunların yerine geçer.
    static readonly (string Urun, string Kelime, string Desen, string? Haric, string? SurumAd, string? Nessus)[] Varsayilan =
    [
        ("Java (JRE)", "Java", @"^Java(\(TM\))?\s*\d+\s+Update\s+\d+", @"Development Kit|Auto Updater|JavaScript|Console",
            @"^Java(?:\(TM\))?\s*(?<j>\d+)\s+Update\s+(?<u>\d+)", @"^(Oracle )?Java (Runtime Environment|JRE|SE)\b"),
        ("Java (JDK)", "Java", @"^Java(\(TM\))?\s*SE\s+Development\s+Kit\b", null,
            @"Development Kit\s+(?:(?<j>\d+)\s+Update\s+(?<u>\d+)|(?<s>\d[\d.]*))", @"^(Oracle )?Java (SE )?(Development Kit|JDK)\b"),
        ("Java (OpenJDK)", "Temurin|Corretto|Zulu|OpenJDK|Semeru|Liberica", @"^(Eclipse Temurin|Amazon Corretto|Azul Zulu|Zulu|Microsoft Build of OpenJDK|OpenJDK|AdoptOpenJDK|IBM Semeru|Liberica)\b",
            null, null, @"^(OpenJDK|Eclipse Temurin|Amazon Corretto|Azul Zulu)\b"),
        (".NET (Core / 5+) runtime", ".NET", @"^Microsoft (\.NET( Core)? Runtime|Windows Desktop Runtime) - \d", null, @" - (?<s>\d+\.\d+\.\d+)", @"^Microsoft \.NET (Core|\d)"),
        ("ASP.NET Core runtime", "ASP.NET Core|Windows Server Hosting", @"^Microsoft (ASP\.NET Core \d[\d.]* (Shared Framework|Runtime)|\.NET( Core)? \d[\d.]* - Windows Server Hosting)",
            @"Targeting|Module", @"(?<s>\d+\.\d+\.\d+)", @"^(Microsoft )?ASP\.NET Core\b"),
        (".NET Framework", ".NET Framework", @"^Microsoft \.NET Framework \d[\d.]*( \(\w+\))?$", null, @"Framework (?<s>\d[\d.]*)", @"^Microsoft \.NET Framework\b"),
        ("Node.js", "Node.js", @"^Node\.js\b", null, null, @"^Node\.js\b"),
        ("PHP", "PHP", @"^PHP\b", @"phpMyAdmin|Manager|Tools", null, @"^PHP\b"),
        ("nginx", "nginx", @"^nginx\b", null, null, @"^nginx\b"),
        ("Apache Tomcat", "Tomcat", @"^Apache Tomcat\b", null, null, @"^Apache Tomcat\b"),
        ("Apache HTTP Server", "Apache HTTP", @"^Apache HTTP Server\b", null, null, @"^Apache HTTP Server\b"),
        ("Python", "Python", @"^Python \d+\.\d+\.\d+ \((64|32)-bit\)$", null, @"^Python (?<s>\d+\.\d+\.\d+)", @"^Python\b"),
        ("OpenSSL", "OpenSSL", @"^OpenSSL\b", null, null, @"^OpenSSL\b"),
    ];

    List<Kural>? _kural; string? _kuralHata;
    List<Kural> Kurallar()
    {
        if (_kural != null) return _kural;
        var l = new List<Kural>();
        try
        {
            var ozel = C.GetSection("Urunler").GetChildren().ToList();
            if (ozel.Count > 0)
                foreach (var x in ozel)
                {
                    if (x["Urun"] is not { Length: > 0 } u || x["Desen"] is not { Length: > 0 } d) continue;
                    l.Add(new Kural(u, (x["Kelime"] ?? u).Split('|', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries), R(d), R(x["Haric"]), R(x["SurumAd"]), R(x["NessusDesen"])));
                }
            else
                foreach (var v in Varsayilan) l.Add(new Kural(v.Urun, v.Kelime.Split('|'), R(v.Desen), R(v.Haric), R(v.SurumAd), R(v.Nessus)));
        }
        catch (ArgumentException ex) { _kuralHata = "Surum:Urunler'de geçersiz desen: " + ex.Message; log.LogWarning("{H}", _kuralHata); l = Varsayilan.Select(v => new Kural(v.Urun, v.Kelime.Split('|'), R(v.Desen), R(v.Haric), R(v.SurumAd), R(v.Nessus))).ToList(); }
        return _kural = l;
    }

    // Kurulum adından ürün + sürüm: ilk uyan kural
    static (string Urun, string Surum)? Tani(List<Kural> k, string ad, string? surum)
    {
        foreach (var r in k)
        {
            if (r.Desen == null || !r.Desen.IsMatch(ad) || (r.Haric?.IsMatch(ad) ?? false)) continue;
            string? s = null;
            if (r.SurumAd?.Match(ad) is { Success: true } m)
                s = m.Groups["j"].Success && m.Groups["u"].Success ? $"{m.Groups["j"].Value}u{m.Groups["u"].Value}" : m.Groups["s"].Success ? m.Groups["s"].Value.TrimEnd('.') : null;
            s ??= string.IsNullOrWhiteSpace(surum) ? null : surum.Trim();
            return (r.Urun, s ?? "?");
        }
        return null;
    }
    // Nessus Java sürümü "1.8.0_251" → "8u251" (Splunk adıyla aynı yazım)
    internal static string JavaSurum(string s) => Regex.Match(s, @"^1\.(\d+)\.0_(\d+)") is { Success: true } m ? $"{m.Groups[1].Value}u{m.Groups[2].Value}" : s;
    // Nessus zafiyet plugin'i değil, tespit / kurulum plugin'i
    static readonly Regex NessusTespit = new(@"\b(Detection|Detected|Installed|Installation)\b", RegexOptions.IgnoreCase);
    static readonly Regex NessusZafiyet = new(@"<|Unsupported|Vulnerab|Multiple|Denial|Remote Code|Disclosure|Bypass|XSS|Injection|Overflow|Security Update|\bCVE-", RegexOptions.IgnoreCase);

    SrmRapor? _rapor; DateTime _zaman;
    readonly SemaphoreSlim _kilit = new(1, 1);

    public async Task<SrmRapor> RaporAsync(bool yenile, CancellationToken ct)
    {
        if (!yenile && _rapor != null && DateTime.UtcNow - _zaman < TimeSpan.FromMinutes(Math.Max(1, C.GetValue("OnbellekDakika", 60)))) return _rapor;
        await _kilit.WaitAsync(ct);
        try
        {
            if (!yenile && _rapor != null && DateTime.UtcNow - _zaman < TimeSpan.FromMinutes(Math.Max(1, C.GetValue("OnbellekDakika", 60)))) return _rapor;
            var r = await OlusturAsync(ct);
            (_rapor, _zaman) = (r, DateTime.UtcNow);
            return r;
        }
        finally { _kilit.Release(); }
    }

    async Task<SrmRapor> OlusturAsync(CancellationToken ct)
    {
        var uyari = new List<string>();
        var kural = Kurallar();
        if (_kuralHata != null) uyari.Add(_kuralHata);
        string idx = C["Index"] is { } i0 && Regex.IsMatch(i0, @"^[\w\-\*]+$") ? i0 : "windows";
        string st = C["Sourcetype"] is { } s0 && Regex.IsMatch(s0, @"^[\w:\-\.]+$") ? s0 : "Script:InstalledApps";
        int saat = Math.Clamp(C.GetValue("Saat", 48), 1, 24 * 14);
        var sure = TimeSpan.FromSeconds(Math.Clamp(C.GetValue("SureSaniye", 600), 30, 3600));
        var kelimeler = kural.SelectMany(k => k.Kelime).Select(k => Regex.Replace(k, @"[^\w.+ \-]", "")).Where(k => k.Length >= 2).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        string onSuz = string.Join(" OR ", kelimeler.Select(k => $"DisplayName=\"*{k}*\""));
        var simdi = DateTimeOffset.Now;
        var tSplunk = SplunkService.ExportAsync($"""
            search index={idx} sourcetype="{st}" ({onSuz})
            | eval h=lower(host)
            | fillnull value="" DisplayVersion Publisher InstallLocation
            | stats max(_time) as son by h DisplayName DisplayVersion Publisher InstallLocation
            """, new LookupQuery("0.0.0.0", simdi.AddHours(-saat), simdi), cfg, factory.CreateClient("splunk"), ct, "Sürüm: kurulu programlar", sure);
        var tNessus = C.GetValue("Nessus", true) && nessus.Acik ? NessusAsync(kural, uyari, ct) : Task.FromResult(new List<(string Ip, string? Dns, string? Netbios, SrmKurulum K)>());
        var o = await update.OrtakAsync(uyari, ct);
        var vm = await update.VmIpAsync(ct);

        // host kısa adı → kurulumlar
        var kur = new Dictionary<string, (string Ad, List<SrmKurulum> L, HashSet<string> Ip)>();
        void Ekle(string ad, SrmKurulum k, string? ip)
        {
            string key = UpdateService.KisaAd(ad);
            if (key.Length == 0) return;
            if (!kur.TryGetValue(key, out var e)) kur[key] = e = (ad.Split('.')[0], [], []);
            if (ip != null) e.Ip.Add(ip);
            var ayni = e.L.FindIndex(x => x.Urun == k.Urun && x.Surum == k.Surum && string.Equals(x.Yol ?? "", k.Yol ?? "", StringComparison.OrdinalIgnoreCase));
            if (ayni < 0) ayni = e.L.FindIndex(x => x.Urun == k.Urun && x.Surum == k.Surum && x.Kaynak != k.Kaynak);
            if (ayni < 0) { e.L.Add(k); return; }
            var x0 = e.L[ayni];
            e.L[ayni] = x0 with { Kaynak = x0.Kaynak == k.Kaynak || x0.Kaynak.Contains(k.Kaynak) ? x0.Kaynak : $"{x0.Kaynak} + {k.Kaynak}", Son = new[] { x0.Son, k.Son }.Max(), Yol = x0.Yol ?? k.Yol };
        }

        var rs = await tSplunk;
        foreach (var m in rs.Messages.Where(m => m.StartsWith("WARN") || m.StartsWith("ERROR"))) uyari.Add("Splunk: " + m);
        int splunkSatir = 0, splunkHost = 0;
        var haric = update.HaricAd;
        var sh = new HashSet<string>();
        foreach (var row in rs.Rows)
        {
            if (row.GetValueOrDefault("h") is not { Length: > 0 } h || row.GetValueOrDefault("DisplayName") is not { Length: > 0 } ad) continue;
            if (Tani(kural, ad.Trim(), row.GetValueOrDefault("DisplayVersion")) is not { } t) continue;
            if (haric?.IsMatch(UpdateService.KisaAd(h)) == true) continue;   // kullanıcı bilgisayarı (Update:HaricAdDeseni)
            splunkSatir++; sh.Add(UpdateService.KisaAd(h));
            DateTime? son = double.TryParse(row.GetValueOrDefault("son"), NumberStyles.Float, CultureInfo.InvariantCulture, out var ts) ? DateTimeOffset.FromUnixTimeMilliseconds((long)(ts * 1000)).LocalDateTime : null;
            Ekle(h, new SrmKurulum(t.Urun, t.Surum, ad.Trim(), row.GetValueOrDefault("InstallLocation") is { Length: > 0 } y ? y : null, "Splunk", son,
                row.GetValueOrDefault("Publisher") is { Length: > 0 } p ? p : null), null);
        }
        splunkHost = sh.Count;

        // Nessus: IP → ad (MSY / ÇSY hostname'i, sonra ERT adı, sonra Nessus DNS / NetBIOS)
        var ipAd = new Dictionary<string, string>();
        foreach (var (ad, ipl) in o.AdIp) foreach (var ip in ipl) ipAd.TryAdd(ip, ad);
        int nessusSatir = 0;
        foreach (var (ip, dns, nb, k) in await tNessus)
        {
            string ad = vm.TryGetValue(ip, out var v) ? Regex.Replace(v.Ad, @"\s*\(VM adı:.*\)$", "") : ipAd.GetValueOrDefault(ip) ?? dns ?? nb ?? ip;
            if (haric?.IsMatch(UpdateService.KisaAd(ad)) == true) continue;
            nessusSatir++;
            Ekle(ad, k, ip);
        }

        var env = o.Env;
        var sunucular = new List<SrmSunucu>();
        foreach (var (key, (ad, l, nIp)) in kur)
        {
            var ipler = o.AdIp.TryGetValue(key, out var al) ? al.ToList() : [];
            foreach (var x in nIp) if (!ipler.Contains(x)) ipler.Add(x);
            var apps = ipler.SelectMany(env.AppsOnIp).ToList();
            var seg = ipler.Select(env.FindSegment).FirstOrDefault(s => s != null);
            var osB = o.OsAd.TryGetValue(key, out var oa) ? oa : ipler.Select(ip => o.OsIp.TryGetValue(ip, out var oi) ? oi : ((string Os, string Kaynak)?)null).FirstOrDefault(x => x != null);
            sunucular.Add(new SrmSunucu(ad, ipler, osB?.Os, osB?.Kaynak, o.IpKaynak.GetValueOrDefault(key),
                apps.Select(a => a.AppName).OfType<string>().Where(a => a.Length > 0 && !env.IsSystemApp(a)).Distinct().Take(6).ToList(), seg?.Label, seg?.Domain,
                ipler.Select(ip => o.Dis.GetValueOrDefault(ip)).FirstOrDefault(x => x != null), !o.ErtAd.Contains(key),
                l.OrderBy(x => x.Urun).ThenBy(x => SurumSira(x.Surum)).ToList()));
        }
        sunucular = [.. sunucular.OrderBy(s => s.DisAcik == null ? 1 : 0).ThenBy(s => s.Host, StringComparer.OrdinalIgnoreCase)];
        var ozet = kural.Select(k => k.Urun).Distinct().Select(u =>
        {
            var su = sunucular.Where(s => s.Kurulumlar.Any(x => x.Urun == u)).ToList();
            return new SrmUrunOzet(u, su.Count, su.SelectMany(s => s.Kurulumlar.Where(x => x.Urun == u).Select(x => (s.Host, x.Surum))).Distinct()
                .GroupBy(x => x.Surum).Select(g => new SrmSurumSay(g.Key, g.Count())).OrderByDescending(x => SurumSira(x.Surum)).ToList());
        }).ToList();
        string kaynak = $"Splunk index={idx} sourcetype={st} son {saat} saat: {splunkSatir:N0} kurulum, {splunkHost:N0} sunucu"
            + (C.GetValue("Nessus", true) ? nessus.Acik ? $" · Nessus tespit plugin'leri (son {C.GetValue("NessusGun", 30)} gün): {nessusSatir:N0} kurulum" : " · Nessus tanımlı değil" : " · Nessus kapalı (Surum:Nessus)")
            + $" · sunucu bilgisi: MSY / ÇSY + ERT · {sunucular.Count:N0} sunucu";
        log.LogInformation("Sürüm raporu: {S} sunucu, Splunk {A} satır, Nessus {N} satır", sunucular.Count, splunkSatir, nessusSatir);
        return new SrmRapor(DateTime.Now, ozet, sunucular, uyari, kaynak,
            kural.Select(k => $"{k.Urun}: ad {k.Desen}{(k.Haric != null ? $" (hariç {k.Haric})" : "")}{(k.NessusDesen != null ? $" · Nessus {k.NessusDesen}" : "")}").ToList());
    }

    // Sürüm sıralaması: sayı parçaları 6 haneye doldurulur ("8u251" → 8 / 251)
    internal static string SurumSira(string s) => string.Join(".", Regex.Matches(s, @"\d+").Select(m => m.Value.PadLeft(6, '0')));

    async Task<List<(string Ip, string? Dns, string? Netbios, SrmKurulum K)>> NessusAsync(List<Kural> kural, List<string> uyari, CancellationToken ct)
    {
        var sonuc = new List<(string, string?, string?, SrmKurulum)>();
        try
        {
            var ozet = await nessus.PluginOzetiAsync(ct);
            var sec = new Dictionary<int, string>();   // plugin id → ürün
            foreach (var (id, ad, _) in ozet)
            {
                if (!int.TryParse(id, out int n) || !NessusTespit.IsMatch(ad) || NessusZafiyet.IsMatch(ad)) continue;
                if (kural.FirstOrDefault(k => k.NessusDesen?.IsMatch(ad) == true) is { } k) sec.TryAdd(n, k.Urun);
            }
            if (sec.Count == 0) { uyari.Add("Nessus: kurallara uyan tespit plugin'i bulunamadı (plugin özeti)."); return sonuc; }
            var (l, kesik) = await nessus.PluginKayitlariAsync(sec.Keys.ToList(), null, null, Math.Clamp(C.GetValue("NessusGun", 30), 1, 365),
                Math.Clamp(C.GetValue("NessusMaxSayfa", 30), 1, 500), null, ct);
            if (kesik) uyari.Add("Nessus: sayfa sınırına takıldı (Surum:NessusMaxSayfa), bazı kurulumlar eksik olabilir.");
            foreach (var x in l)
            {
                if (!int.TryParse(x.PluginId, out int n) || !sec.TryGetValue(n, out var urun)) continue;
                DateTime? son = x.Son > 0 ? DateTimeOffset.FromUnixTimeSeconds(x.Son).LocalDateTime : null;
                var ks = NessusService.KurulumOku(x.Metin);
                if (ks.Count == 0) { sonuc.Add((x.Ip, x.Dns, x.Netbios, new SrmKurulum(urun, "?", x.PluginAd, null, "Nessus", son, null))); continue; }
                foreach (var k in ks)
                    sonuc.Add((x.Ip, x.Dns, x.Netbios, new SrmKurulum(urun, urun.StartsWith("Java") ? JavaSurum(k.Surum.Trim()) : k.Surum.Trim(), x.PluginAd, k.Yol, "Nessus", son, null)));
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException) { uyari.Add("Nessus okunamadı: " + ex.Message); }
        return sonuc;
    }

    public static byte[] Excel(SrmRapor r)
    {
        static string T(DateTime? d) => d?.ToString("dd.MM.yyyy HH:mm") ?? "";
        var s1 = new List<object?[]> { new object?[] { "SUNUCU (HOSTNAME)", "IP", "IP KAYNAĞI", "İŞLETİM SİSTEMİ", "OS KAYNAĞI (MSY / ÇSY)", "ÜRÜN", "SÜRÜM", "KURULUM ADI", "KLASÖR",
            "ÜRETİCİ", "KAYNAK", "SON GÖRÜLME", "UYGULAMA (ERT)", "DOMAIN", "SEGMENT", "İNTERNETE AÇIK", "ERT'DE" } };
        foreach (var s in r.Sunucular)
            foreach (var k in s.Kurulumlar)
                s1.Add(new object?[] { s.Host, string.Join(", ", s.Ipler), s.IpKaynak, s.Os, s.OsKaynak, k.Urun, k.Surum, k.Ad, k.Yol, k.Uretici, k.Kaynak, T(k.Son),
                    string.Join(" | ", s.Uygulamalar), s.Domain, s.Segment, s.DisAcik, s.ErtteYok ? "yok" : "var" });
        var s2 = new List<object?[]> { new object?[] { "ÜRÜN", "SÜRÜM", "SUNUCU SAYISI" } };
        foreach (var u in r.Urunler) foreach (var v in u.Surumler) s2.Add(new object?[] { u.Urun, v.Surum, v.Sunucu });
        var s3 = new List<object?[]> { new object?[] { "BİLGİ" }, new object?[] { $"Rapor: {r.Tarih:dd.MM.yyyy HH:mm}" }, new object?[] { r.Kaynak } };
        s3.AddRange(r.Uyarilar.Select(u => new object?[] { "Uyarı: " + u }));
        s3.Add(new object?[] { "Ürün kuralları (kurulum adı / Nessus plugin adı):" });
        s3.AddRange(r.Kurallar.Select(k => new object?[] { k }));
        return Xlsx.Yaz([("Kurulumlar", s1), ("Sürüm dağılımı", s2), ("Bilgi", s3)]);
    }
}
