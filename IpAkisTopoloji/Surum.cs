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
    string? DisAcik, bool ErtteYok, List<SrmKurulum> Kurulumlar, string? Muhafiz = null, string? VarlikSahibi = null);
record SrmSurumSay(string Surum, int Sunucu);
record SrmUrunOzet(string Urun, int Sunucu, List<SrmSurumSay> Surumler);
// NessusUrunler: Nessus'u getirilmiş ürünler (ürün seçilince); SplunkZamani: Splunk sonucunun alındığı an
record SrmRapor(DateTime Tarih, List<SrmUrunOzet> Urunler, List<SrmSunucu> Sunucular, List<string> Uyarilar, string Kaynak, List<string> Kurallar,
    List<string>? NessusUrunler = null, bool NessusAcik = false, DateTime? SplunkZamani = null);

sealed class SurumService(IConfiguration cfg, IHttpClientFactory factory, NessusService nessus, UpdateService update, UcmdbService ucmdb, ILogger<SurumService> log)
{
    IConfigurationSection C => cfg.GetSection("Surum");

    // Ürün kuralı: Kelime = Splunk ön süzgeci (DisplayName="*kelime*"), Desen = DisplayName'in tamamına uyması gereken kesin kural, Haric = atılacaklar,
    // SurumAd = sürümü addan alan desen (s grubu; Java için j + u grupları → "8u251"), yoksa DisplayVersion. NessusDesen = Nessus plugin adı.
    // LinuxDesen / LinuxKelime: UCMDB'deki Linux paket adı (rpm / deb: java-17-openjdk, nodejs, httpd…; kullanıcı: "ucmdb kaynak olmaz mı")
    // Exe: Carbon Black'te çalışan süreç adları (kullanıcı: "carbon black kaynak olamaz mı"; canlı 24 saat: java.exe 917, node.exe 732, javaw.exe 586, nginx 87, httpd 59, php-cgi 25 sunucu)
    sealed record Kural(string Urun, string[] Kelime, Regex? Desen, Regex? Haric, Regex? SurumAd, Regex? NessusDesen, string[] LinuxKelime, Regex? LinuxDesen, string[] Exe);

    static Regex? R(string? d) => string.IsNullOrWhiteSpace(d) ? null : new Regex(d, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(200));

    // Varsayılan kurallar: canlıdaki gerçek adlara göre (Splunk InstalledApps, 18.12.2026): "Java 8 Update 251 (64-bit)", "Java(TM) SE Development Kit 17.0.3.1 (64-bit)",
    // "Java SE Development Kit 8 Update 331 (64-bit)", "Microsoft .NET Runtime - 6.0.13 (x64)", "Microsoft ASP.NET Core 6.0.13 Shared Framework (x64)",
    // "Microsoft .NET Host - 8.0.8 (x86)" (runtime'ın parçası, ayrı sayılmaz). Surum:Urunler verilirse bunların yerine geçer.
    static readonly (string Urun, string Kelime, string Desen, string? Haric, string? SurumAd, string? Nessus, string? LKelime, string? LDesen)[] Varsayilan =
    [
        ("Java (JRE)", "Java", @"^Java(\(TM\))?\s*\d+\s+Update\s+\d+", @"Development Kit|Auto Updater|JavaScript|Console",
            @"^Java(?:\(TM\))?\s*(?<j>\d+)\s+Update\s+(?<u>\d+)", @"^(Oracle )?Java (Runtime Environment|JRE|SE)\b", "jre", @"^jre-?\d"),
        ("Java (JDK)", "Java", @"^Java(\(TM\))?\s*SE\s+Development\s+Kit\b", null,
            @"Development Kit\s+(?:(?<j>\d+)\s+Update\s+(?<u>\d+)|(?<s>\d[\d.]*))", @"^(Oracle )?Java (SE )?(Development Kit|JDK)\b", "jdk", @"^jdk-?\d"),
        ("Java (OpenJDK)", "Temurin|Corretto|Zulu|OpenJDK|Semeru|Liberica", @"^(Eclipse Temurin|Amazon Corretto|Azul Zulu|Zulu|Microsoft Build of OpenJDK|OpenJDK|AdoptOpenJDK|IBM Semeru|Liberica)\b",
            null, null, @"^(OpenJDK|Eclipse Temurin|Amazon Corretto|Azul Zulu)\b", "openjdk", @"^java-\d[\d.]*-openjdk(-headless)?$"),
        (".NET (Core / 5+) runtime", ".NET", @"^Microsoft (\.NET( Core)? Runtime|Windows Desktop Runtime) - \d", null, @" - (?<s>\d+\.\d+\.\d+)", @"^Microsoft \.NET (Core|\d)",
            "dotnet-runtime", @"^dotnet-runtime-\d"),
        ("ASP.NET Core runtime", "ASP.NET Core|Windows Server Hosting", @"^Microsoft (ASP\.NET Core \d[\d.]* (Shared Framework|Runtime)|\.NET( Core)? \d[\d.]* - Windows Server Hosting)",
            @"Targeting|Module", @"(?<s>\d+\.\d+\.\d+)", @"^(Microsoft )?ASP\.NET Core\b", "aspnetcore-runtime", @"^aspnetcore-runtime-\d"),
        (".NET Framework", ".NET Framework", @"^Microsoft \.NET Framework \d[\d.]*( \(\w+\))?$", null, @"Framework (?<s>\d[\d.]*)", @"^Microsoft \.NET Framework\b", null, null),
        ("Node.js", "Node.js", @"^Node\.js\b", null, null, @"^Node\.js\b", "nodejs", @"^nodejs$"),
        ("PHP", "PHP", @"^PHP\b", @"phpMyAdmin|Manager|Tools|^php-pecl|^php-pear", null, @"^PHP (\d|<|Version|Unsupported|Installed|Detection)", "php", @"^php(\d+)?(-cli|-fpm|-common)?$"),
        ("nginx", "nginx", @"^nginx\b", null, null, @"^nginx\b", "nginx", @"^nginx$"),
        ("Apache Tomcat", "Tomcat", @"^Apache Tomcat\b", null, null, @"^Apache Tomcat\b", "tomcat", @"^tomcat\d*$"),
        ("Apache HTTP Server", "Apache HTTP", @"^Apache HTTP Server\b", null, null, @"^Apache HTTP Server\b", "httpd", @"^httpd$"),
        ("Python", "Python", @"^Python \d+\.\d+\.\d+ \((64|32)-bit\)$", null, @"^Python (?<s>\d+\.\d+\.\d+)", @"^Python\b", "python", @"^python3(\.\d+)?$"),
        ("OpenSSL", "OpenSSL", @"^OpenSSL\b", null, null, @"^OpenSSL\b", "openssl", @"^openssl$"),
        // Redis (kullanıcı: "Redis'i de dahil et"): Windows'ta Redis / Memurai (Redis uyumlu Windows sürümü) kurulumu; RedisInsight / masaüstü istemcileri hariç;
        // Nessus "Redis Server Detection" ve sürümlü açık plugin'leri; Linux paketi redis / redis6 / redis7
        ("Redis", "Redis|Memurai", @"^(Redis|Memurai)\b", @"Insight|Desktop|Client|Commander|Manager|Module|Stack", null,
            @"^Redis (Server )?(Detection|Version|Installed|\d|<|Unsupported)", "redis", @"^redis\d*(-server)?$"),
    ];

    static readonly Dictionary<string, string[]> VarsayilanExe = new()
    {
        ["Java (JRE)"] = ["java.exe", "javaw.exe"], ["Java (JDK)"] = ["java.exe", "javaw.exe"], ["Java (OpenJDK)"] = ["java.exe", "javaw.exe"],
        ["Node.js"] = ["node.exe"], ["PHP"] = ["php-cgi.exe", "php.exe"], ["nginx"] = ["nginx.exe"], ["Apache HTTP Server"] = ["httpd.exe"], ["Python"] = ["python.exe", "pythonw.exe"],
        ["Redis"] = ["redis-server.exe", "memurai.exe"],
    };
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
                    l.Add(new Kural(u, (x["Kelime"] ?? u).Split('|', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries), R(d), R(x["Haric"]), R(x["SurumAd"]), R(x["NessusDesen"]),
                        (x["LinuxKelime"] ?? "").Split('|', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries), R(x["LinuxDesen"]),
                        (x["Exe"] ?? "").Split('|', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)));
                }
            else
                foreach (var v in Varsayilan) l.Add(new Kural(v.Urun, v.Kelime.Split('|'), R(v.Desen), R(v.Haric), R(v.SurumAd), R(v.Nessus), v.LKelime?.Split('|') ?? [], R(v.LDesen), VarsayilanExe.GetValueOrDefault(v.Urun) ?? []));
        }
        catch (ArgumentException ex) { _kuralHata = "Surum:Urunler'de geçersiz desen: " + ex.Message; log.LogWarning("{H}", _kuralHata); l = Varsayilan.Select(v => new Kural(v.Urun, v.Kelime.Split('|'), R(v.Desen), R(v.Haric), R(v.SurumAd), R(v.Nessus), v.LKelime?.Split('|') ?? [], R(v.LDesen), VarsayilanExe.GetValueOrDefault(v.Urun) ?? [])).ToList(); }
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
    // UCMDB satırı Linux paketi mi: yol "/" ile başlar ya da sürüm rpm / deb biçiminde ("1.59-5.el9.noarch", "1.24.0-1ubuntu1")
    static readonly Regex Rpm = new(@"-\S*(el\d|fc\d|amzn|sles|suse|ubuntu|deb\d)|\.(noarch|x86_64|aarch64|i686|ppc64le|s390x)$", RegexOptions.IgnoreCase);
    internal static bool LinuxMi(string? surum, string? yol) => (yol?.StartsWith('/') ?? false) || (surum != null && Rpm.IsMatch(surum));
    // "1:1.24.0-1.el9.x86_64" → "1.24.0"; Java "1.8.0.392.b08-4.el9" → "8u392", "17.0.9.0.9-2.el9" → "17.0.9"
    internal static string LinuxSurum(string urun, string? v)
    {
        if (string.IsNullOrWhiteSpace(v)) return "?";
        v = Regex.Replace(v.Trim(), @"\.(noarch|x86_64|aarch64|i686|ppc64le|s390x)$", "", RegexOptions.IgnoreCase);
        v = Regex.Replace(v, @"^\d+:", "");
        if (v.IndexOf('-') is int i and > 0) v = v[..i];
        if (urun.StartsWith("Java"))
        {
            if (Regex.Match(v, @"^1\.(\d+)\.0[._](\d+)") is { Success: true } m) return $"{m.Groups[1].Value}u{m.Groups[2].Value}";
            if (Regex.Match(v, @"^(\d{2,})\.(\d+)\.(\d+)") is { Success: true } m2) return $"{m2.Groups[1].Value}.{m2.Groups[2].Value}.{m2.Groups[3].Value}";
        }
        return v;
    }
    // CARBON BLACK exe yolu → Java ürünü (jdk klasörü → JDK, OpenJDK dağıtımı → OpenJDK, diğerleri → JRE; ürün içine gömülüler dahil)
    static readonly Regex OpenJdkYol = new(@"temurin|adoptium|corretto|zulu|openjdk|semeru|liberica|microsoft\\jdk", RegexOptions.IgnoreCase);
    internal static string JavaSinif(string yol) => OpenJdkYol.IsMatch(yol) ? "Java (OpenJDK)" : Regex.IsMatch(yol, @"\\[^\\]*jdk[^\\]*\\", RegexOptions.IgnoreCase) ? "Java (JDK)" : "Java (JRE)";
    // yoldan sürüm (canlı örnekler: jre1.8.0_471 → 8u471, i4j_jres\1.8.0_452 → 8u452, jdk-11.0.16.1, jdk-17, jre7, php-8.1.12, nginx-1.24.0, python311 → 3.11); yoksa "?"
    internal static string CbSurum(string urun, string yol)
    {
        Match m;
        if (urun.StartsWith("Java"))
        {
            if ((m = Regex.Match(yol, @"(?:jre|jdk)?1\.(\d+)\.0_(\d+)", RegexOptions.IgnoreCase)).Success) return $"{m.Groups[1].Value}u{m.Groups[2].Value}";
            if ((m = Regex.Match(yol, @"(?:jdk|jre)-?(\d+(?:\.\d+){0,3})(?=[\\_\-]|$)", RegexOptions.IgnoreCase)).Success) return m.Groups[1].Value;
            if ((m = Regex.Match(yol, @"(?:temurin|zulu|corretto|openjdk)[^\\]*?(\d+\.\d+\.\d+)", RegexOptions.IgnoreCase)).Success) return m.Groups[1].Value;
            return "?";
        }
        var d = urun switch
        {
            "PHP" => @"php-?(\d+\.\d+(?:\.\d+)?)",
            "nginx" => @"nginx-(\d+\.\d+\.\d+)",
            "Node.js" => @"node(?:js)?-?v(\d+\.\d+\.\d+)",
            "Apache HTTP Server" => @"(?:httpd-|apache)(\d\.?\d(?:\.\d+)?)\\",
            "Redis" => @"(?:redis|memurai)[-_ ]?(?:x64-)?v?(\d+\.\d+(?:\.\d+)?)",
            _ => null,
        };
        if (urun == "Python" && (m = Regex.Match(yol, @"python(\d)(\d{1,2})\\", RegexOptions.IgnoreCase)).Success) return $"{m.Groups[1].Value}.{m.Groups[2].Value}";
        return d != null && (m = Regex.Match(yol, d, RegexOptions.IgnoreCase)).Success ? m.Groups[1].Value : "?";
    }
    // standart kurulum klasörü değilse ÜRÜN İÇİNE GÖMÜLÜ: sürücü ve Program Files atılmış ilk iki klasör ("panorama\hedzup", "trend micro\deep security agent")
    internal static string? Gomulu(string urun, string yol)
    {
        string std = urun switch
        {
            _ when urun.StartsWith("Java") => @"\\program files( \(x86\))?\\(java|eclipse adoptium|eclipse foundation|amazon corretto|zulu|microsoft\\jdk|common files\\oracle\\java)\\",
            "Node.js" => @"\\program files( \(x86\))?\\nodejs\\",
            "PHP" => @"^[a-z]:\\(program files( \(x86\))?\\)?php[^\\]*\\",
            "nginx" => @"^[a-z]:\\(program files( \(x86\))?\\)?nginx[^\\]*\\",
            "Python" => @"\\python\d+[^\\]*\\|\\programs\\python\\",
            "Apache HTTP Server" => @"\\apache( software foundation)?[^\\]*\\",
            "Redis" => @"^[a-z]:\\(program files( \(x86\))?\\)?(redis|memurai)[^\\]*\\",
            _ => @"$^",
        };
        if (Regex.IsMatch(yol, std, RegexOptions.IgnoreCase)) return null;
        var p = Regex.Replace(yol, @"^[a-z]:\\(program files( \(x86\))?\\)?", "", RegexOptions.IgnoreCase).Split('\\', '/');
        return p.Length <= 1 ? null : string.Join("\\", p.Take(Math.Min(2, p.Length - 1)));
    }
    // UCMDB kaydı bu ürünün mü: Linux paketinde LinuxDesen, Windows programında aynı ad kuralı (Tani)
    static (string Urun, string Surum)? TaniUcmdb(Kural r, string ad, string? surum, string? yol)
    {
        if (LinuxMi(surum, yol))
            return r.LinuxDesen?.IsMatch(ad) == true && !(r.Haric?.IsMatch(ad) ?? false) ? (r.Urun, LinuxSurum(r.Urun, surum)) : null;
        return Tani([r], ad, surum);
    }
    // Nessus zafiyet plugin'i değil, tespit / kurulum plugin'i
    static readonly Regex NessusTespit = new(@"\b(Detection|Detected|Installed|Installation)\b", RegexOptions.IgnoreCase);
    // ürünün kendisini değil, altındaki paketleri listeleyen plugin'ler (kullanıcı: Node.js 0.0.1 · 40 sunucu — "Node.js Modules Installed (Windows)", bir kullanıcının
    // AppData\npm\node_modules\@angular\cli\…\package.json'u; npm paketinin sürümü Node.js sürümü sanılıyordu) — sürüm kaynağı sayılmaz
    static readonly Regex NessusAlt = new(@"\b(Modules?|Packages?|Librar(y|ies)|Extensions?|Plugins?|Add-?ons?|Components?)\b", RegexOptions.IgnoreCase);
    static readonly Regex NessusZafiyet = new(@"<|Unsupported|Vulnerab|Multiple|Denial|Remote Code|Disclosure|Bypass|XSS|Injection|Overflow|Security Update|\bCVE-", RegexOptions.IgnoreCase);

    // TEK SEFERDE (kullanıcı: "çok karışık oldu, hepsini getirsin, baştan kutulara yüklensin"; önce ürün seçilince Nessus / UCMDB / CB soruluyordu): "Getir" arka planda
    // Splunk + Nessus + UCMDB + Carbon Black'i TÜM ürünler için PARALEL sorgular (her kaynak tek sorgu); IIS uzun isteği ~2 dk'da kestiği için sayfa /api/surumkontrol'ü yoklar
    // (hazir=false iken kaynak başına aşama). Sonuç Surum:OnbellekDakika (60) saklanır; "Yeniden sorgula" yenile=true.
    sealed record SplunkVeri(List<(string Host, SrmKurulum K)> L, List<string> Uyari, string Kaynak, DateTime T);
    sealed record EkVeri(List<(string Ip, string? Dns, string? Netbios, SrmKurulum K)>? N, List<(string Host, SrmKurulum K)>? U, string? UNot, List<(string Host, SrmKurulum K)>? Cb, List<string> Uyari);
    public sealed record SrmDurum(bool Hazir, SrmRapor? Rapor, string? Hata, List<string> Asama, int Gecen);
    SrmRapor? _rapor; DateTime _raporT; Task? _is; DateTime _isBas; string? _hata; DateTime _hataT;
    readonly object _isKilit = new();
    readonly System.Collections.Concurrent.ConcurrentDictionary<string, (DateTime Bas, DateTime? Bit, string? Not)> _asama = new();
    TimeSpan Onbellek => TimeSpan.FromMinutes(Math.Max(1, C.GetValue("OnbellekDakika", 60)));
    bool NessusAcik => C.GetValue("Nessus", true) && nessus.Acik;
    bool UcmdbAcik => C.GetValue("Ucmdb", true) && ucmdb.Acik;
    bool CbAcik => C.GetValue("CarbonBlack", true);
    public SrmRapor? SonRapor => _rapor;

    public SrmDurum Durum(bool yenile)
    {
        lock (_isKilit)
        {
            bool calisiyor = _is is { IsCompleted: false };
            bool taze = _rapor != null && DateTime.UtcNow - _raporT < Onbellek;
            if (!calisiyor)
            {
                if (!yenile && taze) return new SrmDurum(true, _rapor, null, [], 0);
                // son iş hata verdiyse yoklama onu yeniden başlatmasın (2 dk); "Yeniden sorgula" her zaman başlatır
                if (!yenile && _hata != null && DateTime.UtcNow - _hataT < TimeSpan.FromMinutes(2)) return new SrmDurum(false, _rapor, _hata, AsamaListe(), 0);
                _hata = null; _asama.Clear(); _isBas = DateTime.UtcNow;
                _is = Task.Run(IsAsync);
            }
            return new SrmDurum(false, null, null, AsamaListe(), (int)(DateTime.UtcNow - _isBas).TotalSeconds);
        }
    }
    List<string> AsamaListe() => [.. _asama.OrderBy(x => x.Value.Bas).Select(x => x.Value.Bit is { } b
        ? $"{(x.Value.Not?.StartsWith("hata") == true ? "✗" : "✓")} {x.Key}: {Sure(b - x.Value.Bas)}{(x.Value.Not != null ? " · " + x.Value.Not : "")}" : $"⏳ {x.Key}: {Sure(DateTime.UtcNow - x.Value.Bas)} sürüyor")];
    static string Sure(TimeSpan t) => t.TotalMinutes >= 1 ? $"{(int)t.TotalMinutes} dk {t.Seconds} sn" : $"{(int)t.TotalSeconds} sn";
    async Task<T> Izle<T>(string ad, Func<Task<T>> f, Func<T, string?> not)
    {
        _asama[ad] = (DateTime.UtcNow, null, null);
        try { var r = await f(); _asama[ad] = (_asama[ad].Bas, DateTime.UtcNow, not(r)); return r; }
        catch (Exception ex) { _asama[ad] = (_asama[ad].Bas, DateTime.UtcNow, "hata: " + ex.Message); throw; }
    }

    async Task IsAsync()
    {
        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromMinutes(Math.Clamp(C.GetValue("IsDakika", 30), 5, 180)));
            var ct = cts.Token;
            var kural = Kurallar();
            List<string> uN = [], uU = [], uC = [];
            var tS = Izle("Splunk kurulu programlar", () => SplunkAsync(ct), v => $"{v.L.Count:N0} kurulum");
            var tN = NessusAcik ? Izle("Nessus tespit plugin'leri", () => NessusAsync(kural, uN, ct), v => $"{v.Count:N0} kurulum") : Task.FromResult<List<(string Ip, string? Dns, string? Netbios, SrmKurulum K)>>([]);
            var tU = UcmdbAcik ? Izle("UCMDB kurulu yazılım", () => UcmdbAsync(kural, uU, ct), v => $"{v.Item1.Count:N0} kurulum") : Task.FromResult<(List<(string Host, SrmKurulum K)>, string?)>(([], null));
            var tC = CbAcik ? Izle("Carbon Black çalışan süreçler", () => CbAsync(kural, uC, ct), v => v == null ? null : $"{v.Count:N0} süreç yolu") : Task.FromResult<List<(string Host, SrmKurulum K)>?>(null);
            var sv = await tS; var n = await tN; var (u, uNot) = await tU; var cb = await tC;
            var ek = new EkVeri(NessusAcik ? n : null, UcmdbAcik ? u : null, uNot, cb, [.. uN, .. uU, .. uC]);
            var r = await Izle("Birleştirme (MSY / ÇSY / ERT)", () => BirlestirAsync(sv, ek, ct), r => $"{r.Sunucular.Count:N0} sunucu");
            lock (_isKilit) { _rapor = r; _raporT = DateTime.UtcNow; }
        }
        catch (Exception ex)
        {
            log.LogWarning(ex, "Sürüm kontrol işi");
            lock (_isKilit) { _hata = ex is OperationCanceledException ? "İş süre sınırını aştı (Surum:IsDakika)." : ex.Message; _hataT = DateTime.UtcNow; }
        }
    }

    async Task<SplunkVeri> SplunkAsync(CancellationToken ct)
    {
        var uyari = new List<string>();
        var kural = Kurallar();
        string idx = C["Index"] is { } i0 && Regex.IsMatch(i0, @"^[\w\-\*]+$") ? i0 : "windows";
        string st = C["Sourcetype"] is { } s0 && Regex.IsMatch(s0, @"^[\w:\-\.]+$") ? s0 : "Script:InstalledApps";
        int saat = Math.Clamp(C.GetValue("Saat", 48), 1, 24 * 14);
        var sure = TimeSpan.FromSeconds(Math.Clamp(C.GetValue("SureSaniye", 600), 30, 3600));
        var kelimeler = kural.SelectMany(k => k.Kelime).Select(k => Regex.Replace(k, @"[^\w.+ \-]", "")).Where(k => k.Length >= 2).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        string onSuz = string.Join(" OR ", kelimeler.Select(k => $"DisplayName=\"*{k}*\""));
        var simdi = DateTimeOffset.Now;
        var rs = await SplunkService.ExportAsync($"""
            search index={idx} sourcetype="{st}" ({onSuz})
            | eval h=lower(host)
            | fillnull value="" DisplayVersion Publisher InstallLocation
            | stats max(_time) as son by h DisplayName DisplayVersion Publisher InstallLocation
            """, new LookupQuery("0.0.0.0", simdi.AddHours(-saat), simdi), cfg, factory.CreateClient("splunk"), ct, "Sürüm: kurulu programlar", sure);
        foreach (var m in rs.Messages.Where(m => m.StartsWith("WARN") || m.StartsWith("ERROR"))) uyari.Add("Splunk: " + m);
        var haric = update.HaricAd;
        var l = new List<(string, SrmKurulum)>();
        var sh = new HashSet<string>();
        foreach (var row in rs.Rows)
        {
            if (row.GetValueOrDefault("h") is not { Length: > 0 } h || row.GetValueOrDefault("DisplayName") is not { Length: > 0 } ad) continue;
            if (Tani(kural, ad.Trim(), row.GetValueOrDefault("DisplayVersion")) is not { } t) continue;
            if (haric?.IsMatch(UpdateService.KisaAd(h)) == true) continue;   // kullanıcı bilgisayarı (Update:HaricAdDeseni)
            sh.Add(UpdateService.KisaAd(h));
            DateTime? son = double.TryParse(row.GetValueOrDefault("son"), NumberStyles.Float, CultureInfo.InvariantCulture, out var ts) ? DateTimeOffset.FromUnixTimeMilliseconds((long)(ts * 1000)).LocalDateTime : null;
            l.Add((h, new SrmKurulum(t.Urun, t.Surum, ad.Trim(), row.GetValueOrDefault("InstallLocation") is { Length: > 0 } y ? y : null, "Splunk", son,
                row.GetValueOrDefault("Publisher") is { Length: > 0 } p ? p : null)));
        }
        log.LogInformation("Sürüm (Splunk): {A} kurulum, {S} sunucu", l.Count, sh.Count);
        return new SplunkVeri(l, uyari, $"Splunk kurulu programlar (son {saat} saat): {l.Count:N0} kurulum, {sh.Count:N0} sunucu", DateTime.UtcNow);
    }

    async Task<SrmRapor> BirlestirAsync(SplunkVeri sv, EkVeri ek, CancellationToken ct)
    {
        var uyari = new List<string>();
        var kural = Kurallar();
        if (_kuralHata != null) uyari.Add(_kuralHata);
        uyari.AddRange(sv.Uyari);
        uyari.AddRange(ek.Uyari);
        var o = await update.OrtakAsync(uyari, ct);
        var vm = await update.VmIpAsync(ct);

        // host kısa adı → kurulumlar
        var kur = new Dictionary<string, (string Ad, List<SrmKurulum> L, HashSet<string> Ip)>();
        void Ekle(string ad, SrmKurulum k, string? ip)
        {
            string key = UpdateService.KisaAd(ad);
            if (key.Length == 0) return;
            if (!kur.TryGetValue(key, out var e)) kur[key] = e = (LookupQuery.TryParseIpv4(ad.Trim(), out _) ? ad.Trim() : ad.Split('.')[0], [], []);
            if (LookupQuery.TryParseIpv4(ad.Trim(), out _)) e.Ip.Add(ad.Trim());   // adı bulunamayan sunucu: IP'si de IP kolonunda
            if (ip != null) e.Ip.Add(ip);
            // Carbon Black (çalışan süreç): aynı klasörde başka kaynaktan kurulum varsa ona "+ Carbon Black" (sürüm oradan); yolda sürüm yoksa bu bilgi kalır
            if (k.Kaynak == "Carbon Black" && k.Yol is { } cy)
            {
                var kok = e.L.FindIndex(x => x.Urun == k.Urun && !x.Kaynak.Contains("Carbon Black") && x.Yol is { Length: > 3 } y && cy.StartsWith(y.TrimEnd('\\', '/'), StringComparison.OrdinalIgnoreCase));
                if (kok >= 0) { var x1 = e.L[kok]; e.L[kok] = x1 with { Kaynak = $"{x1.Kaynak} + Carbon Black", Son = new[] { x1.Son, k.Son }.Max() }; return; }
            }
            var ayni = e.L.FindIndex(x => x.Urun == k.Urun && x.Surum == k.Surum && string.Equals(x.Yol ?? "", k.Yol ?? "", StringComparison.OrdinalIgnoreCase));
            if (ayni < 0) ayni = e.L.FindIndex(x => x.Urun == k.Urun && x.Surum == k.Surum && x.Kaynak != k.Kaynak);
            if (ayni < 0) { e.L.Add(k); return; }
            var x0 = e.L[ayni];
            e.L[ayni] = x0 with { Kaynak = x0.Kaynak == k.Kaynak || x0.Kaynak.Contains(k.Kaynak) ? x0.Kaynak : $"{x0.Kaynak} + {k.Kaynak}", Son = new[] { x0.Son, k.Son }.Max(), Yol = x0.Yol ?? k.Yol };
        }
        foreach (var (h, k) in sv.L) Ekle(h, k, null);

        // Nessus: IP → ad (MSY / ÇSY hostname'i, sonra ERT adı, sonra Nessus DNS / NetBIOS)
        var ipAd = new Dictionary<string, string>();
        foreach (var (ad, ipl) in o.AdIp) foreach (var ip in ipl) ipAd.TryAdd(ip, ad);
        var haric = update.HaricAd;
        int n = 0, m = 0, c = 0;
        {
            foreach (var (ip, dns, nb, k) in ek.N ?? [])
            {
                string ad = vm.TryGetValue(ip, out var vv) ? Regex.Replace(vv.Ad, @"\s*\(VM adı:.*\)$", "") : ipAd.GetValueOrDefault(ip) ?? dns ?? nb ?? ip;
                if (haric?.IsMatch(UpdateService.KisaAd(ad)) == true) continue;
                n++;
                Ekle(ad, k, ip);
            }
            foreach (var (h, k) in ek.U ?? [])
            {
                if (haric?.IsMatch(UpdateService.KisaAd(h)) == true) continue;
                m++;
                Ekle(h, k, null);
            }
            foreach (var (h, k) in ek.Cb ?? [])
            {
                if (haric?.IsMatch(UpdateService.KisaAd(h)) == true) continue;
                c++;
                Ekle(h, k, null);
            }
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
                l.OrderBy(x => x.Urun).ThenBy(x => SurumSira(x.Surum)).ToList(),
                // ERT: sunucudaki uygulamaların varlık muhafızı / uygulama varlık sahibi (kullanıcı: "varlık muhafızı ve varlık sahibi bilgilerini de ekler misin"); farklıysa " | "
                Birlesik(apps.Select(a => a.VarlikMuhafizi)), Birlesik(apps.Select(a => a.UygulamaVarlikSahibi))));
        }
        sunucular = [.. sunucular.OrderBy(s => s.DisAcik == null ? 1 : 0).ThenBy(s => s.Host, StringComparer.OrdinalIgnoreCase)];
        var ozet = kural.Select(k => k.Urun).Distinct().Select(u =>
        {
            var su = sunucular.Where(s => s.Kurulumlar.Any(x => x.Urun == u)).ToList();
            return new SrmUrunOzet(u, su.Count, su.SelectMany(s => s.Kurulumlar.Where(x => x.Urun == u).Select(x => (s.Host, x.Surum))).Distinct()
                .GroupBy(x => x.Surum).Select(g => new SrmSurumSay(g.Key, g.Count())).OrderByDescending(x => SurumSira(x.Surum)).ToList());
        }).ToList();
        string kaynak = sv.Kaynak
            + (ek.N != null ? $" · Nessus tespit + zafiyet plugin'leri (son {C.GetValue("NessusGun", nessus.AcikGun)} gün): {n:N0} kurulum" : " · Nessus kapalı / tanımlı değil")
            + (ek.U != null ? $" · UCMDB kurulu yazılım: {m:N0} kurulum" : " · UCMDB kapalı / tanımlı değil")
            + (ek.Cb != null ? $" · Carbon Black (son {C.GetValue("CbSaat", 24)} saat çalışan): {c:N0} süreç yolu" : CbAcik ? " · Carbon Black okunamadı" : " · Carbon Black kapalı")
            + (ek.UNot != null ? " · " + ek.UNot : "")
            + $" · sunucu bilgisi: MSY / ÇSY + ERT · {sunucular.Count:N0} sunucu";
        return new SrmRapor(DateTime.Now, ozet, sunucular, uyari, kaynak,
            kural.Select(k => $"{k.Urun}: ad {k.Desen}{(k.Haric != null ? $" (hariç {k.Haric})" : "")}{(k.NessusDesen != null ? $" · Nessus {k.NessusDesen}" : "")}").ToList(),
            null, false, sv.T.ToLocalTime());
    }

    // Sürüm sıralaması: sayı parçaları 6 haneye doldurulur ("8u251" → 8 / 251)
    internal static string SurumSira(string s) => string.Join(".", Regex.Matches(s, @"\d+").Select(m => m.Value.PadLeft(6, '0')));

    // UCMDB kurulu yazılım: ürünün Windows + Linux kelimeleriyle CDM_INSTALLED_SOFTWARE_1, sonra ad kuralı (Windows) / Linux paket kuralı
    async Task<(List<(string Host, SrmKurulum K)>, string?)> UcmdbAsync(List<Kural> kural, List<string> uyari, CancellationToken ct)
    {
        string urunler = string.Join(", ", kural.Select(k => k.Urun));
        try
        {
            var kel = kural.SelectMany(k => k.Kelime.Concat(k.LinuxKelime)).Where(k => k.Length >= 2).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            var (l, not) = await ucmdb.YazilimAsync(kel, ct);
            var sonuc = new List<(string, SrmKurulum)>();
            foreach (var y in l)
                foreach (var r in kural)
                    if (TaniUcmdb(r, y.Ad.Trim(), y.Surum, y.Yol) is { } t)
                    { sonuc.Add((y.Host, new SrmKurulum(t.Urun, t.Surum, y.Ad.Trim(), y.Yol, "UCMDB", y.Tarih, y.Uretici))); break; }
            return (sonuc, $"UCMDB ({urunler}): {not}");
        }
        catch (Exception ex) when (ex is not OperationCanceledException) { uyari.Add($"UCMDB ({urunler}) okunamadı: " + ex.Message); return ([], null); }
    }

    // CARBON BLACK: son Surum:CbSaat (24) saatte bu exe'leri çalıştıran sunucular ve exe yolu (netconn / procstart / procend olaylarında process_path; process_name
    // yalnız alarm olaylarında var — canlıda process_name süzgeci 3 satır getirdi). Kurulum adı exe ya da "gömülü · <ürün klasörü>", sürüm yoldan (yoksa "?").
    async Task<List<(string Host, SrmKurulum K)>?> CbAsync(List<Kural> kural, List<string> uyari, CancellationToken ct)
    {
        string urunler = string.Join(", ", kural.Select(k => k.Urun));
        try
        {
            var exe = kural.SelectMany(k => k.Exe).Select(e => Regex.Replace(e.ToLowerInvariant(), @"[^a-z0-9._\-]", "")).Where(e => e.Length >= 3).Distinct().ToList();
            if (exe.Count == 0) return null;
            var sp = cfg.GetSection("Splunk");
            string index = sp["Index"] ?? "carbonblack", st = sp["Sourcetype"] ?? "bit9:carbonblack:json";
            int saat = Math.Clamp(C.GetValue("CbSaat", 24), 1, 24 * 7);
            var simdi = DateTimeOffset.Now;
            var rs = await SplunkService.ExportAsync($"""
                search index={index} sourcetype="{st}" ({string.Join(" OR ", exe)})
                | eval exe=lower(replace(process_path, "^.*[\\\\/]", ""))
                | where exe IN ({string.Join(",", exe.Select(e => $"\"{e}\""))})
                | eval pc=lower(replace(computer_name, "^.*\\\\", ""))
                | stats max(_time) as son by pc process_path
                """, new LookupQuery("0.0.0.0", simdi.AddHours(-saat), simdi), cfg, factory.CreateClient("splunk"), ct, "Sürüm: Carbon Black süreçleri",
                TimeSpan.FromSeconds(Math.Clamp(C.GetValue("CbSureSaniye", 300), 30, 3600)));
            foreach (var m in rs.Messages.Where(m => m.StartsWith("WARN") || m.StartsWith("ERROR"))) uyari.Add("Carbon Black: " + m);
            var l = new List<(string, SrmKurulum)>();
            foreach (var r in rs.Rows)
            {
                if (r.GetValueOrDefault("pc") is not { Length: > 0 } pc || r.GetValueOrDefault("process_path") is not { Length: > 0 } yol) continue;
                string ad = Regex.Match(yol, @"[^\\/]+$").Value;
                // exe ürünün exe listesinde olmalı; Java exe'si yola göre JRE / JDK / OpenJDK'ya ayrılır, yalnız seçilen Java ürününe düşenler alınır
                string? urun = kural.FirstOrDefault(k => k.Exe.Contains(ad, StringComparer.OrdinalIgnoreCase)
                    && (!ad.StartsWith("java", StringComparison.OrdinalIgnoreCase) || k.Urun == JavaSinif(yol)))?.Urun;
                if (urun == null) continue;
                DateTime? son = double.TryParse(r.GetValueOrDefault("son"), NumberStyles.Float, CultureInfo.InvariantCulture, out var ts) ? DateTimeOffset.FromUnixTimeMilliseconds((long)(ts * 1000)).LocalDateTime : null;
                var g = Gomulu(urun, yol);
                l.Add((pc, new SrmKurulum(urun, CbSurum(urun, yol), g != null ? $"gömülü · {g}" : ad, yol, "Carbon Black", son, null)));
            }
            return l;
        }
        catch (Exception ex) when (ex is not OperationCanceledException) { uyari.Add($"Carbon Black ({urunler}) okunamadı: " + ex.Message); return null; }
    }

    async Task<List<(string Ip, string? Dns, string? Netbios, SrmKurulum K)>> NessusAsync(List<Kural> kural, List<string> uyari, CancellationToken ct)
    {
        var sonuc = new List<(string, string?, string?, SrmKurulum)>();
        string urunler = string.Join(", ", kural.Select(k => k.Urun));
        try
        {
            var ozet = await nessus.PluginOzetiAsync(ct);
            // plugin id → (ürün, tespit plugin'i mi). Kullanıcı: "sayı çok az, zafiyette yaptığımız çalışmada baya gelmişti" — ürünün ZAFİYET plugin'leri de
            // ("PHP 7.4.x < 7.4.33 Multiple Vulnerabilities", "Oracle Java SE … CPU", "nginx 1.x < …") kurulu sürüm kanıtıdır (çıktıda "Installed version : …");
            // yalnız sürümü okunabilen satırları alınır. Ad kuralı ürünün kendisiyle başlamalı (phpMyAdmin / PHPMailer / PHP-Fusion girmez).
            var sec = new Dictionary<int, (string Urun, bool Tespit)>();
            foreach (var (id, ad, _) in ozet)
            {
                if (!int.TryParse(id, out int n) || NessusAlt.IsMatch(ad)) continue;
                if (kural.FirstOrDefault(k => k.NessusDesen?.IsMatch(ad) == true) is { } k) sec.TryAdd(n, (k.Urun, NessusTespit.IsMatch(ad) && !NessusZafiyet.IsMatch(ad)));
            }
            if (sec.Count == 0) { uyari.Add($"Nessus ({urunler}): kurala uyan plugin bulunamadı (plugin özeti)."); return sonuc; }
            var (l, kesik) = await nessus.PluginKayitlariAsync(sec.Keys.ToList(), null, null, Math.Clamp(C.GetValue("NessusGun", nessus.AcikGun), 1, 365),
                Math.Clamp(C.GetValue("NessusMaxSayfa", 60), 1, 500), null, ct);
            if (kesik) uyari.Add($"Nessus ({urunler}): sayfa sınırına takıldı (Surum:NessusMaxSayfa), bazı kurulumlar eksik olabilir.");
            foreach (var x in l)
            {
                // kaydın kendi plugin adıyla da (özetteki ad farklı gelse bile paket / modül listesi sızmasın — kullanıcı: "hâlâ Node.js Modules Installed kayıtları var")
                if (!int.TryParse(x.PluginId, out int n) || !sec.TryGetValue(n, out var pl) || NessusAlt.IsMatch(x.PluginAd)) continue;
                var urun = pl.Urun;
                DateTime? son = x.Son > 0 ? DateTimeOffset.FromUnixTimeSeconds(x.Son).LocalDateTime : null;
                var ks = NessusService.KurulumOku(x.Metin);
                if (ks.Count == 0) { if (pl.Tespit) sonuc.Add((x.Ip, x.Dns, x.Netbios, new SrmKurulum(urun, "?", x.PluginAd, null, "Nessus", son, null))); continue; }
                foreach (var k in ks)
                    sonuc.Add((x.Ip, x.Dns, x.Netbios, new SrmKurulum(urun, urun.StartsWith("Java") ? JavaSurum(k.Surum.Trim()) : k.Surum.Trim(), x.PluginAd, k.Yol, "Nessus", son, null)));
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException) { uyari.Add($"Nessus ({urunler}) okunamadı: " + ex.Message); }
        return sonuc;
    }

    // TANI (kullanıcı: "PHP 0 geldi hep"): seçilen ürün için üç kaynakta adında ürünün kelimesi geçen her şey ve neden alındığı / alınmadığı — düz metin, yalnız okur
    public async Task<string> TaniAsync(string urun, CancellationToken ct)
    {
        var sb = new System.Text.StringBuilder();
        void S(string x = "") => sb.AppendLine(x);
        var kr = Kurallar().Where(k => k.Urun == urun).ToList();
        if (kr.Count == 0) return $"Ürün bulunamadı: {urun}. Ürünler: {string.Join(", ", Kurallar().Select(k => k.Urun))}";
        var r = kr[0];
        var kel = r.Kelime.Concat(r.LinuxKelime).Select(k => Regex.Replace(k, @"[^\w.+ \-]", "")).Where(k => k.Length >= 2).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        S($"SÜRÜM KONTROL TANISI · {urun} · {DateTime.Now:dd.MM.yyyy HH:mm}");
        S($"Kurallar: ad {r.Desen}{(r.Haric != null ? $" · hariç {r.Haric}" : "")}{(r.SurumAd != null ? $" · sürüm addan {r.SurumAd}" : "")}");
        S($"          Nessus plugin adı {r.NessusDesen?.ToString() ?? "(yok)"} · Linux paket {r.LinuxDesen?.ToString() ?? "(yok)"} · aranan kelimeler: {string.Join(", ", kel)}");
        string Neden(string ad, string? surum, string? yol)
        {
            if (LinuxMi(surum, yol)) return r.LinuxDesen == null ? "Linux paketi, ürünün Linux kuralı yok" : r.LinuxDesen.IsMatch(ad) ? (r.Haric?.IsMatch(ad) == true ? "hariç kuralı" : $"ALINDI (Linux) → {LinuxSurum(urun, surum)}") : "Linux paket adı kurala uymuyor";
            if (r.Desen?.IsMatch(ad) != true) return "ad kuralına uymuyor";
            if (r.Haric?.IsMatch(ad) == true) return "hariç kuralı";
            return $"ALINDI → {Tani([r], ad, surum)?.Surum}";
        }

        // 1) Splunk kurulu programlar
        S(); S("===== 1) SPLUNK KURULU PROGRAMLAR (Windows) =====");
        try
        {
            string idx = C["Index"] is { } i0 && Regex.IsMatch(i0, @"^[\w\-\*]+$") ? i0 : "windows";
            string st = C["Sourcetype"] is { } s0 && Regex.IsMatch(s0, @"^[\w:\-\.]+$") ? s0 : "Script:InstalledApps";
            int saat = Math.Clamp(C.GetValue("Saat", 48), 1, 24 * 14);
            var simdi = DateTimeOffset.Now;
            var rs = await SplunkService.ExportAsync($"""
                search index={idx} sourcetype="{st}" ({string.Join(" OR ", kel.Select(k => $"DisplayName=\"*{k}*\""))})
                | stats dc(host) as sunucu values(DisplayVersion) as surum by DisplayName | sort - sunucu | head 60
                """, new LookupQuery("0.0.0.0", simdi.AddHours(-saat), simdi), cfg, factory.CreateClient("splunk"), ct, "Sürüm tanı", TimeSpan.FromSeconds(Math.Clamp(C.GetValue("SureSaniye", 600), 30, 3600)));
            foreach (var m in rs.Messages.Where(m => m.StartsWith("WARN") || m.StartsWith("ERROR"))) S("  " + m);
            if (rs.Rows.Count == 0) S($"  Son {saat} saatte adında {string.Join(" / ", kel)} geçen kurulu program YOK (zip ile kurulan yazılım programlar listesine girmez).");
            foreach (var x in rs.Rows)
            {
                var ad = x.GetValueOrDefault("DisplayName") ?? ""; var sv = x.GetValueOrDefault("surum");
                S($"  {ad,-60} {x.GetValueOrDefault("sunucu"),6} sunucu · sürüm {Kisalt(sv, 60)} → {Neden(ad.Trim(), Ilk(sv), null)}");
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException) { S("  Splunk sorgusu hata verdi: " + ex.Message); }

        // 2) Nessus plugin özeti
        S(); S("===== 2) NESSUS PLUGIN'LERİ (adında kelime geçen, bulgusu olan) =====");
        if (!NessusAcik) S("  Nessus tanımlı değil ya da kapalı (Surum:Nessus).");
        else
            try
            {
                var oz = await nessus.PluginOzetiAsync(ct);
                var l = oz.Where(p => kel.Any(k => p.Ad.Contains(k, StringComparison.OrdinalIgnoreCase))).OrderByDescending(p => p.Host).Take(80).ToList();
                S($"  Plugin özetinde {oz.Count:N0} plugin; adında kelime geçen {l.Count}.");
                foreach (var p in l)
                {
                    string neden = NessusAlt.IsMatch(p.Ad) ? "paket / modül listesi (ürünün sürümü değil)" : r.NessusDesen?.IsMatch(p.Ad) != true ? "ad kuralına uymuyor (ürünün kendisi değil)"
                        : NessusTespit.IsMatch(p.Ad) && !NessusZafiyet.IsMatch(p.Ad) ? "ALINIR (tespit plugin'i)" : "ALINIR (zafiyet plugin'i — yalnız 'Installed version' okunabilen satırlar)";
                    S($"  {p.Id,7}  {p.Host,6} sunucu  {p.Ad}  → {neden}");
                }
                var sec = l.Where(p => !NessusAlt.IsMatch(p.Ad) && r.NessusDesen?.IsMatch(p.Ad) == true && int.TryParse(p.Id, out _)).Take(3).ToList();
                foreach (var p in sec)
                {
                    var (kay, _) = await nessus.PluginKayitlariAsync([int.Parse(p.Id)], null, null, Math.Clamp(C.GetValue("NessusGun", nessus.AcikGun), 1, 365), 1, null, ct);
                    S($"  -- {p.Id} ilk kayıtlar (son {C.GetValue("NessusGun", nessus.AcikGun)} gün): {kay.Count} kayıt");
                    foreach (var k in kay.Take(2))
                    {
                        var ks = NessusService.KurulumOku(k.Metin);
                        S($"     {k.Ip} {k.Dns} · okunan: {(ks.Count == 0 ? "SÜRÜM OKUNAMADI" : string.Join(" | ", ks.Select(x => $"{x.Surum} {x.Yol}")))}");
                        S("     çıktı: " + Kisalt(Regex.Replace(k.Metin, @"\s+", " "), 400));
                    }
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException) { S("  Nessus hata verdi: " + ex.Message); }

        // 3) UCMDB
        S(); S("===== 3) UCMDB KURULU YAZILIM (adında kelime geçen) =====");
        if (!UcmdbAcik) S("  UCMDB tanımlı değil ya da kapalı (Surum:Ucmdb).");
        else
            try
            {
                var (l, not) = await ucmdb.YazilimAsync(kel, ct);
                S("  " + not);
                foreach (var g in l.GroupBy(x => x.Ad.Trim(), StringComparer.OrdinalIgnoreCase).OrderByDescending(g => g.Select(x => x.Host).Distinct().Count()).Take(60))
                {
                    var o = g.First();
                    S($"  {g.Key,-50} {g.Select(x => x.Host).Distinct().Count(),6} sunucu · örnek sürüm {o.Surum} · yol {o.Yol} → {Neden(g.Key, o.Surum, o.Yol)}");
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException) { S("  UCMDB hata verdi: " + ex.Message); }
        S(); S("Not: yalnız okur. Kurallar Surum:Urunler ile değiştirilebilir.");
        return sb.ToString();
    }
    static string? Birlesik(IEnumerable<string?> l) => string.Join(" | ", l.Where(x => !string.IsNullOrWhiteSpace(x)).Select(x => x!.Trim()).Distinct(StringComparer.OrdinalIgnoreCase).Take(4)) is { Length: > 0 } v ? v : null;
    static string Kisalt(string? s, int n) => s == null ? "" : s.Length <= n ? s : s[..n] + "…";
    static string? Ilk(string? s) => s?.Split('\n', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault()?.Trim();

    public static byte[] Excel(SrmRapor r)
    {
        static string T(DateTime? d) => d?.ToString("dd.MM.yyyy HH:mm") ?? "";
        var s1 = new List<object?[]> { new object?[] { "SUNUCU (HOSTNAME)", "IP", "IP KAYNAĞI", "İŞLETİM SİSTEMİ", "OS KAYNAĞI (MSY / ÇSY)", "ÜRÜN", "SÜRÜM", "KURULUM ADI", "KLASÖR",
            "ÜRETİCİ", "KAYNAK", "SON GÖRÜLME", "UYGULAMA (ERT)", "VARLIK MUHAFIZI", "UYGULAMA VARLIK SAHİBİ", "DOMAIN", "SEGMENT", "İNTERNETE AÇIK", "ERT'DE" } };
        foreach (var s in r.Sunucular)
            foreach (var k in s.Kurulumlar)
                s1.Add(new object?[] { s.Host, string.Join(", ", s.Ipler), s.IpKaynak, s.Os, s.OsKaynak, k.Urun, k.Surum, k.Ad, k.Yol, k.Uretici, k.Kaynak, T(k.Son),
                    string.Join(" | ", s.Uygulamalar), s.Muhafiz, s.VarlikSahibi, s.Domain, s.Segment, s.DisAcik, s.ErtteYok ? "yok" : "var" });
        var s2 = new List<object?[]> { new object?[] { "ÜRÜN", "SÜRÜM", "SUNUCU SAYISI" } };
        foreach (var u in r.Urunler) foreach (var v in u.Surumler) s2.Add(new object?[] { u.Urun, v.Surum, v.Sunucu });
        var s3 = new List<object?[]> { new object?[] { "BİLGİ" }, new object?[] { $"Rapor: {r.Tarih:dd.MM.yyyy HH:mm}" }, new object?[] { r.Kaynak } };
        s3.AddRange(r.Uyarilar.Select(u => new object?[] { "Uyarı: " + u }));
        s3.Add(new object?[] { "Ürün kuralları (kurulum adı / Nessus plugin adı):" });
        s3.AddRange(r.Kurallar.Select(k => new object?[] { k }));
        return Xlsx.Yaz([("Kurulumlar", s1), ("Sürüm dağılımı", s2), ("Bilgi", s3)]);
    }
}
