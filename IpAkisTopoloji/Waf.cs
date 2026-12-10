// ---------------------------------------------------------------------------
// WAF raporu (wwwroot/waf.html): F5 WAF (ASM) arkasındaki VIP'ler ve havuz üyesi sunucuları.
// Kullanıcı (03.12.2026): WAF VIP listesini Splunk'tan (index=f5, engelleme / ihlal olayları) çıkarıp doku DB'de bir tabloya koydu (Waf:Tablo,
// varsayılan dbo.wafs; kolon adları esnek okunur). "Entropi'den gelen VIP listesi öncelikli kaynak olmasın, son çare / karşılaştırma için".
//  - HAVUZ → ÜYE: F5'in kendi sağlık kontrolü logu (Splunk "Pool /Common/X member /Common/ip:port monitor status up|down"). F5 bu logu yalnız
//    üyenin durumu değişince yazar; DeltaFlow sonucu DF_F5_HAVUZ_UYE'ye biriktirir (ilk seferde Waf:IlkGun=90 gün, sonra son güncellemeden bu yana).
//  - VIP → HAVUZ (logda yok): HAVUZ ADI ENTROPİ'DEN (kullanıcı kararı; F5 adları güvenilmez çıktı): 1) Entropi vip_envanteri IP:port, 2) Entropi
//    yalnız IP, 3) F5 dökümü tablosu (Waf:VipHavuzTablosu, yalnız tanımlıysa). Ad benzerliği KALDIRILDI. F5 logu üyeleri yalnız aynı adlı havuzda eklenir.
//  - Üye karşılaştırması: F5 logu ↔ Entropi (ikisinde / yalnız F5 logu / yalnız Entropi). "yalnız Entropi" yanlış demek değildir: F5 logu durum
//    değişmeyen üyeyi hiç yazmaz.
// DeltaFlow yalnız okur; yazdığı tek tablo DF_F5_HAVUZ_UYE (sql/waf.sql). Tablo yoksa sonuç bellekte tutulur.
// ---------------------------------------------------------------------------
using System.Globalization;
using System.Text.RegularExpressions;
using Microsoft.Data.SqlClient;

record WafUye(string Ip, string? Port, string Kaynak, string? SonDurum, DateTime? SonGorulme, string? Sunucu, string? Uygulama,
    string? Segment, string? Vlan, string? Domain);
record WafVip(string Ip, string? Port, string? Vs, string Kip, long? Engellenen, long? Ihlal, string? Son, List<string> Havuzlar,
    string? HavuzKaynak, List<WafUye> Uyeler, string? Not, string? Uygulama, string? Segment, string? Domain)
{
    public bool Uyusmaz => Uyeler.Any(u => u.Kaynak != "F5 logu + Entropi");
    public bool InternetAcik { get; init; }   // internetten erişilen servisler raporunda (internet zonu) var mı
}
// İnternetten erişilen (Palo Alto, internet zonu) VIP ama WAF listesinde yok
record WafsizVip(string Ip, string Port, string Durum, bool Web, List<string> Havuzlar, List<WafUye> Uyeler, string? Uygulama, string? Segment, string? Domain,
    string? DomainSinif, DateTime? Son, int? SonDisIp, long Toplam, int Gun, string? Dislama, string? FwUygulama)
{
    // Ekibin kuralıyla listeden düşenler (silinmez, ayrı gösterilir): HTTP dışı port, Waf:WafsizHaricPortlar (80 = HTTPS'e yönlendirme), domain'de Waf:WafsizHaricDomain (odm)
    public string? Haric { get; init; }
}
record WafF5Durum(bool Calisiyor, string? Mesaj, string? Hata, DateTime? SonGuncelleme, int Havuz, int Uye, bool Bellekte);
record WafRapor(List<WafVip> Vipler, WafF5Durum F5, List<string> Uyarilar, string WafTablo, Dictionary<string, string> Kolonlar, bool DokumVar)
{
    public List<WafsizVip> Wafsiz { get; init; } = [];
    public WafsizSuzgec WafsizVarsayilan { get; init; } = WafsizSuzgec.Bos;
}
// WAF'sız listesinden düşenler (ekip kuralı; varsayılan Waf:WafsizHttpDisiHaric / WafsizHaricPortlar / WafsizHaricDomain, ekrandan değişir)
record WafsizSuzgec(bool HttpDisi, List<string> Portlar, List<string> Domainler)
{
    public static readonly WafsizSuzgec Bos = new(false, [], []);
    public static List<string> Bol(string? s) => (s ?? "").Split(new[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();
    public string? Neden(WafsizVip w)
    {
        if (HttpDisi && !w.Web) return "HTTP dışı port (WAF uygulanamaz)";
        if (Portlar.Contains(w.Port)) return $"port {w.Port}" + (w.Port == "80" ? " (HTTPS'e yönlendirme trafiği)" : "");
        string? dom = w.Domain ?? w.Uyeler.Select(u => u.Domain).FirstOrDefault(d => !string.IsNullOrWhiteSpace(d));
        return dom != null && Domainler.FirstOrDefault(h => h.Length > 0 && dom.Contains(h, StringComparison.OrdinalIgnoreCase)) is { } hk ? $"domain '{dom}' ({hk})" : null;
    }
}
record WafF5Istek(bool Bastan);

sealed class WafService(IConfiguration cfg, EnvanterService envanter, IHttpClientFactory factory, DisErisimService disErisim, ILogger<WafService> log)
{
    static readonly HashSet<int> WebPortlari = [80, 443, 8080, 8443, 8000, 8008, 8081, 8088, 8888, 9443, 4443, 7443, 10443];
    IConfigurationSection W => cfg.GetSection("Waf");
    public WafsizSuzgec Varsayilan() => new(W.GetValue("WafsizHttpDisiHaric", true),
        W.GetSection("WafsizHaricPortlar").Get<string[]>() is { } hp ? hp.Select(x => x.Trim()).Where(x => x.Length > 0).ToList() : ["80"],
        W.GetSection("WafsizHaricDomain").Get<string[]>() is { } hd ? hd.Select(x => x.Trim()).Where(x => x.Length > 0).ToList() : ["odm"]);
    static readonly Regex AdRx = new(@"^[A-Za-z0-9_.\[\]]+$");
    string Tablo(string anahtar, string vars) => W[anahtar] is { Length: > 0 } t && AdRx.IsMatch(t) ? t : vars;
    string WafTablo => Tablo("Tablo", "dbo.wafs");
    string UyeTablo => Tablo("F5UyeTablosu", "dbo.DF_F5_HAVUZ_UYE");
    string? DokumTablo => W["VipHavuzTablosu"] is { Length: > 0 } t && AdRx.IsMatch(t) ? t : null;
    string? Baglanti => W["Baglanti"] is { Length: > 0 } b ? b : cfg.GetConnectionString("Envanter");

    readonly object _kilit = new();
    bool _calisiyor;
    string? _mesaj, _hata;
    DateTime? _bellekGuncelleme;
    List<F5Uye>? _bellek;   // DF_F5_HAVUZ_UYE yoksa
    const string Isaret = "~guncelleme~";
    DateTime _sonDeneme = DateTime.MinValue;
    sealed record F5Uye(string Havuz, string UyeHam, string? Ip, string? Port, string? Durum, int Degisim, DateTime? Ilk, DateTime? Son);

    // ---- wafs tablosu (esnek kolon) ----
    static readonly Dictionary<string, string[]> Adaylar = new()
    {
        ["ip"] = ["dest_ip", "ip", "vip_ip", "vip", "destip", "destination_ip"],
        ["port"] = ["dest_port", "port", "vip_port", "destport", "destination_port"],
        ["vs"] = ["vs", "vs_name", "virtual", "virtual_server", "vip_adi", "vip_name", "ad"],
        ["kip"] = ["kip", "mod", "mode", "durum"],
        ["engellenen"] = ["engellenen", "engel", "blocked", "engellenen_sayi"],
        ["ihlal"] = ["toplam_ihlal", "gecen_ihlal", "ihlal", "toplam", "count"],
        ["son"] = ["son", "son_tarih", "last", "son_gorulme"],
    };

    async Task<List<Dictionary<string, string?>>> SatirlarAsync(string sql, CancellationToken ct)
    {
        await using var c = new SqlConnection(Baglanti ?? throw new InvalidOperationException("ConnectionStrings:Envanter tanımlı değil."));
        await c.OpenAsync(ct);
        await using var cmd = new SqlCommand(sql, c) { CommandTimeout = 120 };
        await using var r = await cmd.ExecuteReaderAsync(ct);
        var l = new List<Dictionary<string, string?>>();
        while (await r.ReadAsync(ct))
        {
            var d = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < r.FieldCount; i++)
                d[r.GetName(i)] = r.IsDBNull(i) ? null : Convert.ToString(r.GetValue(i), CultureInfo.InvariantCulture)?.Trim();
            l.Add(d);
        }
        return l;
    }

    // Splunk "values()" çıktısı çok satırlı olabilir; vs_name alan çıkarma hatası "/", "/C", "/Co"… baş parçaları üretir → başka değerin baş parçası olanlar atılır
    static List<string> Degerler(string? v) =>
        (v ?? "").Split(new[] { '\n', '\r', '|', ';' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Distinct().ToList();
    static string? VsTemiz(string? v)
    {
        var l = Degerler(v);
        var tam = l.Where(x => !l.Any(y => y.Length > x.Length && y.StartsWith(x, StringComparison.Ordinal))).Select(HavuzAd).Distinct().ToList();
        return tam.Count == 0 ? null : string.Join(" | ", tam);
    }
    static string HavuzAd(string h) => Regex.Replace(h.Trim(), @"^/?Common/", "", RegexOptions.IgnoreCase);
    static string? Ip4(string? s) => s != null && Regex.Match(s, @"\b(\d{1,3}(?:\.\d{1,3}){3})\b") is { Success: true } m ? m.Groups[1].Value : null;
    static long? Sayi(string? s) => long.TryParse((s ?? "").Split('.')[0], NumberStyles.Integer, CultureInfo.InvariantCulture, out var n) ? n : null;

    // VIP / havuz adı kökü: /Common/ ve sondaki _VIP / _VS / _GRP / _POOL / port ekleri atılır, harf-rakam dışı sadeleşir
    internal static string Kok(string ad)
    {
        string s = HavuzAd(ad).ToUpperInvariant();
        for (int i = 0; i < 4; i++) s = Regex.Replace(s, @"[_\-. ](VIP|VS|V|VSERVER|VIRTUAL|GRP|GROUP|POOL|POL|P|HTTPS?|SSL|TCP|\d{1,5})$", "");
        s = Regex.Replace(s, @"^(VIP|VS|POOL|GRP)[_\-.]", "");
        return Regex.Replace(s, @"[^A-Z0-9]", "");
    }

    // ---- F5 havuz → üye (Splunk sağlık logu) ----
    public bool F5Baslat(bool bastan)
    {
        lock (_kilit) { if (_calisiyor) return false; _calisiyor = true; _hata = null; _mesaj = "başlıyor"; _sonDeneme = DateTime.Now; }
        _ = Task.Run(async () =>
        {
            try { string m = await F5GuncelleAsync(bastan, CancellationToken.None); lock (_kilit) _mesaj = m; }
            catch (Exception ex) { log.LogWarning(ex, "WAF: F5 havuz üyeleri alınamadı"); lock (_kilit) _hata = ex.Message; }
            finally { lock (_kilit) _calisiyor = false; }
        });
        return true;
    }

    async Task<DateTime?> SonGuncellemeAsync(CancellationToken ct)
    {
        try { return (await SatirlarAsync($"SELECT MAX(GUNCELLEME) AS G FROM {UyeTablo}", ct)).FirstOrDefault()?["G"] is { } g && DateTime.TryParse(g, CultureInfo.InvariantCulture, out var d) ? d : null; }
        catch (SqlException ex) when (ex.Number == 208) { return _bellekGuncelleme; }
    }

    async Task<string> F5GuncelleAsync(bool bastan, CancellationToken ct)
    {
        var simdi = DateTimeOffset.Now;
        var son = bastan ? null : await SonGuncellemeAsync(ct);
        int ilkGun = Math.Clamp(W.GetValue("IlkGun", 90), 1, 365);
        var bas = son is { } s0 ? new DateTimeOffset(s0).AddMinutes(-30) : simdi.AddDays(-ilkGun);
        if (bas < simdi.AddDays(-ilkGun)) bas = simdi.AddDays(-ilkGun);
        string index = cfg["F5:Index"] is { Length: > 0 } i && Regex.IsMatch(i, @"^[A-Za-z0-9_\-*]+$") ? i : "f5";
        lock (_kilit) _mesaj = $"Splunk: F5 sağlık kontrolü logu ({bas:dd.MM.yyyy HH:mm} → şimdi) okunuyor";
        string spl = $"""
            search index={index} "monitor status"
            | rex "Pool (?<havuz>\S+) member (?<uye>\S+) monitor status (?<durum>[\w-]+)"
            | where isnotnull(havuz) AND isnotnull(uye)
            | stats count as degisim latest(durum) as son_durum min(_time) as ilk max(_time) as son by havuz uye
            """;
        var r = await SplunkService.ExportAsync(spl, new LookupQuery("0.0.0.0", bas, simdi), cfg, factory.CreateClient("splunk"), ct, "F5 sağlık logu",
            TimeSpan.FromSeconds(Math.Max(60, W.GetValue("SureSaniye", 900))));
        static DateTime? Zaman(string? v) => double.TryParse(v, NumberStyles.Float, CultureInfo.InvariantCulture, out var t)
            ? DateTimeOffset.FromUnixTimeMilliseconds((long)(t * 1000)).LocalDateTime : null;
        var yeni = r.Rows.Select(x =>
        {
            string havuz = HavuzAd(x.GetValueOrDefault("havuz") ?? ""), ham = HavuzAd(x.GetValueOrDefault("uye") ?? "");
            // üye: "10.1.2.3:80", "10.1.2.3%2:80" (route domain), "sunucu_adi:443"
            var m = Regex.Match(ham, @"^(?<h>.+?)(?:%\d+)?[:.](?<p>\d{1,5})$");
            string? ip = Ip4(m.Success ? m.Groups["h"].Value : ham), port = m.Success ? m.Groups["p"].Value : null;
            return new F5Uye(havuz, ham, ip, port, x.GetValueOrDefault("son_durum"), (int)(Sayi(x.GetValueOrDefault("degisim")) ?? 0),
                Zaman(x.GetValueOrDefault("ilk")), Zaman(x.GetValueOrDefault("son")));
        }).Where(x => x.Havuz.Length > 0 && x.UyeHam.Length > 0).ToList();
        string uyari = r.Messages.Any(mm => mm.StartsWith("WARN") && mm.Contains("sınırında")) ? " (Splunk süre sınırında kesildi, sonuç kısmi)" : "";
        try
        {
            await YazAsync(yeni, bastan, ct);
            return $"{yeni.Count:N0} havuz üyesi kaydı işlendi ({bas:dd.MM.yyyy HH:mm} → {simdi:dd.MM.yyyy HH:mm}){uyari}.";
        }
        catch (SqlException ex) when (ex.Number == 208)
        {
            lock (_kilit)
            {
                var d = bastan || _bellek == null ? new Dictionary<(string, string), F5Uye>() : _bellek.ToDictionary(x => (x.Havuz, x.UyeHam));
                foreach (var y in yeni)
                    d[(y.Havuz, y.UyeHam)] = d.TryGetValue((y.Havuz, y.UyeHam), out var e)
                        ? e with { Degisim = e.Degisim + y.Degisim, Durum = (y.Son ?? DateTime.MinValue) >= (e.Son ?? DateTime.MinValue) ? y.Durum : e.Durum,
                            Ilk = e.Ilk < y.Ilk ? e.Ilk : y.Ilk, Son = e.Son > y.Son ? e.Son : y.Son }
                        : y;
                _bellek = [.. d.Values]; _bellekGuncelleme = DateTime.Now;
            }
            return $"{yeni.Count:N0} havuz üyesi kaydı işlendi{uyari}. UYARI: {UyeTablo} tablosu yok (sql/waf.sql) — sonuç yalnız bellekte, uygulama yeniden başlayınca kaybolur.";
        }
    }

    async Task YazAsync(List<F5Uye> l, bool bastan, CancellationToken ct)
    {
        await using var c = new SqlConnection(Baglanti);
        await c.OpenAsync(ct);
        await using var tx = (SqlTransaction)await c.BeginTransactionAsync(ct);
        async Task Calis(string sql, params (string, object?)[] p)
        {
            await using var cmd = new SqlCommand(sql, c, tx) { CommandTimeout = 300 };
            foreach (var (a, v) in p) cmd.Parameters.AddWithValue(a, v ?? DBNull.Value);
            await cmd.ExecuteNonQueryAsync(ct);
        }
        await Calis($"SELECT TOP 0 1 FROM {UyeTablo}");   // tablo yoksa 208
        if (bastan) await Calis($"DELETE FROM {UyeTablo}");
        foreach (var x in l)
            await Calis($"""
                MERGE {UyeTablo} AS t USING (SELECT @h AS HAVUZ, @u AS UYE_HAM) AS s ON t.HAVUZ = s.HAVUZ AND t.UYE_HAM = s.UYE_HAM
                WHEN MATCHED THEN UPDATE SET UYE_IP = @ip, UYE_PORT = @p, DEGISIM = t.DEGISIM + @d,
                  SON_DURUM = CASE WHEN @son >= ISNULL(t.SON_GORULME, '19000101') THEN @dur ELSE t.SON_DURUM END,
                  ILK_GORULME = CASE WHEN t.ILK_GORULME IS NULL OR @ilk < t.ILK_GORULME THEN @ilk ELSE t.ILK_GORULME END,
                  SON_GORULME = CASE WHEN t.SON_GORULME IS NULL OR @son > t.SON_GORULME THEN @son ELSE t.SON_GORULME END, GUNCELLEME = SYSDATETIME()
                WHEN NOT MATCHED THEN INSERT (HAVUZ, UYE_HAM, UYE_IP, UYE_PORT, SON_DURUM, DEGISIM, ILK_GORULME, SON_GORULME, GUNCELLEME)
                  VALUES (@h, @u, @ip, @p, @dur, @d, @ilk, @son, SYSDATETIME());
                """, ("@h", x.Havuz), ("@u", x.UyeHam), ("@ip", x.Ip), ("@p", x.Port), ("@dur", x.Durum), ("@d", x.Degisim), ("@ilk", x.Ilk), ("@son", x.Son));
        // güncelleme zamanı işaret satırında (hiç yeni üye gelmese de bir sonraki artımlı okuma buradan başlar)
        await Calis($"""
            MERGE {UyeTablo} AS t USING (SELECT '{Isaret}' AS HAVUZ, '{Isaret}' AS UYE_HAM) AS s ON t.HAVUZ = s.HAVUZ AND t.UYE_HAM = s.UYE_HAM
            WHEN MATCHED THEN UPDATE SET GUNCELLEME = SYSDATETIME()
            WHEN NOT MATCHED THEN INSERT (HAVUZ, UYE_HAM, DEGISIM, GUNCELLEME) VALUES (s.HAVUZ, s.UYE_HAM, 0, SYSDATETIME());
            """);
        await tx.CommitAsync(ct);
    }

    async Task<(List<F5Uye> Uyeler, bool Bellekte)> F5UyelerAsync(CancellationToken ct)
    {
        try
        {
            var l = await SatirlarAsync($"SELECT HAVUZ, UYE_HAM, UYE_IP, UYE_PORT, SON_DURUM, DEGISIM, ILK_GORULME, SON_GORULME FROM {UyeTablo} WHERE HAVUZ <> '{Isaret}'", ct);
            static DateTime? D(string? v) => DateTime.TryParse(v, CultureInfo.InvariantCulture, DateTimeStyles.None, out var d) ? d : null;
            return (l.Select(x => new F5Uye(x["HAVUZ"]!, x["UYE_HAM"]!, x["UYE_IP"], x["UYE_PORT"], x["SON_DURUM"], (int)(Sayi(x["DEGISIM"]) ?? 0),
                D(x["ILK_GORULME"]), D(x["SON_GORULME"]))).ToList(), false);
        }
        catch (SqlException ex) when (ex.Number == 208) { lock (_kilit) return (_bellek ?? [], true); }
    }

    public WafF5Durum Durum(DateTime? son, int havuz, int uye, bool bellekte)
    {
        lock (_kilit) return new WafF5Durum(_calisiyor, _mesaj, _hata, son, havuz, uye, bellekte);
    }

    // ---- rapor ----
    public async Task<WafRapor> RaporAsync(CancellationToken ct)
    {
        var uyari = new List<string>();
        List<Dictionary<string, string?>> waf;
        try { waf = await SatirlarAsync($"SELECT * FROM {WafTablo}", ct); }
        catch (SqlException ex) when (ex.Number == 208) { throw new InvalidOperationException($"{WafTablo} tablosu bulunamadı (Waf:Tablo ayarı)."); }
        // kolon eşleşmesi: Waf:Kolonlar:<alan> verilmişse o, yoksa aday adlardan ilki
        var kolonlar = new Dictionary<string, string>();
        var mevcut = waf.FirstOrDefault()?.Keys.ToList() ?? [];
        foreach (var (alan, ad) in Adaylar)
        {
            string? k = W[$"Kolonlar:{alan}"] is { Length: > 0 } verilen ? mevcut.FirstOrDefault(m => m.Equals(verilen, StringComparison.OrdinalIgnoreCase))
                : ad.Select(a => mevcut.FirstOrDefault(m => m.Equals(a, StringComparison.OrdinalIgnoreCase))).FirstOrDefault(m => m != null);
            if (k != null) kolonlar[alan] = k;
        }
        if (!kolonlar.ContainsKey("ip")) throw new InvalidOperationException($"{WafTablo}: VIP IP kolonu bulunamadı (kolonlar: {string.Join(", ", mevcut)}). Waf:Kolonlar:ip ayarıyla verin.");
        string? Al(Dictionary<string, string?> r, string alan) => kolonlar.TryGetValue(alan, out var k) ? r.GetValueOrDefault(k) : null;

        var env = await envanter.GetAsync(false, ct);
        var (f5, bellekte) = await F5UyelerAsync(ct);
        var sonG = await SonGuncellemeAsync(ct);
        // otomatik: hiç ya da Waf:OtomatikSaat (24) saattir güncellenmediyse arka planda başlat
        // (son denemeden 1 saat geçmeden yeniden denenmez: Splunk hatasında her sayfa açılışında baştan sorgulamasın)
        bool deneyebilir; lock (_kilit) deneyebilir = _sonDeneme < DateTime.Now.AddHours(-1);
        if (W.GetValue("OtomatikGuncelle", true) && deneyebilir && (sonG == null || sonG < DateTime.Now.AddHours(-Math.Max(1, W.GetValue("OtomatikSaat", 24))))) F5Baslat(false);
        var f5Havuz = f5.GroupBy(x => x.Havuz, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.ToList(), StringComparer.OrdinalIgnoreCase);
        if (f5.Count == 0) uyari.Add("F5 sağlık logundan henüz havuz üyesi okunmadı: üyeler yalnız Entropi'den gelir (\"F5 logunu güncelle\").");

        // F5 dökümü (isteğe bağlı): VIP IP:port → havuz
        var dokum = new Dictionary<(string, string?), List<string>>();
        if (DokumTablo is { } dt)
            try
            {
                foreach (var r in await SatirlarAsync($"SELECT * FROM {dt}", ct))
                {
                    string? hav = r.FirstOrDefault(k => Regex.IsMatch(k.Key, "pool|havuz", RegexOptions.IgnoreCase)).Value;
                    string? hedef = r.FirstOrDefault(k => Regex.IsMatch(k.Key, "^(destination|dest|vip_ip|vip|ip|hedef)", RegexOptions.IgnoreCase)).Value;
                    string? port = r.FirstOrDefault(k => Regex.IsMatch(k.Key, "port", RegexOptions.IgnoreCase)).Value
                        ?? (hedef != null && Regex.Match(hedef, @"[:.](\d{1,5})$") is { Success: true } pm ? pm.Groups[1].Value : null);
                    if (Ip4(hedef) is not { } ip || string.IsNullOrWhiteSpace(hav)) continue;
                    var key = (ip, port);
                    if (!dokum.TryGetValue(key, out var l)) dokum[key] = l = [];
                    l.Add(HavuzAd(hav));
                }
            }
            catch (SqlException ex) when (ex.Number is 208 or 207) { uyari.Add($"F5 dökümü tablosu ({dt}) okunamadı: {ex.Message}"); }

        // üyeler: F5 logu ↔ Entropi
        List<WafUye> UyeListesi(List<string> havuzlar, List<VipMember> entUye)
        {
            var uyeler = new Dictionary<string, (string Ip, string? Port, bool F5, bool Ent, string? Durum, DateTime? Son)>();
            foreach (var h in havuzlar)
                foreach (var u in f5Havuz.GetValueOrDefault(h) ?? [])
                {
                    string uip = u.Ip ?? UnixIp(env, u.UyeHam) ?? u.UyeHam;
                    string key = uip + ":" + u.Port;
                    uyeler[key] = (uip, u.Port, true, uyeler.GetValueOrDefault(key).Ent, u.Durum, u.Son);
                }
            foreach (var m in entUye)
            {
                string key = m.Ip + ":" + m.Port;
                var e = uyeler.GetValueOrDefault(key);
                uyeler[key] = (m.Ip, m.Port, e.F5, true, e.Durum, e.Son);
            }
            return uyeler.Values.Select(u =>
            {
                var apps = env.AppsOnIp(u.Ip);
                var ipUyg = apps.Select(a => a.AppName).Where(a => !string.IsNullOrWhiteSpace(a)).Distinct().Take(2).ToList();
                string? uyg = apps.Where(a => a.Port == u.Port).Select(a => a.AppName).FirstOrDefault(a => !string.IsNullOrWhiteSpace(a))
                    ?? (ipUyg.Count > 0 ? string.Join(" | ", ipUyg) + " (IP)" : null);
                var seg = Ip4(u.Ip) is { } i4 ? env.FindSegment(i4) : null;
                return new WafUye(u.Ip, u.Port, u.F5 && u.Ent ? "F5 logu + Entropi" : u.F5 ? "yalnız F5 logu" : "yalnız Entropi", u.Durum, u.Son,
                    apps.Select(a => a.UnixName).FirstOrDefault(a => !string.IsNullOrWhiteSpace(a)), uyg, seg?.Label, seg?.Vlan, seg?.Domain);
            }).OrderBy(u => u.Kaynak).ThenBy(u => u.Ip).ToList();
        }

        // İnternetten erişilen servisler (DisErisimServisi / Palo Alto): hangi VIP'ler internete açık
        Dictionary<(string, string), DeServis> dis = new();
        try
        {
            var dl = await disErisim.ListeAsync(1, ct);
            foreach (var x in dl.Servisler.Where(x => x.Erisim == "internet")) dis.TryAdd((x.Ip, x.Port.ToString(CultureInfo.InvariantCulture)), x);
        }
        catch (Exception ex) when (ex is not OperationCanceledException) { uyari.Add("İnternetten erişilen servisler okunamadı (WAF'sız VIP listesi boş): " + ex.Message); }

        var vipler = new List<WafVip>();
        foreach (var r in waf)
        {
            if (Ip4(Al(r, "ip")) is not { } ip) continue;
            string? port = Sayi(Al(r, "port"))?.ToString(CultureInfo.InvariantCulture);
            string? vs = VsTemiz(Al(r, "vs"));
            long? engel = Sayi(Al(r, "engellenen")), ihlal = Sayi(Al(r, "ihlal"));
            string kip = Al(r, "kip") is { Length: > 0 } k0 ? (k0.StartsWith("engel", StringComparison.OrdinalIgnoreCase) ? "engelliyor" : k0.Contains("izl", StringComparison.OrdinalIgnoreCase) ? "yalnız izliyor" : k0)
                : engel > 0 ? "engelliyor" : engel == 0 ? "yalnız izliyor" : "bilinmiyor";

            // VIP → havuz
            List<string> havuzlar = []; string? kaynak = null;
            var entPort = port == null ? [] : env.VipMembers(ip).Where(m => m.LbPort == port).ToList();
            var entIp = env.VipMembers(ip);
            List<string> EntHavuz(List<VipMember> l) => l.Select(m => m.Pool).OfType<string>().Where(p => p.Length > 0).Select(HavuzAd).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            // havuz adı Entropi'den (kullanıcı: "havuz adı Entropi'den gelsin, F5'ten saçma geldi"); ad benzerliği kaldırıldı;
            // F5 dökümü yalnız tanımlıysa ve Entropi'de yoksa
            if (EntHavuz(entPort) is { Count: > 0 } ep) { havuzlar = ep; kaynak = "Entropi (VIP IP:port)"; }
            else if (EntHavuz(entIp) is { Count: > 0 } ei) { havuzlar = ei; kaynak = "Entropi (yalnız VIP IP, port farklı)"; }
            else if (dokum.TryGetValue((ip, port), out var dh) || dokum.TryGetValue((ip, null), out dh)) { havuzlar = dh.Distinct(StringComparer.OrdinalIgnoreCase).ToList(); kaynak = "F5 dökümü"; }

            var entUye = (entPort.Count > 0 ? entPort : entIp).Where(m => havuzlar.Count == 0 || m.Pool == null || havuzlar.Contains(HavuzAd(m.Pool), StringComparer.OrdinalIgnoreCase)).ToList();
            var liste = UyeListesi(havuzlar, entUye);

            string? not = havuzlar.Count == 0 ? "havuz bulunamadı (VIP Entropi VIP listesinde yok)"
                : liste.Count == 0 ? "havuz bulundu ama üyesi bilinmiyor (F5 logunda bu havuzun üye değişimi yok, Entropi'de de üye yok)"
                : havuzlar.All(h => !f5Havuz.ContainsKey(h)) ? "F5 logunda bu havuz yok (üyeleri durum değiştirmemiş): üyeler Entropi'den" : null;
            var vapps = env.AppsOnIp(ip).Where(a => a.Port == port || port == null).Select(a => a.AppName).Where(a => !string.IsNullOrWhiteSpace(a)).Distinct().ToList();
            var vseg = env.FindSegment(ip);
            vipler.Add(new WafVip(ip, port, vs, kip, engel, ihlal, Al(r, "son"), havuzlar, kaynak, liste, not,
                vapps.Count > 0 ? string.Join(" | ", vapps.Take(3)) : liste.Select(u => u.Uygulama).FirstOrDefault(u => u != null), vseg?.Label, vseg?.Domain)
                { InternetAcik = port != null && dis.ContainsKey((ip, port)) });
        }
        // WAF'SIZ: internetten erişilen (karşı kurum değil) ve VIP olan (Entropi VIP listesi ya da ERT VIP_IP) ama WAF listesinde olmayan IP:port
        var wafKey = vipler.Where(v => v.Port != null).Select(v => (v.Ip, v.Port!)).ToHashSet();
        var wafIp = vipler.Select(v => v.Ip).ToHashSet();
        var ertVip = env.HostIps.SelectMany(h => env.AppsOnIp(h)).Where(a => !string.IsNullOrWhiteSpace(a.VipIp))
            .GroupBy(a => a.VipIp!.Trim()).ToDictionary(g => g.Key, g => g.ToList());
        var wafsiz = new List<WafsizVip>();
        // Ekip kuralı (kullanıcı): WAF uygulanamaz (HTTP dışı) olanlar, 80 (HTTPS'e yönlendirme trafiği) ve domain'inde "odm" geçenler listeye girmez
        var suz = Varsayilan();
        foreach (var ((ip, port), x) in dis)
        {
            if (wafKey.Contains((ip, port))) continue;
            var entPort = env.VipMembers(ip).Where(m => m.LbPort == port).ToList();
            var entIp = env.VipMembers(ip);
            bool ertte = ertVip.ContainsKey(ip);
            if (entIp.Count == 0 && !ertte && (x.VipTur ?? "") is not ("vip" or "vip-port")) continue;   // VIP değil
            var havuzlar = (entPort.Count > 0 ? entPort : entIp).Select(m => m.Pool).OfType<string>().Where(p => p.Length > 0).Select(HavuzAd).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            var uyeler = UyeListesi(havuzlar, entPort.Count > 0 ? entPort : entIp);
            if (uyeler.Count == 0 && ertte)   // Entropi VIP listesinde yoksa ERT VIP_IP kayıtlarından (son çare)
                uyeler = ertVip[ip].Where(a => a.VipPort == null || a.VipPort == port).Select(a => a.Ip).OfType<string>().Distinct()
                    .Select(u => { var seg = env.FindSegment(u); var ap = env.AppsOnIp(u);
                        return new WafUye(u, ertVip[ip].FirstOrDefault(a => a.Ip == u)?.Port, "yalnız ERT (VIP_IP)", null, null, ap.Select(a => a.UnixName).FirstOrDefault(a => !string.IsNullOrWhiteSpace(a)),
                            ap.Select(a => a.AppName).FirstOrDefault(a => !string.IsNullOrWhiteSpace(a)), seg?.Label, seg?.Vlan, seg?.Domain); }).ToList();
            bool web = int.TryParse(port, out int pn) && WebPortlari.Contains(pn) || Regex.IsMatch(x.FwUygulama ?? "", "web-browsing|ssl|http", RegexOptions.IgnoreCase);
            string durum = wafIp.Contains(ip) ? "WAF bu VIP'in başka portunda" : web ? "WAF yok" : "WAF yok · HTTP dışı port (WAF uygulanamaz)";
            var w = new WafsizVip(ip, port, durum, web, havuzlar, uyeler, x.Uygulama, x.Segment, x.Kurum, x.DomainSinif, x.Son, x.SonDisIp, x.Toplam, x.Gun, x.Dislama, x.FwUygulama);
            wafsiz.Add(w with { Haric = suz.Neden(w) });
        }
        wafsiz = [.. wafsiz.OrderBy(w => w.Haric == null ? 0 : 1).ThenBy(w => w.Web ? 0 : 1).ThenByDescending(w => w.SonDisIp ?? 0).ThenBy(w => w.Ip)];
        return new WafRapor(vipler, Durum(sonG, f5Havuz.Count, f5.Count, bellekte), uyari, WafTablo, kolonlar, DokumTablo != null) { Wafsiz = wafsiz, WafsizVarsayilan = suz };
    }

    // F5 üyesi IP değil ad ise (node adı): ERT sunucu adıyla IP
    static string? UnixIp(EnvanterSnapshot env, string ham)
    {
        string ad = Regex.Replace(ham, @"[:.]\d{1,5}$", "").Split('.')[0].ToLowerInvariant();
        if (ad.Length < 3) return null;
        foreach (var ip in env.HostIps)
            if (env.AppsOnIp(ip).Any(a => (a.UnixName ?? "").Split('.')[0].Equals(ad, StringComparison.OrdinalIgnoreCase))) return ip;
        return null;
    }

    public static byte[] Excel(WafRapor r)
    {
        static string T(DateTime? d) => d?.ToString("dd.MM.yyyy HH:mm") ?? "";
        var s1 = new List<object?[]> { new object?[] { "VIP IP", "PORT", "VIP ADI", "WAF KİPİ", "ENGELLENEN", "İHLAL", "SON", "HAVUZ", "HAVUZ BAĞI KAYNAĞI",
            "ÜYE SAYISI", "ENTROPİ İLE UYUŞMAZ", "İNTERNETE AÇIK", "UYGULAMA (ERT)", "SEGMENT", "DOMAIN", "NOT" } };
        s1.AddRange(r.Vipler.Select(v => new object?[] { v.Ip, v.Port, v.Vs, v.Kip, v.Engellenen, v.Ihlal, v.Son, string.Join(" | ", v.Havuzlar), v.HavuzKaynak,
            v.Uyeler.Count, v.Uyusmaz ? "evet" : "", v.InternetAcik ? "evet" : "", v.Uygulama, v.Segment, v.Domain, v.Not }));
        var s2 = new List<object?[]> { new object?[] { "VIP IP", "PORT", "VIP ADI", "WAF KİPİ", "HAVUZ", "ÜYE IP", "ÜYE PORT", "ÜYE KAYNAĞI", "F5 SON DURUM",
            "F5 SON DEĞİŞİM", "SUNUCU (ERT)", "UYGULAMA (ERT)", "SEGMENT", "VLAN", "DOMAIN" } };
        foreach (var v in r.Vipler)
            foreach (var u in v.Uyeler)
                s2.Add([v.Ip, v.Port, v.Vs, v.Kip, string.Join(" | ", v.Havuzlar), u.Ip, u.Port, u.Kaynak, u.SonDurum, T(u.SonGorulme), u.Sunucu, u.Uygulama, u.Segment, u.Vlan, u.Domain]);
        var s3 = new List<object?[]> { new object?[] { "BİLGİ" },
            new object?[] { $"WAF VIP listesi: {r.WafTablo} ({r.Vipler.Count} VIP)" },
            new object?[] { $"F5 sağlık logu: {r.F5.Havuz} havuz, {r.F5.Uye} üye kaydı · son güncelleme {T(r.F5.SonGuncelleme)}" },
            new object?[] { "Havuz → üye F5'in kendi sağlık kontrolü logundan gelir; F5 bu logu yalnız üyenin durumu değişince yazar." },
            new object?[] { "\"yalnız Entropi\" üyesi yanlış demek değildir: durum değiştirmeyen üye F5 logunda görünmez." },
            new object?[] { "\"yalnız F5 logu\" üyesi Entropi'nin VIP listesinde yoktur (envanter eksiği olabilir)." } };
        s3.AddRange(r.Uyarilar.Select(u => new object?[] { u }));
        var s4 = new List<object?[]> { new object?[] { "VIP IP", "PORT", "DURUM", "HAVUZ (ENTROPİ)", "ÜYE SAYISI", "ÜYELER", "UYGULAMA (ERT)", "SEGMENT", "DOMAIN",
            "DMZ SINIFI", "SON GÖRÜLME", "SON GÜN DIŞ IP", "TOPLAM OTURUM", "GÖRÜLDÜĞÜ GÜN", "APP-ID", "DIŞLANDI" } };
        object?[] S4(WafsizVip w) => [ w.Ip, w.Port, w.Durum, string.Join(" | ", w.Havuzlar), w.Uyeler.Count,
            string.Join(", ", w.Uyeler.Select(u => u.Ip + (u.Port != null ? ":" + u.Port : ""))), w.Uygulama, w.Segment, w.Domain, w.DomainSinif, T(w.Son), w.SonDisIp, w.Toplam, w.Gun, w.FwUygulama, w.Dislama, w.Haric ];
        var s5 = new List<object?[]> { s4[0].Append("ELENME NEDENİ").ToArray() };
        s4[0] = s4[0].Append("ELENME NEDENİ").ToArray();
        s4.AddRange(r.Wafsiz.Where(w => w.Haric == null).Select(S4));
        s5.AddRange(r.Wafsiz.Where(w => w.Haric != null).Select(S4));
        s3.Add(["WAF'sız listesi süzgeci: " + (r.WafsizVarsayilan.HttpDisi ? "HTTP dışı portlar elendi · " : "") + "elenen portlar: " + (r.WafsizVarsayilan.Portlar.Count > 0 ? string.Join(", ", r.WafsizVarsayilan.Portlar) : "yok")
            + " · elenen domain ifadeleri: " + (r.WafsizVarsayilan.Domainler.Count > 0 ? string.Join(", ", r.WafsizVarsayilan.Domainler) : "yok")]);
        return Xlsx.Yaz([("WAF VIP'leri", s1), ("Üye sunucular", s2), ("WAF'sız internete açık VIP", s4), ("WAF'sız · listeden elenen", s5), ("Bilgi", s3)]);
    }
}
