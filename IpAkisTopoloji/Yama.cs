using System.Collections.Concurrent;
using System.Globalization;
using System.Text.RegularExpressions;
using Microsoft.Data.SqlClient;

// Yama kontrol (wwwroot/yama.html; kullanıcı: "Zafiyet vs Güncelleme zafiyet temelliydi; şimdi yama bakış açısından: aylık güncellemeleri alan / almayan makineler —
// önce Windows, Linux sonra"). Kaynak: saatlik tablo (Update:KurulumTablosu / HostTablosu, kullanıcının job'u doldurur) — MESAJ'daki
// "2026-12 Cumulative Update for <ürün> (KBn)" / "Security Monthly Quality Rollup" / "Security Only Quality Update" satırlarından ay + ürün okunur.
// Windows (işletim sistemi) ve .NET Framework aylık güncellemeleri ayrı izlenir; seçilen ay ve sonrasının güncellemesi kuruluysa "aldı".
// Preview (isteğe bağlı önizleme) güncellemeleri sayılmaz. Bant dışı (OOB) "Security Update for Windows (KBn)" ay içermez, sayılmaz.
// Sunucu listesi = Windows logu gönderenler (HostTablosu) ∪ aylık güncelleme kaydı olanlar. Zenginleştirme Zafiyet vs Güncelleme ile ortak (UpdateService.OrtakAsync).

record YamaKayit(string Ay, string Tur, string Kb, string? Urun, DateTime? Tarih);
record YamaSunucu(string Host, List<string> Ipler, string? Segment, string? Domain, string? Vlan, List<string> Uygulamalar, string? Muhafiz, string? IsletenBirim,
    string? DisAcik, string? Os, string? OsKaynak, DateTime? SonLog, YamaKayit? Windows, YamaKayit? Net, string Durum, string NetDurum, int? Gecikme, bool ErtteYok,
    List<YamaKayit> Gecmis, string? Guc = null, YamaKayit? UcmdbWindows = null, string? Kaynak = null, string? IpKaynak = null, bool EnvanterDisi = false, bool SunucuAdi = false);
record YamaAy(string Ay, int Windows, int Net);
record YamaRapor(DateTime Tarih, string Ay, List<string> Aylar, List<YamaAy> SonAyDagilimi, List<YamaSunucu> Sunucular, List<string> Uyarilar, string? Kaynak,
    DateTime? VeriZamani, string? DisAcikBilgi, DateTime? VeriBaslangic = null, List<YamaSunucu>? EnvanterDisi = null, List<UpdLogsuz>? Logsuz = null);

sealed partial class UpdateService
{
    // ay + tür + ürün + KB; "Cumulative Update Preview for" ve "Dynamic Cumulative Update" eşleşmez (tür'den hemen sonra " for " ve ay'dan hemen sonra tür gerekir)
    static readonly Regex _aylikRx = new(@"(?<ay>\d{4}-\d{2}) (?<tur>Cumulative Update|Security Monthly Quality Rollup|Security Only Quality Update|Cumulative Security Update) for (?<urun>.+?) \(KB(?<kb>\d{6,8})\)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);
    internal static YamaKayit? AylikCoz(string? mesaj, DateTime? tarih)
    {
        if (mesaj == null) return null;
        if (_aylikRx.Match(mesaj) is not { Success: true } m)
        {
            // TÜRKÇE (canlı: "… .NET Framework 3.5, 4.7.2 ve 4.8 için2026-12 Toplu Güncelleştirmesi (KB5139772)"; Windows: "… 2026-12 Toplu Güncelleştirmesi",
            // "Güvenlik Aylık Kalite Toplaması"); Önizleme / Dinamik sayılmaz
            if (Regex.IsMatch(mesaj, @"Önizleme|Preview|Dinamik|Dynamic", RegexOptions.IgnoreCase)) return null;
            // tür kelimesi herhangi bir yerde, ay "2026-12" ya da bölünmüş "2026-… 12 Toplu" (canlı Server 2022 başlıkları)
            bool turVar = Regex.IsMatch(mesaj, @"Toplu G[üu]ncelle[şs]tirme|G[üu]venlik Ayl[ıi]k Kalite Toplamas|Ayl[ıi]k Kalite Toplamas|Yaln[ıi]zca G[üu]venlik Kalite", RegexOptions.IgnoreCase);
            var kbm = Regex.Match(mesaj, @"\(KB(?<kb>\d{6,8})\)");
            if (!turVar || !kbm.Success || TrAy(mesaj) is not { } trAy) return null;
            var u = Regex.Replace(mesaj, @"^.*?(update|güncelleştirme)\s*:\s*", "", RegexOptions.IgnoreCase).Trim();
            string tr = mesaj.Contains(".NET", StringComparison.OrdinalIgnoreCase) ? ".NET"
                : Regex.IsMatch(mesaj, @"windows|server operating system", RegexOptions.IgnoreCase) ? "Windows" : "Diğer";
            return new YamaKayit(trAy, tr, "KB" + kbm.Groups["kb"].Value, u.Length > 200 ? u[..200] : u, tarih);
        }
        var urun = m.Groups["urun"].Value.Trim();
        string tur = urun.Contains(".NET", StringComparison.OrdinalIgnoreCase) ? ".NET"
            : Regex.IsMatch(urun, @"windows|server operating system", RegexOptions.IgnoreCase) ? "Windows" : "Diğer";
        return new YamaKayit(m.Groups["ay"].Value, tur, "KB" + m.Groups["kb"].Value, urun, tarih);
    }
    // varsayılan ay: ayın 2. salısı (Patch Tuesday) geçtiyse bu ay, geçmediyse önceki ay
    internal static string VarsayilanAy(DateTime bugun)
    {
        var ilk = new DateTime(bugun.Year, bugun.Month, 1);
        var sali = ilk.AddDays(((int)DayOfWeek.Tuesday - (int)ilk.DayOfWeek + 7) % 7 + 7);
        return (bugun.Date >= sali ? ilk : ilk.AddMonths(-1)).ToString("yyyy-MM");
    }
    static int AyFarki(string a, string b) // a - b (ay)
        => DateTime.TryParseExact(a + "-01", "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var x)
           && DateTime.TryParseExact(b + "-01", "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var y)
            ? (x.Year - y.Year) * 12 + x.Month - y.Month : 0;

    readonly ConcurrentDictionary<string, (DateTime Zaman, YamaRapor R)> _yamaOnbellek = new();
    public async Task<YamaRapor> YamaAsync(string? ay, bool yenile, CancellationToken ct)
    {
        string secAy = ay is { Length: 7 } && Regex.IsMatch(ay, @"^\d{4}-\d{2}$") ? ay : VarsayilanAy(DateTime.Today);
        if (!yenile && _yamaOnbellek.TryGetValue(secAy, out var o) && DateTime.UtcNow - o.Zaman < TimeSpan.FromMinutes(Math.Max(1, Ayar.GetValue("TabloOnbellekDakika", 2)))) return o.R;

        var uyari = new List<string>();
        // 1) saatlik tablo: son 13 ayın aylık güncelleme kayıtları + log gönderen sunucular
        var kayit = new Dictionary<string, (string Ad, List<YamaKayit> L)>();
        var hostlar = new Dictionary<string, (string Ad, DateTime? SonLog)>();
        DateTime? son = null, enEski = null;
        // herhangi bir kurulum olayı (Defender imzası dahil) olan sunucular: hiç olayı yoksa Update (System) logu Splunk'a gelmiyor demektir
        // (canlı: geçmiş yüklemeden sonra da 7.441 sunucudan 4.522'si "kayıt yok" — çoğu büyük ihtimalle yalnız Security logu gönderiyor)
        var olayVar = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        // KB → ay / tür CVE-KKB kataloğundan (canlı: 3.072 sunucu "aylık yok" — kurulum satırı var ama MESAJ'da "yyyy-MM Cumulative Update for" yok / XML'de kesilmiş;
        // KB numarası her durumda yakalanıyor → yayın ayı ve ürün katalogdan)
        var kbAy = new Dictionary<string, (string Ay, string Tur, string? Urun)>(StringComparer.OrdinalIgnoreCase);
        int katalogIle = 0;
        try
        {
            foreach (var g in (await KatalogAsync(ct)).GroupBy(x => x.Kb, StringComparer.OrdinalIgnoreCase))
            {
                var tarih = g.Select(x => DateTime.TryParse(x.Tarih, CultureInfo.InvariantCulture, DateTimeStyles.None, out var d) ? d : (DateTime?)null).Where(x => x != null).Min();
                if (tarih == null) continue;
                var urunler = g.Select(x => x.Urun).OfType<string>().ToList();
                // .NET ürünlü KB → .NET; yalnız Windows ürünlü KB → Windows; başka ürün (Office, SQL…) aylık Windows / .NET sayılmaz
                string? tur = urunler.Any(NetMi) ? ".NET" : urunler.Count > 0 && urunler.All(u => OsAnahtar(u) is { } o && o != "linux") ? "Windows" : null;
                if (tur != null) kbAy[g.Key] = (tarih.Value.ToString("yyyy-MM"), tur, urunler.FirstOrDefault(u => tur == ".NET" ? NetMi(u) : true));
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException) { uyari.Add("KB kataloğu okunamadı (ay yalnız mesajdan): " + ex.Message); }

        await using (var c = new SqlConnection(BaglantiCumlesi ?? throw new InvalidOperationException("ConnectionStrings:Envanter tanımlı değil.")))
        {
            await c.OpenAsync(ct);
            try
            {
                await using (var cmd = new SqlCommand($"SELECT HOST, SON_LOG, GUNCELLEME FROM {HostTablo} WITH (NOLOCK)", c) { CommandTimeout = 120 })
                await using (var rd = await cmd.ExecuteReaderAsync(ct))
                    while (await rd.ReadAsync(ct))
                    {
                        if (rd.IsDBNull(0)) continue;
                        var h = rd.GetString(0); var k = KisaAd(h);
                        DateTime? t = rd.IsDBNull(1) ? null : rd.GetDateTime(1);
                        if (!hostlar.TryGetValue(k, out var e) || t > e.SonLog) hostlar[k] = (h, t);
                        if (!rd.IsDBNull(2) && (son == null || rd.GetDateTime(2) > son)) son = rd.GetDateTime(2);
                    }
                await using (var cmd = new SqlCommand($"SELECT DISTINCT HOST FROM {KurulumTablo} WITH (NOLOCK)", c) { CommandTimeout = 120 })
                await using (var rd = await cmd.ExecuteReaderAsync(ct))
                    while (await rd.ReadAsync(ct)) if (!rd.IsDBNull(0)) olayVar.Add(KisaAd(rd.GetString(0)));
                // tablodaki en eski kurulum (canlı: job geçmiş yüklemeden başladı → veri 02.12'den beri, "kayıt yok" şişti)
                await using (var cmd = new SqlCommand($"SELECT MIN(SON_KURULUM) FROM {KurulumTablo} WITH (NOLOCK)", c) { CommandTimeout = 120 })
                    if (await cmd.ExecuteScalarAsync(ct) is DateTime mn) enEski = mn;
                await using (var cmd = new SqlCommand($"""
                    SELECT HOST, KB, SON_KURULUM, MESAJ, GUNCELLEME FROM {KurulumTablo} WITH (NOLOCK)
                    WHERE SON_KURULUM >= DATEADD(month, -13, GETDATE())
                      AND KB NOT IN ('KB2267602', 'KB890830', 'KB4052623', 'KB915597')
                    """, c) { CommandTimeout = 120 })
                await using (var rd = await cmd.ExecuteReaderAsync(ct))
                    while (await rd.ReadAsync(ct))
                    {
                        if (rd.IsDBNull(0)) continue;
                        if (!rd.IsDBNull(4) && (son == null || rd.GetDateTime(4) > son)) son = rd.GetDateTime(4);
                        DateTime? kt = rd.IsDBNull(2) ? null : rd.GetDateTime(2);
                        var y = AylikCoz(rd.IsDBNull(3) ? null : rd.GetString(3), kt);
                        if (y == null && !rd.IsDBNull(1) && kbAy.TryGetValue(rd.GetString(1).Trim(), out var ka))
                        {
                            // mesaj "Preview" ise sayılmaz (isteğe bağlı önizleme)
                            if (!rd.IsDBNull(3) && rd.GetString(3).Contains("Preview", StringComparison.OrdinalIgnoreCase)) continue;
                            y = new YamaKayit(ka.Ay, ka.Tur, rd.GetString(1).Trim().ToUpperInvariant(), ka.Urun + " (ay KB kataloğundan)", kt); katalogIle++;
                        }
                        if (y == null) continue;
                        var h = rd.GetString(0); var k = KisaAd(h);
                        if (!kayit.TryGetValue(k, out var e)) kayit[k] = e = (h, []);
                        e.L.Add(y);
                    }
            }
            catch (SqlException ex) when (ex.Number is 208 or 207)
            {
                throw new InvalidOperationException($"Saatlik tablo okunamadı ({KurulumTablo} / {HostTablo}): {ex.Message} — sql/update_kurulum.sql ve envanter job'u gerekli.");
            }
        }
        foreach (var (k, e) in kayit) if (!hostlar.ContainsKey(k)) hostlar[k] = (e.Ad, null);
        if (son is { } ts && DateTime.Now - ts > TimeSpan.FromHours(Math.Max(1, Ayar.GetValue("TabloEskiSaat", 3))))
            uyari.Add($"Saatlik tablo {ts:dd.MM.yyyy HH:mm}'den beri güncellenmemiş — envanter job'unu kontrol edin.");
        // seçilen aydan önceki ayın güncellemeleri de görülebilmeli (almadı / kaç ay geride); veri daha yeni başlıyorsa "kayıt yok" yanıltıcı
        if (enEski is { } ee && DateTime.TryParseExact(secAy + "-01", "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var ayBas) && ee > ayBas.AddMonths(-1))
            uyari.Add($"Kurulum tablosundaki veri {ee:dd.MM.yyyy}'den başlıyor: sunucuların önceki aylarda kurduğu güncellemeler görünmüyor, bu yüzden \"aylık güncelleme yok\" sayısı yüksek (aslında çoğu \"almadı\" ya da \"aldı\" olabilir). Job'la geçmiş aylık güncellemeleri bir kez yükleyin (sql/update_kurulum.sql, GEÇMİŞ YÜKLEME).");
        if (kayit.Count == 0)
            uyari.Add("Tabloda aylık güncelleme mesajı bulunamadı — job'un MESAJ kolonunu doldurduğundan emin olun (\"2026-12 Cumulative Update for …\" metni buradan okunur).");

        // 1b) UCMDB kurulu güncellemeleri (Splunk'a Update logu gelmeyen sunucular için ikinci kaynak; ay / tür KB kataloğundan)
        var (hf, hfDurum) = await Ucmdb.HotfixAsync(TimeSpan.FromSeconds(Math.Clamp(Ayar.GetValue("UcmdbBekleSaniye", 15), 0, 300)), ct);
        if (hfDurum != null) uyari.Add(hfDurum);
        int ucmdbIle = 0;

        // 2) zenginleştirme
        var o2 = await OrtakAsync(uyari, ct);
        var env = o2.Env;
        var sunucular = new List<YamaSunucu>();
        var haricRx = HaricAd; int haricSay = 0;
        foreach (var (k, (ad, sonLog)) in hostlar)
        {
            if (haricRx?.IsMatch(k) == true) { haricSay++; continue; }   // kullanıcı bilgisayarı (Update:HaricAdDeseni)
            var ipler = o2.AdIp.GetValueOrDefault(k) ?? [];
            var apps = ipler.SelectMany(env.AppsOnIp).ToList();
            var seg = ipler.Select(env.FindSegment).FirstOrDefault(s => s != null);
            (string Os, string Kaynak)? osB = o2.OsAd.TryGetValue(k, out var oa) ? oa
                : ipler.Select(i => o2.OsIp.TryGetValue(i, out var oi) ? oi : ((string, string)?)null).FirstOrDefault(x => x != null);
            var gecmis = (kayit.GetValueOrDefault(k).L ?? []).OrderByDescending(x => x.Ay).ThenByDescending(x => x.Tarih).ToList();
            var ucm = (hf?.Sunucu.GetValueOrDefault(k) ?? [])
                .Select(x => kbAy.TryGetValue(x.Kb, out var ka) ? new YamaKayit(ka.Ay, ka.Tur, x.Kb, ka.Urun + " (UCMDB)", x.Tarih) : null).OfType<YamaKayit>()
                .OrderByDescending(x => x.Ay).ThenByDescending(x => x.Tarih).ToList();
            var sWin = gecmis.FirstOrDefault(x => x.Tur == "Windows");
            var uWin = ucm.FirstOrDefault(x => x.Tur == "Windows");
            // iki kaynaktan daha yeni ay geçerli; eşitse Splunk
            var win = uWin != null && (sWin == null || string.CompareOrdinal(uWin.Ay, sWin.Ay) > 0) ? uWin : sWin;
            var uNet = ucm.FirstOrDefault(x => x.Tur == ".NET"); var sNet = gecmis.FirstOrDefault(x => x.Tur == ".NET");
            var net = uNet != null && (sNet == null || string.CompareOrdinal(uNet.Ay, sNet.Ay) > 0) ? uNet : sNet;
            string? kaynakS = win == null ? null : win == uWin ? "UCMDB" : "Splunk";
            if (win != null && win == uWin) ucmdbIle++;
            if (ucm.Count > 0) gecmis = [.. gecmis.Concat(ucm.Where(u => !gecmis.Any(g => g.Kb == u.Kb)).Take(20)).OrderByDescending(x => x.Ay).ThenByDescending(x => x.Tarih)];
            bool logVar = olayVar.Contains(k);
            // MSY / ÇSY işletim sistemi Linux ise Windows Update beklenmez (kullanıcı: "Linux olan sunucularımız da var"; Linux takibi ayrı, sonra)
            bool linux = OsAnahtar(osB?.Os) == "linux";
            string durum = linux && win == null ? "Linux" : win == null ? (logVar ? "aylık yok" : "log yok") : string.CompareOrdinal(win.Ay, secAy) >= 0 ? "aldı" : "almadı";
            string netDurum = linux && net == null ? "Linux" : net == null ? (logVar ? "aylık yok" : "log yok") : string.CompareOrdinal(net.Ay, secAy) >= 0 ? "aldı" : "almadı";
            int? gecikme = win == null ? null : Math.Max(0, AyFarki(secAy, win.Ay));
            sunucular.Add(new YamaSunucu(ad, ipler, seg?.Label, seg?.Domain, seg?.Vlan,
                apps.Select(a => a.AppName).OfType<string>().Where(a => a.Length > 0 && !env.IsSystemApp(a)).Distinct().Take(6).ToList(),
                apps.Select(a => a.VarlikMuhafizi).FirstOrDefault(a => !string.IsNullOrWhiteSpace(a)),
                apps.Select(a => a.SunucuIsletenBirim).FirstOrDefault(a => !string.IsNullOrWhiteSpace(a)),
                ipler.Select(i => o2.Dis.GetValueOrDefault(i)).FirstOrDefault(x => x != null),
                osB?.Os, osB?.Kaynak, sonLog, win, net, durum, netDurum, gecikme, !o2.ErtAd.Contains(k), gecmis.Take(40).ToList(),
                o2.GucAd.TryGetValue(k, out var ga) ? ga : ipler.Select(i => o2.GucIp.GetValueOrDefault(i)).FirstOrDefault(x => x != null), uWin, kaynakS,
                o2.IpKaynak.GetValueOrDefault(k)));
        }
        string[] sira = ["almadı", "aylık yok", "log yok", "aldı", "Linux"];
        sunucular = [.. sunucular.OrderBy(s => s.DisAcik == null ? 1 : 0).ThenBy(s => Array.IndexOf(sira, s.Durum)).ThenByDescending(s => s.Gecikme ?? 99)
            .ThenBy(s => s.Host, StringComparer.OrdinalIgnoreCase)];
        // ERT / MSY / ÇSY'nin hiçbirinde olmayanlar ana listeden ve sayılardan ayrılır (UpdateService.EnvanterDisiMi)
        var envDisi = sunucular.Where(s => EnvanterDisiMi(s.Ipler, s.Os)).Select(s => s with { EnvanterDisi = true, SunucuAdi = SunucuAdiMi(s.Host) })
            .OrderByDescending(s => s.SunucuAdi).ThenBy(s => s.Host, StringComparer.OrdinalIgnoreCase).ToList();
        var logsuz = Logsuzlar(hostlar.Keys, sunucular.SelectMany(s => s.Ipler), o2.Dis, out var lsDesen);
        sunucular = [.. sunucular.Where(s => !EnvanterDisiMi(s.Ipler, s.Os))];

        // ay seçenekleri (verideki aylar + varsayılan) ve "son kurulan ay" dağılımı
        var aylar = kayit.Values.SelectMany(x => x.L).Select(x => x.Ay).Append(VarsayilanAy(DateTime.Today)).Append(secAy)
            .Distinct().OrderByDescending(x => x).Take(13).ToList();
        var dag = aylar.Select(a => new YamaAy(a, sunucular.Count(s => s.Windows?.Ay == a), sunucular.Count(s => s.Net?.Ay == a))).ToList();
        string kaynak = $"Saatlik tablo: {KurulumTablo} + {HostTablo}" + (son is { } t2 ? $" · son yükleme {t2:dd.MM.yyyy HH:mm}" : " · tablo boş")
            + $" · İşletim sistemi: MSY {sunucular.Count(x => x.OsKaynak == "MSY"):N0}, ÇSY {sunucular.Count(x => x.OsKaynak == "ÇSY"):N0}, bulunamadı {sunucular.Count(x => x.Os == null):N0}";
        if (enEski is { } ee2) kaynak += $" · veri {ee2:dd.MM.yyyy}'den beri";
        if (haricSay > 0) kaynak += $" · {haricSay:N0} kullanıcı bilgisayarı listeden çıkarıldı";
        if (envDisi.Count > 0) kaynak += $" · {envDisi.Count:N0} makine ERT / MSY / ÇSY'de olmadığı için ana listeden ayrıldı ({envDisi.Count(x => x.SunucuAdi):N0}'i sunucu adlı)";
        kaynak += $" · MSY / ÇSY'de olup listede olmayan: {logsuz.Count:N0} (OS deseni {lsDesen})";
        if (hf != null) kaynak += $" · UCMDB: {hf.Not} (okuma {hf.Zaman:dd.MM HH:mm}) · {ucmdbIle:N0} sunucunun son Windows güncellemesi UCMDB'den";
        if (katalogIle > 0) kaynak += $" · {katalogIle:N0} kurulumun ayı mesajdan değil KB kataloğundan ({KbTablo})";
        var r = new YamaRapor(DateTime.Now, secAy, aylar, dag, sunucular, uyari, kaynak, son, o2.DisBilgi, enEski, envDisi, logsuz);
        _yamaOnbellek[secAy] = (DateTime.UtcNow, r);
        return r;
    }

    public static byte[] YamaExcel(YamaRapor r)
    {
        static string T(DateTime? d) => d?.ToString("dd.MM.yyyy HH:mm") ?? "";
        var s1 = new List<object?[]> { new object?[] { "SUNUCU", "IP", "DOMAIN", "SEGMENT", "VLAN", "İNTERNETE AÇIK", "UYGULAMA (ERT)", "VARLIK MUHAFIZI", "İŞLETEN BİRİM",
            "İŞLETİM SİSTEMİ", $"WINDOWS {r.Ay}", "SON WINDOWS GÜNCELLEMESİ (AY)", "KB", "KURULUM", "GERİDE (AY)", $".NET {r.Ay}", "SON .NET GÜNCELLEMESİ (AY)", ".NET KB", "SON LOG", "GÜÇ DURUMU (MSY / ÇSY)", "KAYNAK", "UCMDB SON WINDOWS (AY · KB)", "ERT'DE" } };
        foreach (var s in r.Sunucular)
            s1.Add([s.Host, string.Join(", ", s.Ipler), s.Domain, s.Segment, s.Vlan, s.DisAcik != null ? "evet · " + s.DisAcik : "", string.Join(" | ", s.Uygulamalar),
                s.Muhafiz, s.IsletenBirim, s.Os, s.Durum, s.Windows?.Ay, s.Windows?.Kb, T(s.Windows?.Tarih), s.Gecikme, s.NetDurum, s.Net?.Ay, s.Net?.Kb, T(s.SonLog), s.Guc, s.Kaynak, s.UcmdbWindows is { } uw ? $"{uw.Ay} · {uw.Kb}" : "", s.ErtteYok ? "yok" : "var"]);
        var s2 = new List<object?[]> { new object?[] { "AY", "SON WINDOWS GÜNCELLEMESİ BU AY OLAN SUNUCU", "SON .NET GÜNCELLEMESİ BU AY OLAN SUNUCU" } };
        s2.AddRange(r.SonAyDagilimi.Select(a => new object?[] { a.Ay, a.Windows, a.Net }));
        var s3 = new List<object?[]> { new object?[] { "SUNUCU", "AY", "TÜR", "KB", "ÜRÜN", "KURULUM" } };
        foreach (var s in r.Sunucular) foreach (var g in s.Gecmis) s3.Add([s.Host, g.Ay, g.Tur, g.Kb, g.Urun, T(g.Tarih)]);
        var s4 = new List<object?[]> { new object?[] { "BİLGİ" },
            new object?[] { $"Rapor: {r.Tarih:dd.MM.yyyy HH:mm} · seçilen ay {r.Ay}" },
            new object?[] { "Veri kaynağı: " + (r.Kaynak ?? "") },
            new object?[] { "Windows Update kurulum olaylarının mesajındaki 'yyyy-MM Cumulative Update / Security Monthly Quality Rollup for …' metninden ay okunur. Seçilen ayın ya da daha yeni bir ayın aylık güncellemesi kuruluysa 'aldı'. Önizleme (Preview) ve bant dışı (OOB) güncellemeler sayılmaz." },
            new object?[] { "'aylık yok': sunucunun Windows Update kurulum olayları geliyor (ör. Defender imza güncellemeleri) ama tabloda (son 13 ay) hiç aylık güncelleme kaydı yok — asıl incelenmesi gerekenler." },
            new object?[] { "'log yok': sunucu Splunk'a Windows logu gönderiyor ama hiç Windows Update kurulum olayı yok — büyük ihtimalle yalnız Security logu toplanıyor (System / WindowsUpdateClient logu gelmiyor); yama durumu bilinmiyor." } };
        var s5 = new List<object?[]> { new object?[] { "SUNUCU", "IP", "IP KAYNAĞI", "ERT'DE", "DOMAIN", "SEGMENT", "WINDOWS DURUMU", ".NET DURUMU", "SON LOG" } };
        s5.AddRange(r.Sunucular.Where(x => !VmDe(x.IpKaynak, x.OsKaynak))
            .Select(x => new object?[] { x.Host, string.Join(", ", x.Ipler), x.IpKaynak ?? "bulunamadı", x.ErtteYok ? "yok" : "var", x.Domain, x.Segment, x.Durum, x.NetDurum, T(x.SonLog) }));
        var s6 = new List<object?[]> { new object?[] { "MAKİNE", "SUNUCU AD STANDARDINA UYUYOR", "SON LOG", "WINDOWS DURUMU", ".NET DURUMU", "SON WINDOWS GÜNCELLEMESİ" } };
        s6.AddRange((r.EnvanterDisi ?? []).Select(x => new object?[] { x.Host, x.SunucuAdi ? "evet — sunucu ama envanterde yok" : "hayır (kullanıcı bilgisayarı olabilir)", T(x.SonLog), x.Durum, x.NetDurum,
            x.Windows is { } w ? $"{w.Ay} · {w.Kb}" : "" }));
        return Xlsx.Yaz([("Sunucular", s1), ("Aylara göre", s2), ("Güncelleme geçmişi", s3), ("MSY-ÇSY'de olmayan", s5), ("Envanterde olmayan", s6), ("Listede olmayan", LogsuzSayfa(r.Logsuz)), ("Bilgi", s4)]);
    }

    // ---- Nessus tanısı (kullanıcı: "bu mantığı yama kontrole koyabilir miyiz" → önce plugin adlarının biçimini görelim) ----
    // Tenable her Patch Tuesday için işletim sistemi / .NET başına plugin yayınlar; adında genelde ay ve KB geçer. Bulgu = o ayın güncellemesi EKSİK.
    // sumid özeti yalnız bulgusu olan plugin'leri listeler. Bu uç yalnız okur, bir şey yazmaz.
    static readonly string[] _ayAd = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];
    static readonly Regex _nAy = new(@"\b(January|February|March|April|May|June|July|August|September|October|November|December)\s+(20\d{2})\b", RegexOptions.IgnoreCase);
    static readonly Regex _nMs = new(@"\bKB\d{6,8}\b|Windows|Microsoft|\.NET", RegexOptions.IgnoreCase);
    public async Task<string> YamaNessusTaniAsync(string? ay, string? ip, CancellationToken ct)
    {
        var sb = new System.Text.StringBuilder();
        void S(string x) => sb.AppendLine(x);
        if (!nessus.Acik) return "Nessus tanımlı değil (Nessus:BaseUrl).";
        string secAy = ay is { Length: 7 } && Regex.IsMatch(ay, @"^\d{4}-\d{2}$") ? ay : VarsayilanAy(DateTime.Today);
        S($"YAMA KONTROL · NESSUS TANISI · {DateTime.Now:dd.MM.yyyy HH:mm} · seçili ay {secAy} · repolar {string.Join(", ", nessus.RepoListesi)} · son {nessus.AcikGun} gün (Zafiyet:NessusGun)");
        S("Plugin özeti yalnız BULGUSU OLAN plugin'leri listeler: bulgu = o güncelleme sunucuda EKSİK.");
        S("");
        var oz = await nessus.PluginOzetiAsync(ct);
        S($"Repodaki bulgulu plugin: {oz.Count:N0}");
        var ms = oz.Where(x => _nMs.IsMatch(x.Ad)).ToList();
        var ayli = ms.Select(x => (x, m: _nAy.Match(x.Ad))).Where(t => t.m.Success)
            .Select(t => (t.x, Ay: $"{t.m.Groups[2].Value}-{Array.FindIndex(_ayAd, a => a.Equals(t.m.Groups[1].Value, StringComparison.OrdinalIgnoreCase)) + 1:00}")).ToList();
        S($"Microsoft / Windows / .NET / KB geçen: {ms.Count:N0} · adında 'Ay Yıl' geçen: {ayli.Count:N0}");
        S("");
        S("== AYLARA GÖRE (adında ay geçen Microsoft plugin'leri) ==");
        foreach (var g in ayli.GroupBy(t => t.Ay).OrderByDescending(g => g.Key).Take(18))
            S($"  {g.Key}: {g.Count(),4} plugin · toplam {g.Sum(t => t.x.Host),7:N0} sunucu bulgusu");
        S("");
        S($"== {secAy} AYININ PLUGIN'LERİ (sunucu sayısına göre) ==");
        foreach (var (x, _) in ayli.Where(t => t.Ay == secAy).OrderByDescending(t => t.x.Host))
            S($"  {x.Id,-7} {x.Host,6:N0} sunucu · {x.Ad}");
        S("");
        S("== ADINDA AY GEÇMEYEN, KB GEÇEN İLK 40 PLUGIN (başka ad biçimi var mı) ==");
        foreach (var x in ms.Where(x => !_nAy.IsMatch(x.Ad) && Regex.IsMatch(x.Ad, @"\bKB\d{6,8}\b")).OrderByDescending(x => x.Host).Take(40))
            S($"  {x.Id,-7} {x.Host,6:N0} sunucu · {x.Ad}");
        S("");
        S("== 'MISSING' / 'SUMMARY' / 'REBOOT' GEÇEN MICROSOFT PLUGIN'LERİ ==");
        foreach (var x in ms.Where(x => Regex.IsMatch(x.Ad, @"missing|summary|reboot|restart", RegexOptions.IgnoreCase)).OrderByDescending(x => x.Host).Take(20))
            S($"  {x.Id,-7} {x.Host,6:N0} sunucu · {x.Ad}");
        S("");
        try
        {
            var (k, kesik) = await nessus.PluginKayitlariAsync([19506], null, null, nessus.AcikGun, Math.Max(1, U.GetValue("NessusMaxSayfa", 40)), null, ct);
            var kim = k.Where(x => Regex.IsMatch(x.Metin, @"Credentialed checks\s*:\s*yes", RegexOptions.IgnoreCase)).Select(x => x.Ip).Distinct().Count();
            var hepsi = k.Select(x => x.Ip).Distinct().Count();
            S($"== KİMLİKLİ TARAMA (plugin 19506, son {nessus.AcikGun} gün) == {hepsi:N0} IP tarandı · {kim:N0} IP kimlikli (Credentialed checks : yes){(kesik ? " · SAYFA SINIRINDA KESİLDİ" : "")}");
        }
        catch (Exception ex) when (ex is not OperationCanceledException) { S("Kimlikli tarama listesi okunamadı: " + ex.Message); }
        if (ip is { Length: > 0 } && LookupQuery.TryParseIpv4(ip.Trim(), out var tip))
        {
            S("");
            S($"== {tip} İÇİN MICROSOFT BULGULARI ==");
            var (hl, _) = await nessus.HamBulgularAsync([tip], ct);
            foreach (var x in hl.Where(x => _nMs.IsMatch(x.PluginAd) || x.PluginId == "19506").OrderByDescending(x => x.Son).Take(60))
                S($"  {x.PluginId,-7} seviye {x.Seviye} · son {DateTimeOffset.FromUnixTimeSeconds(x.Son).LocalDateTime:dd.MM.yyyy} · {x.PluginAd}");
            if (hl.Count == 0) S("  (bu IP için son günlerde hiç bulgu yok — taranmamış olabilir)");
        }
        return sb.ToString();
    }
}
