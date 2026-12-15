using System.Collections.Concurrent;
using System.Globalization;
using System.IO.Compression;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Data.SqlClient;

// DMZ sayfası (wwwroot/dmz.html; kullanıcı: "DMZ deyince neden farklı şeyler anlıyoruz, nasıl tekilleşir" → "bir DMZ sayfası yapalım, dış tarafa dokunmadan").
// İLK SÜRÜM zon adına bakıyordu (zonu DMZ diye işaretle) — kullanıcı: "zonların adı zone_<ağ adresi>, neye göre işaretlerim" → zon adı anlam taşımıyor.
// TEK TANIM (kullanıcıyla, Splunk'ta doğrulanan cihaz rolleri): segmentin KAPISI = kendi ağ adresini taşıyan zonun (zone_<ağ>[_maske]) tanımlı olduğu
// Palo Alto cihazı (dvc_name). Kapı HOSTING firewall'undaysa (internetten gelen trafiği karşılayan; müşteri yolu İnternet → ACCESS (Check Point) → HOSTING → DMZ)
// segment DMZ; CORE / SECCORE → İç, TEST → Test, ACCESS → Erişim (Dmz:CihazRolleri). Diğer cihazlarda IP geçiş zonlarında görünür, kapı sayılmaz.
// KARŞILAŞTIRMA (yalnız gösterilir): adında "dmz" geçiyor mu (EPG / AP / açıklama), Nessus DMZ asset'i (Zafiyet:DmzAsset), dış erişimin ad kuralı
// (DisErisimService.Sinifla). Dış erişim sayfalarına / tablolarına DOKUNMAZ. Tarama arka planda, sonuç DF_DMZ_TARAMA (gzip JSON), yoksa bellekte.
// DF_DMZ_ZON (zon kararları) artık sınıflamada kullanılmıyor (uç /api/dmz/zon duruyor).

record DmzCihaz(string Ad, string Rol, int Ip, int Segment, int AdindaDmz, long Oturum);
record DmzKapi(string Fw, string Rol, int Ip);
record DmzSegmentZon(string Zon, int Ip, bool Dmz);
record DmzSegment(string Ad, List<string> Cidrler, string? Vlan, string? Domain, string? Epg, int ErtSunucu, int GorulenIp, List<DmzSegmentZon> Zonlar,
    string Firewall, bool? Nessus, int NessusIp, string? AdKurali, string? AdKaynak, bool Uyumsuz, string? UyumNot, string? DisAcik,
    bool AdindaDmz, List<DmzKapi> Kapi);
record DmzIp(string Ip, string? Sunucu, List<string> Zonlar, bool Dmz, string? Uygulama, bool Nessus, string? Kapi);
record DmzRapor(DateTime? TaramaTarih, int TaramaGun, int TaramaSatir, string? TaramaKaynak, List<DmzCihaz> Cihazlar, List<DmzSegment> Segmentler,
    List<string> Uyarilar, string? NessusDurum, DmzIs? Is);
sealed class DmzIs
{
    public DateTime Basladi { get; init; } = DateTime.Now; public DateTime? Bitti { get; set; }
    public string Durum { get; set; } = "çalışıyor"; public string? Hata { get; set; } public string? Kullanici { get; init; }
}
record DmzZonKarar(string Zon, bool? Dmz, string? Not);

sealed class DmzService(IConfiguration cfg, EnvanterService envanter, IHttpClientFactory factory, DisErisimService dis, ILogger<DmzService> log)
{
    IConfigurationSection D => cfg.GetSection("Dmz");
    static string T(string? t, string v) => t is { Length: > 0 } && Regex.IsMatch(t, @"^[\w\.\[\]\-]+$") ? t : v;
    string Baglanti => D["Baglanti"] is { Length: > 0 } b ? b : cfg.GetConnectionString("Envanter") ?? throw new InvalidOperationException("ConnectionStrings:Envanter tanımlı değil.");
    string TTarama => T(D["TaramaTablosu"], "dbo.DF_DMZ_TARAMA");
    string TZon => T(D["ZonTablosu"], "dbo.DF_DMZ_ZON");
    string[] AdIfadeleri => (D.GetSection("AdIfadeleri").Get<string[]>() ?? D.GetSection("ZonIfadeleri").Get<string[]>()) is { Length: > 0 } z
        ? z.Select(x => x.ToLowerInvariant()).ToArray() : ["dmz"];
    static string Alan(string? a, string v) => a is { Length: > 0 } && Regex.IsMatch(a, @"^[A-Za-z0-9_\.]+$") ? a : v;

    // ---- cihaz rolü (dvc_name'de geçen ifade, sırayla; ilk eşleşen) ----
    sealed record RolKural(string Desen, string Rol);
    static readonly RolKural[] VarsayilanRoller =
        [new("SECCORE", "İç"), new("HOSTING", "DMZ"), new("ACCESS", "Erişim"), new("TEST", "Test"), new("CORE", "İç")];
    RolKural[] Roller => D.GetSection("CihazRolleri").Get<RolKural[]>() is { Length: > 0 } r ? r : VarsayilanRoller;
    string Rol(string fw) => Roller.FirstOrDefault(r => r.Desen is { Length: > 0 } && fw.Contains(r.Desen, StringComparison.OrdinalIgnoreCase))?.Rol ?? "bilinmiyor";

    // ---- zon adındaki ağ adresi: zone_10.1.2.0, Zone_10.1.2.0_24, zone-10.1.2.0 24, zone_10_1_2_0 … ----
    static readonly Regex _zonAg = new(@"(?<!\d)(\d{1,3})[._:\-](\d{1,3})[._:\-](\d{1,3})[._:\-](\d{1,3})(?!\d)(?:[_/\- ]+(\d{1,2})(?!\d))?", RegexOptions.Compiled);
    internal static (uint Ag, int? Maske)? ZonAg(string zon)
    {
        var m = _zonAg.Match(zon);
        if (!m.Success) return null;
        var o = Enumerable.Range(1, 4).Select(i => int.Parse(m.Groups[i].Value)).ToArray();
        if (o.Any(x => x > 255)) return null;
        uint ag = (uint)(o[0] << 24 | o[1] << 16 | o[2] << 8 | o[3]);
        int? mk = m.Groups[5].Success && int.Parse(m.Groups[5].Value) is var k and >= 8 and <= 32 ? k : null;
        return (ag, mk);
    }
    // zon bu IP'nin kendi zonu mu: zonun ağı + maskesi IP'yi kapsıyor ya da (maske yoksa) zonun adresi IP'nin segmentinin ağ adresi
    internal static bool KendiZonu(string zon, string ip, string? segmentCidr)
    {
        if (ZonAg(zon) is not { } z || !EnvanterSnapshot.TryToUInt(ip, out uint a)) return false;
        if (z.Maske is { } mk) return (a & EnvanterSnapshot.Mask(mk)) == (z.Ag & EnvanterSnapshot.Mask(mk));
        return segmentCidr != null && EnvanterSnapshot.TryParseCidr(segmentCidr, out uint net, out _) && net == z.Ag;
    }

    // ---- firewall taraması (zon × IP × oturum) ----
    sealed record Satir(string Zon, string Ip, long Oturum, string? Fw = null);
    List<Satir>? _veri; DateTime? _veriTarih; int _veriGun; string? _veriKaynak;
    DmzIs? _is; readonly object _kilit = new();

    public DmzIs Baslat(string? kullanici)
    {
        lock (_kilit)
        {
            if (_is is { Bitti: null }) return _is;
            var j = new DmzIs { Kullanici = kullanici };
            _is = j;
            _ = Task.Run(async () =>
            {
                try { await TaraAsync(j, CancellationToken.None); j.Durum = "bitti"; }
                catch (Exception ex) { j.Durum = "hata"; j.Hata = ex.Message; log.LogWarning(ex, "DMZ taraması"); }
                finally { j.Bitti = DateTime.Now; }
            });
            return j;
        }
    }
    public DmzIs? Is => _is;

    async Task TaraAsync(DmzIs j, CancellationToken ct)
    {
        var f = cfg.GetSection("Dmz:Alanlar");
        string idx = Alan(D["Index"] ?? cfg["Firewall:Index"], "fw_paloalto");
        string di = Alan(f["DestIp"], "dest_ip"), dz = Alan(f["DestZone"], "dest_zone"), si = Alan(f["SrcIp"], "src_ip"), sz = Alan(f["SrcZone"], "src_zone");
        string dv = Alan(f["Device"] ?? cfg["Firewall:Alanlar:Device"], "dvc_name");
        int gun = Math.Clamp(D.GetValue("Gun", 1), 1, 30);
        var bit = DateTimeOffset.Now; var bas = bit.AddDays(-gun);
        // cihaz|IP|zon: hedef tarafı (dest_ip ← dest_zone) + kaynak tarafı (src_ip ← src_zone). mvexpand YOK: stats çok değerli alanı kendisi açar
        // ve sayımı indexer'larda yapar (ilk sürüm mvexpand'le 15 dk'yı aşıyordu).
        string spl = $"""
            search index={idx} earliest=-{gun}d {dv}=*
            | fields {dv} {di} {dz} {si} {sz}
            | eval p=mvappend(if(isnotnull({di}) AND isnotnull({dz}), {dv}."|".{di}."|".{dz}, null()), if(isnotnull({si}) AND isnotnull({sz}), {dv}."|".{si}."|".{sz}, null()))
            | stats count as oturum by p
            """;
        var sure = TimeSpan.FromSeconds(Math.Clamp(D.GetValue("SureSaniye", 900), 60, 3600));
        var r = await SplunkService.ExportAsync(spl, new LookupQuery("0.0.0.0", bas, bit), cfg, factory.CreateClient("splunk"), ct, "DMZ: firewall zonları", sure);
        var l = new List<Satir>();
        foreach (var row in r.Rows)
        {
            var p = (row.GetValueOrDefault("p") ?? "").Split('|', 3);
            if (p.Length != 3) continue;
            string fw = p[0].Trim(), ip = p[1].Trim(), zon = p[2].Trim();
            if (zon.Length == 0 || fw.Length == 0 || !LookupQuery.TryParseIpv4(ip, out _)) continue;
            l.Add(new Satir(zon, ip, long.TryParse(row.GetValueOrDefault("oturum"), out var n) ? n : 0, fw));
        }
        string? not = r.Messages.FirstOrDefault(m => m.StartsWith("WARN") || m.StartsWith("ERROR"));
        if (l.Count == 0) throw new InvalidOperationException("Firewall logunda zon bilgisi bulunamadı" + (not != null ? $" ({not})" : "") +
            $" — index={idx}, alanlar {dv}, {di}/{dz}, {si}/{sz} (Dmz:Alanlar ile değiştirilebilir).");
        (_veri, _veriTarih, _veriGun, _veriKaynak) = (l, DateTime.Now, gun, $"index={idx} · {dv} · {dz} / {sz}" + (not != null ? " · " + not : ""));
        await KaydetAsync(ct);
    }

    async Task KaydetAsync(CancellationToken ct)
    {
        try
        {
            using var ms = new MemoryStream();
            await using (var gz = new GZipStream(ms, CompressionLevel.SmallestSize, true))
                await JsonSerializer.SerializeAsync(gz, _veri, cancellationToken: ct);
            await using var c = new SqlConnection(Baglanti); await c.OpenAsync(ct);
            await using var cmd = new SqlCommand($"""
                MERGE {TTarama} AS h USING (SELECT 1 AS ID) AS y ON h.ID = y.ID
                WHEN MATCHED THEN UPDATE SET VERI = @v, TARIH = @t, GUN = @g, SATIR = @s, KAYNAK = @k
                WHEN NOT MATCHED THEN INSERT (ID, VERI, TARIH, GUN, SATIR, KAYNAK) VALUES (1, @v, @t, @g, @s, @k);
                """, c);
            cmd.Parameters.AddWithValue("@v", ms.ToArray()); cmd.Parameters.AddWithValue("@t", _veriTarih!.Value); cmd.Parameters.AddWithValue("@g", _veriGun);
            cmd.Parameters.AddWithValue("@s", _veri!.Count); cmd.Parameters.AddWithValue("@k", (object?)_veriKaynak ?? DBNull.Value);
            await cmd.ExecuteNonQueryAsync(ct);
        }
        catch (SqlException ex) { log.LogWarning("DMZ taraması kaydedilemedi ({T}): {M}", TTarama, ex.Message); }
    }

    async Task<string?> YukleAsync(CancellationToken ct)
    {
        if (_veri != null) return null;
        try
        {
            await using var c = new SqlConnection(Baglanti); await c.OpenAsync(ct);
            await using var cmd = new SqlCommand($"SELECT VERI, TARIH, GUN, KAYNAK FROM {TTarama} WHERE ID = 1", c);
            await using var rd = await cmd.ExecuteReaderAsync(ct);
            if (!await rd.ReadAsync(ct)) return null;
            using var gz = new GZipStream(new MemoryStream((byte[])rd.GetValue(0)), CompressionMode.Decompress);
            _veri = await JsonSerializer.DeserializeAsync<List<Satir>>(gz, cancellationToken: ct);
            _veriTarih = rd.GetDateTime(1); _veriGun = rd.IsDBNull(2) ? 1 : rd.GetInt32(2); _veriKaynak = rd.IsDBNull(3) ? null : rd.GetString(3);
            return null;
        }
        catch (SqlException ex) when (ex.Number == 208) { return $"{TTarama} yok — sql/dmz.sql çalıştırılmadı; tarama yalnız bellekte tutulur."; }
    }

    // ---- zon kararları ----
    async Task<(Dictionary<string, (bool Dmz, string? Not, string? Kim, DateTime? Tarih)> K, string? Uyari)> KararlarAsync(CancellationToken ct)
    {
        var d = new Dictionary<string, (bool, string?, string?, DateTime?)>(StringComparer.OrdinalIgnoreCase);
        try
        {
            await using var c = new SqlConnection(Baglanti); await c.OpenAsync(ct);
            await using var cmd = new SqlCommand($"SELECT ZON, DMZ, NOT_METNI, GUNCELLEYEN, TARIH FROM {TZon}", c);
            await using var rd = await cmd.ExecuteReaderAsync(ct);
            while (await rd.ReadAsync(ct))
                d[rd.GetString(0)] = (rd.GetBoolean(1), rd.IsDBNull(2) ? null : rd.GetString(2), rd.IsDBNull(3) ? null : rd.GetString(3), rd.IsDBNull(4) ? null : rd.GetDateTime(4));
            return (d, null);
        }
        catch (SqlException ex) when (ex.Number == 208) { return (d, $"{TZon} yok — zon kararları kaydedilemez (sql/dmz.sql)."); }
    }
    public async Task KararYazAsync(DmzZonKarar k, string? kullanici, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(k.Zon)) throw new InvalidOperationException("Zon adı boş.");
        await using var c = new SqlConnection(Baglanti); await c.OpenAsync(ct);
        await using var cmd = new SqlCommand(k.Dmz == null
            ? $"DELETE {TZon} WHERE ZON = @z"
            : $"""
               MERGE {TZon} AS h USING (SELECT @z AS ZON) AS y ON h.ZON = y.ZON
               WHEN MATCHED THEN UPDATE SET DMZ = @d, NOT_METNI = @n, GUNCELLEYEN = @u, TARIH = SYSDATETIME()
               WHEN NOT MATCHED THEN INSERT (ZON, DMZ, NOT_METNI, GUNCELLEYEN, TARIH) VALUES (@z, @d, @n, @u, SYSDATETIME());
               """, c);
        cmd.Parameters.AddWithValue("@z", k.Zon.Trim());
        cmd.Parameters.AddWithValue("@d", (object?)k.Dmz ?? DBNull.Value);
        cmd.Parameters.AddWithValue("@n", (object?)k.Not ?? DBNull.Value);
        cmd.Parameters.AddWithValue("@u", (object?)kullanici ?? DBNull.Value);
        try { await cmd.ExecuteNonQueryAsync(ct); }
        catch (SqlException ex) when (ex.Number == 208) { throw new InvalidOperationException($"{TZon} yok — önce sql/dmz.sql çalıştırın."); }
        log.LogInformation("DMZ zon kararı: {Zon} = {Dmz} ({K})", k.Zon, k.Dmz, kullanici);
    }

    // ---- rapor ----
    // IP → kapı cihazları (kendi zonunun görüldüğü cihazlar); IP → (cihaz: zon) listesi
    (Dictionary<string, HashSet<string>> Kapi, Dictionary<string, List<string>> Zon) KapiHaritasi(List<Satir> veri, EnvanterSnapshot env)
    {
        var kapi = new Dictionary<string, HashSet<string>>(); var zon = new Dictionary<string, List<string>>();
        foreach (var g in veri.GroupBy(x => x.Ip))
        {
            var seg = env.FindSegment(g.Key)?.Cidr;
            var k = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var x in g) if (x.Fw != null && KendiZonu(x.Zon, x.Ip, seg)) k.Add(x.Fw);
            kapi[g.Key] = k;
            zon[g.Key] = g.Select(x => x.Fw != null ? $"{x.Fw}: {x.Zon}" : x.Zon).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        }
        return (kapi, zon);
    }
    bool AdindaDmz(SegmentInfo s)
    {
        var ifade = AdIfadeleri;
        return new[] { s.EpgName, s.ApplicationProfile, s.Description, s.Label }.Any(x => x is { Length: > 0 } && ifade.Any(i => x.Contains(i, StringComparison.OrdinalIgnoreCase)));
    }

    public async Task<DmzRapor> RaporAsync(CancellationToken ct)
    {
        var uyari = new List<string>();
        if (await YukleAsync(ct) is { } u1) uyari.Add(u1);
        var env = await envanter.GetAsync(false, ct);
        var (nessus, nHata) = await dis.DmzIcerirAsync(ct);
        Dictionary<string, string> acik = new();
        try { acik = UcmdbService.DisAcikHarita(await dis.ListeAsync(1, ct), env, Math.Max(1, cfg.GetValue("DisErisim:AcikGun", 30))); }
        catch (Exception ex) when (ex is not OperationCanceledException) { uyari.Add("İnternete açıklık okunamadı: " + ex.Message); }

        var veri = (_veri ?? []).Where(x => env.FindSegment(x.Ip) != null).ToList();   // yalnız envanterdeki segmentlerin IP'leri (iç)
        if (_veri is { Count: > 0 } && _veri.All(x => x.Fw == null))
            uyari.Add("Kayıtlı tarama eski biçimde (firewall cihazı yok) — kapı bulunamaz, \"Firewall'dan tara\" ile yeniden tarayın.");
        var (kapi, ipZon) = KapiHaritasi(veri, env);

        // segmentler (aynı adlı segmentler tek segment)
        var ertBySeg = env.HostIps.Where(ip => env.FindSegment(ip) != null).GroupBy(ip => env.FindSegment(ip)!.Label).ToDictionary(g => g.Key, g => g.ToList());
        var ipBySeg = ipZon.Keys.GroupBy(ip => env.FindSegment(ip)!.Label).ToDictionary(g => g.Key, g => g.ToList());
        var veriBySeg = veri.GroupBy(x => env.FindSegment(x.Ip)!.Label).ToDictionary(g => g.Key, g => g.ToList());
        var segler = new List<DmzSegment>();
        foreach (var g in env.Segments.GroupBy(s => s.Label))
        {
            var s0 = g.First();
            var ipler = ipBySeg.GetValueOrDefault(g.Key) ?? [];
            var kl = ipler.SelectMany(ip => kapi[ip].Select(f => (ip, f))).GroupBy(x => x.f, StringComparer.OrdinalIgnoreCase)
                .Select(x => new DmzKapi(x.Key, Rol(x.Key), x.Select(y => y.ip).Distinct().Count())).OrderByDescending(x => x.Ip).ToList();
            var zl = (veriBySeg.GetValueOrDefault(g.Key) ?? []).Where(x => kapi[x.Ip].Contains(x.Fw ?? "")).GroupBy(x => $"{x.Fw}: {x.Zon}", StringComparer.OrdinalIgnoreCase)
                .Select(x => new DmzSegmentZon(x.Key, x.Select(y => y.Ip).Distinct().Count(), Rol(x.First().Fw!) == "DMZ")).OrderByDescending(x => x.Ip).ToList();
            var roller = kl.Select(k => k.Rol).Distinct().ToList();
            string fw = ipler.Count == 0 ? "trafik yok" : roller.Count == 0 ? "kapı bulunamadı"
                : roller.Contains("DMZ") ? (roller.Count == 1 ? "DMZ" : "karışık") : roller.Count == 1 ? roller[0] : "karışık";
            var tumIp = ipler.Concat(ertBySeg.GetValueOrDefault(g.Key) ?? []).Distinct().ToList();
            int nIp = nessus == null ? 0 : tumIp.Count(nessus);
            bool? nDmz = nessus == null ? null : nIp > 0;
            var ag = s0.Cidr.Split('/')[0];
            var (sinif, kaynak) = dis.Sinifla(tumIp.FirstOrDefault() ?? ag, s0.EpgName, s0.Domain);
            bool adDmz = sinif == "DMZ", adinda = g.Any(AdindaDmz);
            bool fwDmz = fw == "DMZ", fwBilinen = fw is not ("trafik yok" or "kapı bulunamadı" or "karışık");
            var notlar = new List<string>();
            if (fwBilinen && adinda != fwDmz) notlar.Add(fwDmz ? "kapısı HOSTING'de, adında DMZ yok" : $"adında DMZ var, kapısı {fw} ({string.Join(", ", kl.Select(k => k.Fw))})");
            if (fwBilinen && nDmz is { } nd && nd != fwDmz) notlar.Add(fwDmz ? "Nessus DMZ listesinde yok" : "Nessus DMZ listesinde");
            if (fwBilinen && adDmz != fwDmz && adDmz != adinda) notlar.Add(fwDmz ? "ad kuralı DMZ demiyor" : $"ad kuralı DMZ diyor ({kaynak})");
            var acikIp = tumIp.Where(acik.ContainsKey).ToList();
            segler.Add(new DmzSegment(g.Key, g.Select(s => s.Cidr).Distinct().ToList(), s0.Vlan, s0.Domain, s0.EpgName, ertBySeg.GetValueOrDefault(g.Key)?.Count ?? 0,
                ipler.Count, zl, fw, nDmz, nIp, sinif, kaynak, notlar.Count > 0, notlar.Count > 0 ? string.Join(" · ", notlar) : null,
                acikIp.Count > 0 ? $"{acikIp.Count} IP internete açık (ör. {acikIp[0]})" : null, adinda, kl));
        }
        string[] sira = ["DMZ", "karışık", "Erişim", "Test", "İç", "kapı bulunamadı", "trafik yok"];
        int Sira(string f) => Array.IndexOf(sira, f) is var i and >= 0 ? i : 4;
        segler = [.. segler.OrderBy(s => Sira(s.Firewall)).ThenByDescending(s => s.Uyumsuz).ThenByDescending(s => s.GorulenIp).ThenBy(s => s.Ad)];

        // firewall cihazları: kapısı o cihazda olan IP / segment, adında DMZ geçen segment
        var segAdinda = segler.ToDictionary(s => s.Ad, s => s.AdindaDmz);
        var cihazlar = veri.Where(x => x.Fw != null).GroupBy(x => x.Fw!, StringComparer.OrdinalIgnoreCase).Select(g =>
        {
            var ipler = g.Select(x => x.Ip).Where(ip => kapi[ip].Contains(g.Key)).Distinct().ToList();
            var sl = ipler.Select(ip => env.FindSegment(ip)!.Label).Distinct().ToList();
            return new DmzCihaz(g.Key, Rol(g.Key), ipler.Count, sl.Count, sl.Count(x => segAdinda.GetValueOrDefault(x)), g.Sum(x => x.Oturum));
        }).OrderBy(c => c.Rol == "DMZ" ? 0 : 1).ThenByDescending(c => c.Segment).ToList();
        if (_veri == null) uyari.Add("Henüz firewall taraması yok — \"Firewall'dan tara\"ya basın.");
        else if (cihazlar.Count > 0 && cihazlar.All(c => c.Segment == 0))
            uyari.Add("Hiçbir zon adında segmentin ağ adresi bulunamadı — zon adları beklenen biçimde değil (zone_<ağ adresi>); örnek zon adlarını iletin.");
        return new DmzRapor(_veriTarih, _veriGun, _veri?.Count ?? 0, _veriKaynak, cihazlar, segler, uyari, nHata, _is);
    }

    public async Task<List<DmzIp>> SegmentIpAsync(string ad, CancellationToken ct)
    {
        await YukleAsync(ct);
        var env = await envanter.GetAsync(false, ct);
        var (nessus, _) = await dis.DmzIcerirAsync(ct);
        var veri = (_veri ?? []).Where(x => env.FindSegment(x.Ip)?.Label == ad).ToList();
        var (kapi, zon) = KapiHaritasi(veri, env);
        var ipler = zon.Keys.Concat(env.HostIps.Where(ip => env.FindSegment(ip)?.Label == ad)).Distinct();
        return ipler.Select(ip =>
        {
            var apps = env.AppsOnIp(ip).ToList();
            var z = zon.GetValueOrDefault(ip) ?? [];
            var k = kapi.GetValueOrDefault(ip) ?? [];
            return new DmzIp(ip, apps.Select(a => a.UnixName).FirstOrDefault(n => !string.IsNullOrWhiteSpace(n)), z, k.Any(f => Rol(f) == "DMZ"),
                apps.Select(a => a.AppName).FirstOrDefault(a => !string.IsNullOrWhiteSpace(a) && !env.IsSystemApp(a)), nessus?.Invoke(ip) ?? false,
                k.Count > 0 ? string.Join(", ", k.Select(f => $"{f} ({Rol(f)})")) : null);
        }).OrderBy(x => x.Zonlar.Count == 0).ThenBy(x => x.Ip, StringComparer.Ordinal).Take(1000).ToList();
    }

    public static byte[] Excel(DmzRapor r)
    {
        var s1 = new List<object?[]> { new object?[] { "SEGMENT", "CIDR", "VLAN", "DOMAIN", "EPG", "KAPIYA GÖRE", "KAPI FIREWALL (IP)", "ADINDA DMZ", "KENDİ ZONLARI", "GÖRÜLEN IP", "ERT SUNUCU",
            "NESSUS DMZ LİSTESİ", "AD KURALI (DIŞ ERİŞİM)", "UYUMSUZLUK", "İNTERNETE AÇIK" } };
        foreach (var s in r.Segmentler)
            s1.Add([s.Ad, string.Join(", ", s.Cidrler), s.Vlan, s.Domain, s.Epg, s.Firewall, string.Join(" · ", s.Kapi.Select(k => $"{k.Fw} [{k.Rol}] ({k.Ip})")),
                s.AdindaDmz ? "evet" : "hayır", string.Join(" · ", s.Zonlar.Select(z => $"{z.Zon} ({z.Ip})")),
                s.GorulenIp, s.ErtSunucu, s.Nessus is null ? "bilinmiyor" : s.Nessus.Value ? $"evet ({s.NessusIp} IP)" : "hayır",
                s.AdKurali is { } a ? $"{a} ({s.AdKaynak})" : "", s.UyumNot, s.DisAcik]);
        var s2 = new List<object?[]> { new object?[] { "FIREWALL", "ROL", "KAPISI BU CİHAZDA OLAN SEGMENT", "ADINDA DMZ GEÇEN", "IP", "OTURUM" } };
        s2.AddRange(r.Cihazlar.Select(c => new object?[] { c.Ad, c.Rol, c.Segment, c.AdindaDmz, c.Ip, c.Oturum }));
        var s3 = new List<object?[]> { new object?[] { "BİLGİ" },
            new object?[] { $"Firewall taraması: {r.TaramaTarih:dd.MM.yyyy HH:mm} · son {r.TaramaGun} gün · {r.TaramaSatir:N0} cihaz × IP × zon satırı · {r.TaramaKaynak}" },
            new object?[] { "TEK TANIM: segmentin kapısı = kendi ağ adresini taşıyan zonun (zone_<ağ adresi>) tanımlı olduğu Palo Alto cihazı. Kapı HOSTING firewall'undaysa DMZ; CORE → İç, TEST → Test, ACCESS → Erişim." },
            new object?[] { "Yol: İnternet → ACCESS (banka EV: Check Point) → HOSTING (Palo Alto) → DMZ sunucusu. Diğer firewall'larda IP geçiş zonlarında görünür, kapı sayılmaz." },
            new object?[] { "Adında DMZ, Nessus DMZ listesi ve ad kuralı (dış erişim sayfasının sınıflaması) yalnız karşılaştırma içindir." },
            new object?[] { "DMZ'de olmak (nerede durduğu) ile internete açık olmak (son 30 günde internetten erişilmiş mi) ayrı bilgilerdir." } };
        return Xlsx.Yaz([("Segmentler", s1), ("Firewall cihazları", s2), ("Bilgi", s3)]);
    }
}
