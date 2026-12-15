using System.Collections.Concurrent;
using System.Globalization;
using System.IO.Compression;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Data.SqlClient;

// DMZ sayfası (wwwroot/dmz.html; kullanıcı: "DMZ deyince neden farklı şeyler anlıyoruz, nasıl tekilleşir" → "bir DMZ sayfası yapalım, dış tarafa dokunmadan";
// kararlar: kaynak FIREWALL ZONU, mevcut tanımlarla KARŞILAŞTIRMA gösterilsin).
// TEK TANIM: Palo Alto loglarında bir IP'nin bulunduğu zon = ona giden trafiğin hedef zonu (dest_zone) ve ondan çıkan trafiğin kaynak zonu (src_zone).
// Zonun DMZ olup olmadığı: sayfada kullanıcının kararı (DF_DMZ_ZON), karar yoksa adında Dmz:ZonIfadeleri (dmz) geçiyor mu. Segment (KonsolideSegmentler4, ada göre)
// sınıfı: görülen IP'lerinin hepsi DMZ zonunda → DMZ, hiçbiri → İç, ikisi de → Karışık, trafik yok → bilinmiyor.
// KARŞILAŞTIRMA (yalnız gösterilir, karar vermez): Nessus DMZ asset'i (Zafiyet:DmzAsset), dış erişimin ad kuralı (DisErisimService.Sinifla: EPG dmz / domain host-acc /
// IP önekleri). Dış erişim sayfalarına / tablolarına DOKUNMAZ; yalnız okur. Firewall taraması arka planda, sonuç DF_DMZ_TARAMA (gzip JSON), yoksa bellekte.

record DmzZon(string Zon, int Ip, long Oturum, int Segment, bool Dmz, string Kaynak, string? Not, string? Guncelleyen, DateTime? Tarih);
record DmzSegmentZon(string Zon, int Ip, bool Dmz);
record DmzSegment(string Ad, List<string> Cidrler, string? Vlan, string? Domain, string? Epg, int ErtSunucu, int GorulenIp, List<DmzSegmentZon> Zonlar,
    string Firewall, bool? Nessus, int NessusIp, string? AdKurali, string? AdKaynak, bool Uyumsuz, string? UyumNot, string? DisAcik);
record DmzIp(string Ip, string? Sunucu, List<string> Zonlar, bool Dmz, string? Uygulama, bool Nessus);
record DmzRapor(DateTime? TaramaTarih, int TaramaGun, int TaramaSatir, string? TaramaKaynak, List<DmzZon> Zonlar, List<DmzSegment> Segmentler,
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
    string[] ZonIfadeleri => D.GetSection("ZonIfadeleri").Get<string[]>() is { Length: > 0 } z ? z.Select(x => x.ToLowerInvariant()).ToArray() : ["dmz"];
    static string Alan(string? a, string v) => a is { Length: > 0 } && Regex.IsMatch(a, @"^[A-Za-z0-9_\.]+$") ? a : v;

    // ---- firewall taraması (zon × IP × oturum) ----
    sealed record Satir(string Zon, string Ip, long Oturum);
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
        int gun = Math.Clamp(D.GetValue("Gun", 1), 1, 30);
        var bit = DateTimeOffset.Now; var bas = bit.AddDays(-gun);
        // hedef tarafı (dest_ip ← dest_zone) + kaynak tarafı (src_ip ← src_zone): sunucunun kendi başlattığı trafik de zonunu gösterir
        string spl = $"""
            search index={idx} earliest=-{gun}d
            | eval p=mvappend(if(isnotnull({di}) AND isnotnull({dz}), {di}."|".{dz}, null()), if(isnotnull({si}) AND isnotnull({sz}), {si}."|".{sz}, null()))
            | fields p
            | mvexpand p
            | stats count as oturum by p
            """;
        var sure = TimeSpan.FromSeconds(Math.Clamp(D.GetValue("SureSaniye", 900), 60, 3600));
        var r = await SplunkService.ExportAsync(spl, new LookupQuery("0.0.0.0", bas, bit), cfg, factory.CreateClient("splunk"), ct, "DMZ: firewall zonları", sure);
        var l = new List<Satir>();
        foreach (var row in r.Rows)
        {
            var p = row.GetValueOrDefault("p") ?? ""; int i = p.LastIndexOf('|');
            if (i <= 0) continue;
            string ip = p[..i].Trim(), zon = p[(i + 1)..].Trim();
            if (zon.Length == 0 || !LookupQuery.TryParseIpv4(ip, out _)) continue;
            l.Add(new Satir(zon, ip, long.TryParse(row.GetValueOrDefault("oturum"), out var n) ? n : 0));
        }
        string? not = r.Messages.FirstOrDefault(m => m.StartsWith("WARN") || m.StartsWith("ERROR"));
        if (l.Count == 0) throw new InvalidOperationException("Firewall logunda zon bilgisi bulunamadı" + (not != null ? $" ({not})" : "") +
            $" — index={idx}, alanlar {di}/{dz}, {si}/{sz} (Dmz:Alanlar ile değiştirilebilir).");
        (_veri, _veriTarih, _veriGun, _veriKaynak) = (l, DateTime.Now, gun, $"index={idx} · {dz} / {sz}" + (not != null ? " · " + not : ""));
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
    public async Task<DmzRapor> RaporAsync(CancellationToken ct)
    {
        var uyari = new List<string>();
        if (await YukleAsync(ct) is { } u1) uyari.Add(u1);
        var (kar, u2) = await KararlarAsync(ct);
        if (u2 != null) uyari.Add(u2);
        var env = await envanter.GetAsync(false, ct);
        var (nessus, nHata) = await dis.DmzIcerirAsync(ct);
        Dictionary<string, string> acik = new();
        try { acik = UcmdbService.DisAcikHarita(await dis.ListeAsync(1, ct), env, Math.Max(1, cfg.GetValue("DisErisim:AcikGun", 30))); }
        catch (Exception ex) when (ex is not OperationCanceledException) { uyari.Add("İnternete açıklık okunamadı: " + ex.Message); }

        var ifade = ZonIfadeleri;
        bool ZonDmz(string z) => kar.TryGetValue(z, out var k) ? k.Dmz : ifade.Any(x => z.ToLowerInvariant().Contains(x));
        var veri = (_veri ?? []).Where(x => env.FindSegment(x.Ip) != null).ToList();   // yalnız envanterdeki segmentlerin IP'leri (iç)

        // zonlar
        var zonlar = veri.GroupBy(x => x.Zon, StringComparer.OrdinalIgnoreCase).Select(g =>
        {
            kar.TryGetValue(g.Key, out var k);
            return new DmzZon(g.Key, g.Select(x => x.Ip).Distinct().Count(), g.Sum(x => x.Oturum),
                g.Select(x => env.FindSegment(x.Ip)!.Label).Distinct().Count(), ZonDmz(g.Key),
                kar.ContainsKey(g.Key) ? "karar" : "ad", k.Not, k.Kim, k.Tarih);
        }).OrderByDescending(z => z.Dmz).ThenByDescending(z => z.Ip).ToList();
        // karar verilmiş ama bu taramada görülmeyen zonlar da listede kalsın
        foreach (var (z, k) in kar.Where(k => !zonlar.Any(x => x.Zon.Equals(k.Key, StringComparison.OrdinalIgnoreCase))))
            zonlar.Add(new DmzZon(z, 0, 0, 0, k.Dmz, "karar", k.Not, k.Kim, k.Tarih));

        // segmentler (aynı adlı segmentler tek segment)
        var ipZon = veri.GroupBy(x => x.Ip).ToDictionary(g => g.Key, g => g.Select(x => x.Zon).Distinct(StringComparer.OrdinalIgnoreCase).ToList());
        var ertBySeg = env.HostIps.Where(ip => env.FindSegment(ip) != null).GroupBy(ip => env.FindSegment(ip)!.Label).ToDictionary(g => g.Key, g => g.ToList());
        var segler = new List<DmzSegment>();
        foreach (var g in env.Segments.GroupBy(s => s.Label))
        {
            var s0 = g.First();
            var ipler = ipZon.Keys.Where(ip => env.FindSegment(ip)?.Label == g.Key).ToList();
            var zl = ipler.SelectMany(ip => ipZon[ip].Select(z => (ip, z))).GroupBy(x => x.z, StringComparer.OrdinalIgnoreCase)
                .Select(x => new DmzSegmentZon(x.Key, x.Select(y => y.ip).Distinct().Count(), ZonDmz(x.Key))).OrderByDescending(x => x.Ip).ToList();
            int dmzIp = ipler.Count(ip => ipZon[ip].Any(ZonDmz)), icIp = ipler.Count(ip => ipZon[ip].Any(z => !ZonDmz(z)));
            string fw = ipler.Count == 0 ? "trafik yok" : dmzIp > 0 && icIp == 0 ? "DMZ" : dmzIp == 0 ? "İç" : "karışık";
            // karşılaştırma: Nessus DMZ asset'i (segmentin görülen + ERT IP'leri), ad kuralı (EPG / domain / IP öneki — ağ adresiyle)
            var tumIp = ipler.Concat(ertBySeg.GetValueOrDefault(g.Key) ?? []).Distinct().ToList();
            int nIp = nessus == null ? 0 : tumIp.Count(nessus);
            bool? nDmz = nessus == null ? null : nIp > 0;
            var ag = s0.Cidr.Split('/')[0];
            var (sinif, kaynak) = dis.Sinifla(tumIp.FirstOrDefault() ?? ag, s0.EpgName, s0.Domain);
            bool adDmz = sinif == "DMZ";
            bool fwDmz = fw == "DMZ", fwBilinen = fw is "DMZ" or "İç";
            var notlar = new List<string>();
            if (fwBilinen && nDmz is { } nd && nd != fwDmz) notlar.Add(fwDmz ? "firewall DMZ, Nessus DMZ listesinde yok" : "firewall iç, Nessus DMZ listesinde");
            if (fwBilinen && adDmz != fwDmz) notlar.Add(fwDmz ? "firewall DMZ, ad kuralı DMZ demiyor" : $"firewall iç, ad kuralı DMZ diyor ({kaynak})");
            var acikIp = tumIp.Where(acik.ContainsKey).ToList();
            segler.Add(new DmzSegment(g.Key, g.Select(s => s.Cidr).Distinct().ToList(), s0.Vlan, s0.Domain, s0.EpgName, ertBySeg.GetValueOrDefault(g.Key)?.Count ?? 0,
                ipler.Count, zl, fw, nDmz, nIp, sinif, kaynak, notlar.Count > 0, notlar.Count > 0 ? string.Join(" · ", notlar) : null,
                acikIp.Count > 0 ? $"{acikIp.Count} IP internete açık (ör. {acikIp[0]})" : null));
        }
        string[] sira = ["DMZ", "karışık", "İç", "trafik yok"];
        segler = [.. segler.OrderBy(s => Array.IndexOf(sira, s.Firewall)).ThenByDescending(s => s.Uyumsuz).ThenByDescending(s => s.GorulenIp).ThenBy(s => s.Ad)];
        if (_veri == null) uyari.Add("Henüz firewall taraması yok — \"Firewall'dan tara\"ya basın.");
        return new DmzRapor(_veriTarih, _veriGun, _veri?.Count ?? 0, _veriKaynak, zonlar, segler, uyari, nHata, _is);
    }

    public async Task<List<DmzIp>> SegmentIpAsync(string ad, CancellationToken ct)
    {
        await YukleAsync(ct);
        var (kar, _) = await KararlarAsync(ct);
        var ifade = ZonIfadeleri;
        bool ZonDmz(string z) => kar.TryGetValue(z, out var k) ? k.Dmz : ifade.Any(x => z.ToLowerInvariant().Contains(x));
        var env = await envanter.GetAsync(false, ct);
        var (nessus, _) = await dis.DmzIcerirAsync(ct);
        var zon = (_veri ?? []).Where(x => env.FindSegment(x.Ip)?.Label == ad).GroupBy(x => x.Ip)
            .ToDictionary(g => g.Key, g => g.Select(x => x.Zon).Distinct(StringComparer.OrdinalIgnoreCase).ToList());
        var ipler = zon.Keys.Concat(env.HostIps.Where(ip => env.FindSegment(ip)?.Label == ad)).Distinct();
        return ipler.Select(ip =>
        {
            var apps = env.AppsOnIp(ip).ToList();
            var z = zon.GetValueOrDefault(ip) ?? [];
            return new DmzIp(ip, apps.Select(a => a.UnixName).FirstOrDefault(n => !string.IsNullOrWhiteSpace(n)), z, z.Any(ZonDmz),
                apps.Select(a => a.AppName).FirstOrDefault(a => !string.IsNullOrWhiteSpace(a) && !env.IsSystemApp(a)), nessus?.Invoke(ip) ?? false);
        }).OrderBy(x => x.Zonlar.Count == 0).ThenBy(x => x.Ip, StringComparer.Ordinal).Take(1000).ToList();
    }

    public static byte[] Excel(DmzRapor r)
    {
        var s1 = new List<object?[]> { new object?[] { "SEGMENT", "CIDR", "VLAN", "DOMAIN", "EPG", "FIREWALL'A GÖRE", "ZONLAR (IP SAYISI)", "GÖRÜLEN IP", "ERT SUNUCU",
            "NESSUS DMZ LİSTESİ", "AD KURALI (DIŞ ERİŞİM)", "UYUMSUZLUK", "İNTERNETE AÇIK" } };
        foreach (var s in r.Segmentler)
            s1.Add([s.Ad, string.Join(", ", s.Cidrler), s.Vlan, s.Domain, s.Epg, s.Firewall, string.Join(" · ", s.Zonlar.Select(z => $"{z.Zon}{(z.Dmz ? " [DMZ]" : "")} ({z.Ip})")),
                s.GorulenIp, s.ErtSunucu, s.Nessus is null ? "bilinmiyor" : s.Nessus.Value ? $"evet ({s.NessusIp} IP)" : "hayır",
                s.AdKurali is { } a ? $"{a} ({s.AdKaynak})" : "", s.UyumNot, s.DisAcik]);
        var s2 = new List<object?[]> { new object?[] { "ZON", "DMZ", "KARAR KAYNAĞI", "IP", "SEGMENT", "OTURUM", "NOT", "KARAR VEREN", "TARİH" } };
        s2.AddRange(r.Zonlar.Select(z => new object?[] { z.Zon, z.Dmz ? "evet" : "hayır", z.Kaynak == "karar" ? "elle karar" : "zon adı", z.Ip, z.Segment, z.Oturum, z.Not, z.Guncelleyen, z.Tarih?.ToString("dd.MM.yyyy HH:mm") }));
        var s3 = new List<object?[]> { new object?[] { "BİLGİ" },
            new object?[] { $"Firewall taraması: {r.TaramaTarih:dd.MM.yyyy HH:mm} · son {r.TaramaGun} gün · {r.TaramaSatir:N0} zon × IP satırı · {r.TaramaKaynak}" },
            new object?[] { "TEK TANIM: bir IP'nin zonu = Palo Alto logunda ona giden trafiğin hedef zonu ve ondan çıkan trafiğin kaynak zonu. Zonun DMZ olduğu sayfadaki karardan, karar yoksa zon adından (dmz)." },
            new object?[] { "Segment: görülen IP'lerinin hepsi DMZ zonunda → DMZ; hiçbiri → İç; ikisi de → karışık; firewall'da trafiği yok → trafik yok." },
            new object?[] { "Nessus DMZ listesi ve ad kuralı (dış erişim sayfasının sınıflaması) yalnız karşılaştırma içindir; karar firewall zonundan verilir." } };
        return Xlsx.Yaz([("Segmentler", s1), ("Zonlar", s2), ("Bilgi", s3)]);
    }
}
