using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Data.SqlClient;

// DIŞ IP → NETNAME / KURUM / ÜLKE (kullanıcı: "IP atıp kurum adı alacağım, whois gibi; netname alanı daha iyi, person bilgisi gereksiz"; "dışarıdan gelen IP'ler
// için bu bilgiyi çekmemiz lazım" → yalnız arka plan, yalnız dış erişim paneli; sunucu RDAP'a doğrudan çıkıyor). RDAP (WHOIS'in JSON hâli, anahtarsız):
// IpKurum:RdapUrl (varsayılan RIPE; RIPE dışı bloklarda ilgili kayıt kuruluşuna yönlendirir). Kişi (individual) kayıtları alınmaz; kurum yalnız kind=org varlığın fn'i.
// Sonuç IP BLOĞU olarak DF_IP_KURUM'a (sql/ip_kurum.sql) yazılır → aynı bloktaki IP'ler bir daha sorulmaz. Kaynak IP'ler DF_DIS_ERISIM_KAYNAK.DIS_IP (son IpKurum:Gun=30 gün).
// Dışarıdan gelen metin güvenilmez: uzunluk sınırlı saklanır, arayüzde kaçışlı basılır. Hata alan IP IpKurum:HataGun=7 gün yeniden sorulmaz.
sealed class IpKurumService(IConfiguration cfg, IHttpClientFactory hf, ILogger<IpKurumService> log)
{
    public sealed record Blok(long Bas, long Bit, string? Netname, string? Kurum, string? Ulke, string? Hata, DateTime Tarih);
    public sealed record Sonuc(string? Netname, string? Kurum, string? Ulke, string? Aralik, string? Hata = null);

    IConfigurationSection K => cfg.GetSection("IpKurum");
    public bool Acik => K.GetValue("Acik", true);
    static readonly Regex Ad = new(@"^[A-Za-z0-9_\.\[\]]+$");
    string T(string anahtar, string v) => K[anahtar] is { Length: > 0 } x && Ad.IsMatch(x) ? x : v;
    string Tablo => T("Tablo", "dbo.DF_IP_KURUM");
    string KaynakTablo => cfg["DisErisim:Tablolar:Kaynak"] is { Length: > 0 } x && Ad.IsMatch(x) ? x : "dbo.DF_DIS_ERISIM_KAYNAK";
    string Baglanti => cfg["DisErisim:Baglanti"] is { Length: > 0 } b ? b
        : cfg.GetConnectionString("Envanter") ?? throw new InvalidOperationException("ConnectionStrings:Envanter tanımlı değil.");

    volatile List<Blok> _bloklar = [];
    bool _yuklendi;
    public string Durum { get; private set; } = "henüz çalışmadı";
    public DateTime? SonTur { get; private set; }

    static long? Sayi(string? ip) => IPAddress.TryParse(ip?.Trim(), out var a) && a.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork
        ? a.GetAddressBytes().Aggregate(0L, (s, b) => s * 256 + b) : null;
    static string Ip(long n) => $"{n >> 24 & 255}.{n >> 16 & 255}.{n >> 8 & 255}.{n & 255}";
    static bool Ozel(long n) => (n >> 24) is 10 or 127 or 0 || (n >> 20) == (172L << 4 | 1) || (n >> 16) == (192L << 8 | 168) || (n >> 16) == (169L << 8 | 254) || (n >> 28) >= 14;

    Blok? Bul(long n)
    {
        Blok? en = null;
        foreach (var b in _bloklar) if (b.Bas <= n && n <= b.Bit && (en == null || b.Bit - b.Bas < en.Bit - en.Bas)) en = b;
        return en;
    }

    public async Task<Dictionary<string, Sonuc?>> BulAsync(IEnumerable<string> ipler, CancellationToken ct)
    {
        if (!_yuklendi) await YukleAsync(ct);
        var d = new Dictionary<string, Sonuc?>();
        foreach (var ip in ipler.Distinct().Take(2000))
            d[ip] = Sayi(ip) is { } n && Bul(n) is { } b ? (b.Hata == null ? new Sonuc(b.Netname, b.Kurum, b.Ulke, $"{Ip(b.Bas)} - {Ip(b.Bit)}") : new Sonuc(null, null, null, null, b.Hata)) : null;
        return d;
    }

    async Task YukleAsync(CancellationToken ct)
    {
        try
        {
            await using var c = new SqlConnection(Baglanti);
            await c.OpenAsync(ct);
            await using var cmd = new SqlCommand($"SELECT BAS, BIT, NETNAME, KURUM, ULKE, HATA, TARIH FROM {Tablo}", c) { CommandTimeout = 120 };
            await using var r = await cmd.ExecuteReaderAsync(ct);
            var l = new List<Blok>();
            string? S(int i) => r.IsDBNull(i) ? null : r.GetString(i);
            while (await r.ReadAsync(ct)) l.Add(new Blok(r.GetInt64(0), r.GetInt64(1), S(2), S(3), S(4), S(5), r.GetDateTime(6)));
            _bloklar = l; _yuklendi = true;
        }
        catch (SqlException ex) when (ex.Number == 208) { Durum = $"{Tablo} yok: sql/ip_kurum.sql betiğini çalıştırın"; _yuklendi = true; throw new InvalidOperationException(Durum); }
    }

    // Bir tur: sorulmamış dış IP'ler sırayla (IpKurum:AralikMs=1000 aralıkla, en çok IpKurum:TurMax=3000)
    public async Task TurAsync(CancellationToken ct)
    {
        await YukleAsync(ct);
        int gun = K.GetValue("Gun", 30), hataGun = K.GetValue("HataGun", 7), max = K.GetValue("TurMax", 3000), aralik = Math.Max(200, K.GetValue("AralikMs", 1000));
        var adaylar = new List<long>();
        await using (var c = new SqlConnection(Baglanti))
        {
            await c.OpenAsync(ct);
            await using var cmd = new SqlCommand($"SELECT DISTINCT DIS_IP FROM {KaynakTablo} WHERE SON_GORULME >= @s", c) { CommandTimeout = 300 };
            cmd.Parameters.AddWithValue("@s", DateTime.Now.AddDays(-gun));
            await using var r = await cmd.ExecuteReaderAsync(ct);
            while (await r.ReadAsync(ct)) if (Sayi(Convert.ToString(r.GetValue(0))) is { } n && !Ozel(n)) adaylar.Add(n);
        }
        var bekleyen = adaylar.Where(n => Bul(n) is not { } b || (b.Hata != null && b.Tarih < DateTime.Now.AddDays(-hataGun))).ToList();
        int sorulan = 0, bulunan = 0, hata = 0, ayniBlok = 0;
        Durum = $"tur sürüyor: {bekleyen.Count} IP bekliyor";
        var http = hf.CreateClient("rdap");
        foreach (var n in bekleyen)
        {
            if (sorulan >= max || ct.IsCancellationRequested) break;
            if (Bul(n) is { Hata: null }) { ayniBlok++; continue; }   // bu turda aynı bloktan başka bir IP sorulup bulundu
            sorulan++;
            var (b, dur) = await SorAsync(http, n, ct);
            if (dur) { Durum = "RDAP sorgu sınırı (429): tur durduruldu, sonraki turda devam"; break; }
            if (b.Hata == null) bulunan++; else hata++;
            await YazAsync(b, ct);
            _bloklar = [.. _bloklar.Where(x => !(x.Bas == b.Bas && x.Bit == b.Bit)), b];
            await Task.Delay(aralik, ct);
        }
        SonTur = DateTime.Now;
        if (!Durum.StartsWith("RDAP")) Durum = $"{SonTur:dd.MM HH:mm} turu: {sorulan} soruldu, {bulunan} blok bulundu, {hata} hata, {ayniBlok} IP aynı bloktan; {Math.Max(0, bekleyen.Count - sorulan - ayniBlok)} IP sonraki turlara kaldı";
        log.LogInformation("IP kurum (RDAP): {D}", Durum);
    }

    async Task<(Blok, bool)> SorAsync(HttpClient http, long n, CancellationToken ct)
    {
        string url = (K["RdapUrl"] is { Length: > 0 } u ? u.TrimEnd('/') : "https://rdap.db.ripe.net/ip") + "/" + Ip(n);
        static string? Kes(string? s, int m) => s is null ? null : (s = s.Trim()).Length > m ? s[..m] : s.Length == 0 ? null : s;
        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, url);
            req.Headers.Accept.ParseAdd("application/rdap+json");
            using var r = await http.SendAsync(req, ct);
            if ((int)r.StatusCode == 429) return (new Blok(n, n, null, null, null, "429", DateTime.Now), true);
            if (!r.IsSuccessStatusCode) return (new Blok(n, n, null, null, null, $"HTTP {(int)r.StatusCode}", DateTime.Now), false);
            using var doc = JsonDocument.Parse(await r.Content.ReadAsStreamAsync(ct));
            var k = doc.RootElement;
            string? Str(JsonElement e, string ad) => e.TryGetProperty(ad, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
            long bas = Sayi(Str(k, "startAddress")) ?? n, bit = Sayi(Str(k, "endAddress")) ?? n;
            if (bas > n || bit < n || bit - bas > (1L << 24)) (bas, bit) = (n, n);   // anlamsız / çok geniş aralık: yalnız bu IP
            string? kurum = null;
            if (k.TryGetProperty("entities", out var ents) && ents.ValueKind == JsonValueKind.Array)
                foreach (var e in ents.EnumerateArray())
                {
                    if (!e.TryGetProperty("vcardArray", out var vc) || vc.ValueKind != JsonValueKind.Array || vc.GetArrayLength() < 2) continue;
                    string? tur = null, fn = null;
                    foreach (var p in vc[1].EnumerateArray())
                        if (p.ValueKind == JsonValueKind.Array && p.GetArrayLength() >= 4 && p[3].ValueKind == JsonValueKind.String)
                        { if (p[0].GetString() == "kind") tur = p[3].GetString(); else if (p[0].GetString() == "fn") fn = p[3].GetString(); }
                    if (tur == "org" && fn != null) { kurum = fn; break; }
                }
            return (new Blok(bas, bit, Kes(Str(k, "name"), 200), Kes(kurum, 300), Kes(Str(k, "country"), 10), null, DateTime.Now), false);
        }
        catch (Exception ex) when (ex is HttpRequestException or JsonException or TaskCanceledException && !ct.IsCancellationRequested)
        { return (new Blok(n, n, null, null, null, Kes(ex.GetType().Name + ": " + ex.Message, 400), DateTime.Now), false); }
    }

    async Task YazAsync(Blok b, CancellationToken ct)
    {
        await using var c = new SqlConnection(Baglanti);
        await c.OpenAsync(ct);
        await using var cmd = new SqlCommand($"""
            MERGE {Tablo} t USING (SELECT @b AS BAS, @e AS BIT) s ON t.BAS = s.BAS AND t.BIT = s.BIT
            WHEN MATCHED THEN UPDATE SET NETNAME = @n, KURUM = @k, ULKE = @u, HATA = @h, TARIH = SYSDATETIME()
            WHEN NOT MATCHED THEN INSERT (BAS, BIT, NETNAME, KURUM, ULKE, HATA, TARIH) VALUES (@b, @e, @n, @k, @u, @h, SYSDATETIME());
            """, c);
        cmd.Parameters.AddWithValue("@b", b.Bas); cmd.Parameters.AddWithValue("@e", b.Bit);
        cmd.Parameters.AddWithValue("@n", (object?)b.Netname ?? DBNull.Value); cmd.Parameters.AddWithValue("@k", (object?)b.Kurum ?? DBNull.Value);
        cmd.Parameters.AddWithValue("@u", (object?)b.Ulke ?? DBNull.Value); cmd.Parameters.AddWithValue("@h", (object?)b.Hata ?? DBNull.Value);
        await cmd.ExecuteNonQueryAsync(ct);
    }
}

// Arka plan: açılıştan IpKurum:IlkDakika=5 dk sonra, sonra her IpKurum:Dakika=60 dk bir tur (IpKurum:Acik=false kapatır)
sealed class IpKurumZamanlayici(IpKurumService s, IConfiguration cfg, ILogger<IpKurumZamanlayici> log) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        try { await Task.Delay(TimeSpan.FromMinutes(cfg.GetValue("IpKurum:IlkDakika", 5)), ct); } catch (TaskCanceledException) { return; }
        while (!ct.IsCancellationRequested)
        {
            if (s.Acik)
                try { await s.TurAsync(ct); }
                catch (OperationCanceledException) when (ct.IsCancellationRequested) { return; }
                catch (Exception ex) { log.LogWarning(ex, "IP kurum (RDAP) turu"); }
            try { await Task.Delay(TimeSpan.FromMinutes(Math.Max(10, cfg.GetValue("IpKurum:Dakika", 60))), ct); } catch (TaskCanceledException) { return; }
        }
    }
}
