using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Data.SqlClient;

// PANELDEKİ DÜĞMEYLE (kullanıcı: 30 günde 4 milyon farklı dış IP — "bu bitmez, panelde tuş olsun basalım öyle gelsin"): POST /api/ipkurum/sor → yalnız verilen IP'ler
// (en çok IpKurum:SorMax=200, aynı anda IpKurum:Paralel=3) RDAP'a sorulur, DF_IP_KURUM'a yazılır. Proxy IpKurum:Proxy / ProxyKimlik (DeltaFlow'un appsettings'i; IIS havuz hesabı).
// Gece servisinin toplu doldurması varsayılan KAPALI (DisErisimServisi IpKurum:Acik=false). Tablo 10 dk'da bir yeniden yüklenir.
// DIŞ IP → NETNAME / KURUM / ÜLKE (kullanıcı: "IP atıp kurum adı alacağım, whois gibi; netname alanı daha iyi, person bilgisi gereksiz"; "dışarıdan gelen IP'ler
// için bu bilgiyi çekmemiz lazım" → yalnız arka plan, yalnız dış erişim paneli; sunucu RDAP'a doğrudan çıkıyor). RDAP (WHOIS'in JSON hâli, anahtarsız):
// IpKurum:RdapUrl (varsayılan RIPE; RIPE dışı bloklarda ilgili kayıt kuruluşuna yönlendirir). Kişi (individual) kayıtları alınmaz; kurum yalnız kind=org varlığın fn'i.
// Sonuç IP BLOĞU olarak DF_IP_KURUM'a (sql/ip_kurum.sql) yazılır → aynı bloktaki IP'ler bir daha sorulmaz. Kaynak IP'ler DF_DIS_ERISIM_KAYNAK.DIS_IP (son IpKurum:Gun=30 gün).
// Dışarıdan gelen metin güvenilmez: uzunluk sınırlı saklanır, arayüzde kaçışlı basılır. Hata alan IP IpKurum:HataGun=7 gün yeniden sorulmaz.
sealed class IpKurumService(IConfiguration cfg)
{
    public sealed record Blok(long Bas, long Bit, string? Netname, string? Kurum, string? Ulke, string? Hata, DateTime Tarih);
    public sealed record Sonuc(string? Netname, string? Kurum, string? Ulke, string? Aralik, string? Hata = null, int? Asn = null, string? AsnAd = null, string? AsnUlke = null);

    IConfigurationSection K => cfg.GetSection("IpKurum");
    public bool Acik => K.GetValue("Acik", true);
    static readonly Regex Ad = new(@"^[A-Za-z0-9_\.\[\]]+$");
    string T(string anahtar, string v) => K[anahtar] is { Length: > 0 } x && Ad.IsMatch(x) ? x : v;
    string Tablo => T("Tablo", "dbo.DF_IP_KURUM");
    string Baglanti => cfg["DisErisim:Baglanti"] is { Length: > 0 } b ? b
        : cfg.GetConnectionString("Envanter") ?? throw new InvalidOperationException("ConnectionStrings:Envanter tanımlı değil.");

    volatile List<Blok> _bloklar = [];
    DateTime _yukleme = DateTime.MinValue;
    public string Durum { get; private set; } = "panelde \"Netname getir\" ile sorulur";

    static long? Sayi(string? ip) => IPAddress.TryParse(ip?.Trim(), out var a) && a.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork
        ? a.GetAddressBytes().Aggregate(0L, (s, b) => s * 256 + b) : null;
    static string Ip(long n) => $"{n >> 24 & 255}.{n >> 16 & 255}.{n >> 8 & 255}.{n & 255}";

    Blok? Bul(long n)
    {
        Blok? en = null;
        foreach (var b in _bloklar) if (b.Bas <= n && n <= b.Bit && (en == null || b.Bit - b.Bas < en.Bit - en.Bas)) en = b;
        return en;
    }

    public async Task<Dictionary<string, Sonuc?>> BulAsync(IEnumerable<string> ipler, CancellationToken ct)
    {
        if (DateTime.Now - _yukleme > TimeSpan.FromMinutes(10)) await YukleAsync(ct);
        var d = new Dictionary<string, Sonuc?>();
        var liste = ipler.Distinct().Take(2000).ToList();
        var asn = await AsnAsync(liste, ct);
        foreach (var ip in liste)
        {
            var r = Sayi(ip) is { } n && Bul(n) is { } b ? (b.Hata == null ? new Sonuc(b.Netname, b.Kurum, b.Ulke, $"{Ip(b.Bas)} - {Ip(b.Bit)}") : new Sonuc(null, null, null, null, b.Hata)) : null;
            if (asn.TryGetValue(ip, out var a)) r = (r ?? new Sonuc(null, null, null, null)) with { Asn = a.Asn, AsnAd = a.Ad, AsnUlke = a.Ulke };
            d[ip] = r;
        }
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
            _bloklar = l; _yukleme = DateTime.Now;
            Durum = $"{l.Count(b => b.Hata == null)} blok kayıtlı";
        }
        catch (SqlException ex) when (ex.Number == 208) { _yukleme = DateTime.Now; Durum = $"{Tablo} yok: sql/ip_kurum.sql betiğini çalıştırın"; throw new InvalidOperationException(Durum); }
    }

    // Paneldeki düğme: verilen IP'lerden bloğu bilinmeyenleri (hata satırı HataGun'den eskiyse yeniden) sorar; sonuç BulAsync biçiminde
    public async Task<Dictionary<string, Sonuc?>> SorgulaAsync(IEnumerable<string> ipler, CancellationToken ct)
    {
        if (DateTime.Now - _yukleme > TimeSpan.FromMinutes(10)) await YukleAsync(ct);
        // HATA DÜZELTİLDİ (canlı: proxy eklendikten sonra da "RDAP'a ulaşılamıyor" görünüyordu): Durum bir kez "RDAP…" olunca hiç temizlenmiyordu → her istekte sıfırlanır
        Durum = $"{_bloklar.Count(b => b.Hata == null)} blok kayıtlı";
        int hataGun = K.GetValue("HataGun", 7), max = Math.Clamp(K.GetValue("SorMax", 200), 1, 1000), par = Math.Clamp(K.GetValue("Paralel", 1), 1, 8), sorAralik = Math.Clamp(K.GetValue("SorAralikMs", 500), 0, 5000);   // canlı: "baya istek attıktan sonra" 302 → varsayılan tek tek, 0,5 sn arayla
        var liste = ipler.Distinct().Select(Sayi).OfType<long>().Where(n => !OzelIp(n)).Take(max).ToList();
        using var http = new HttpClient(Handler()) { Timeout = TimeSpan.FromSeconds(30) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("DeltaFlow-RDAP/1.0");
        using var sinir = new SemaphoreSlim(par, par);
        var kilit = new object();
        bool dur = false; int agHata = 0, basari = 0; string? sonAg = null;
        await Task.WhenAll(liste.GroupBy(n => n >> 8).Select(g => g.First()).Select(async n =>   // aynı /24'ten tek IP (blok genelde onu kapsar)
        {
            await sinir.WaitAsync(ct);
            try
            {
                if (dur) return;
                if (Bul(n) is { } b0 && (b0.Hata == null || b0.Tarih >= DateTime.Now.AddDays(-hataGun))) return;   // bilinen blok ya da yeni hata
                var (b, d) = await SorAsync(http, n, ct);
                if (d) { dur = true; Durum = "RDAP sorgu sınırı (429): biraz sonra yeniden deneyin"; return; }
                if (b.Hata?.StartsWith("AG ") == true) { lock (kilit) { sonAg = b.Hata; if (++agHata >= 3) { dur = true; } } return; }
                await YazAsync(b, ct);
                Interlocked.Increment(ref basari);
                if (sorAralik > 0) await Task.Delay(sorAralik, ct);
                lock (kilit) _bloklar = [.. _bloklar.Where(x => !(x.Bas == b.Bas && x.Bit == b.Bit)), b];
            }
            finally { sinir.Release(); }
        }));
        // bağlantı hatası olup hiç başarı yoksa (tek IP'de de) mesaj; değilse güncel blok sayısı
        Durum = sonAg != null && basari == 0 ? "RDAP'a ulaşılamıyor: " + sonAg[3..] + (K["Proxy"] is { Length: > 0 } px ? $" · kullanılan proxy: {px}" : " · DeltaFlow'da IpKurum:Proxy ayarı YOK (doğrudan çıkmaya çalıştı)")
            : Durum.StartsWith("RDAP sorgu sınırı") ? Durum : $"{_bloklar.Count(x => x.Hata == null)} blok kayıtlı";
        return await BulAsync(liste.Select(Ip), ct);
    }

    static bool OzelIp(long n) => (n >> 24) is 10 or 127 or 0 || (n >> 20) == (172L << 4 | 1) || (n >> 16) == (192L << 8 | 168) || (n >> 16) == (169L << 8 | 254) || (n >> 22) == (100L << 2 | 1) || (n >> 28) >= 14;

    // PROXY (kullanıcı: "PowerShell'den gidiyor, servisten gitmiyor"): servis hesabının (LocalSystem) kullanıcı proxy ayarı yok → IpKurum:Proxy ("http://adres:port")
    // verilirse o; IpKurum:ProxyKimlik=true → proxy'ye servis hesabının Windows kimliği; Proxy boşsa sistem varsayılanı (WinHTTP / ortam değişkeni).
    HttpClientHandler Handler()
    {
        var h = new HttpClientHandler();
        if (K["Proxy"] is { Length: > 0 } px)
        {
            h.Proxy = new WebProxy(px) { UseDefaultCredentials = K.GetValue("ProxyKimlik", true) };
            h.UseProxy = true;
        }
        else if (K.GetValue("ProxyKimlik", true) && HttpClient.DefaultProxy is { } dp) { dp.Credentials = CredentialCache.DefaultCredentials; }
        return h;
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
            // YALNIZ 404 = gerçekten kayıt yok (kaydedilir). Diğerleri (proxy 407 / 403, 5xx…) bağlantı sorunu sayılır, KAYDEDİLMEZ (canlı: hepsi "kayıt yok" oldu)
            if ((int)r.StatusCode == 404) return (new Blok(n, n, null, null, null, "HTTP 404", DateTime.Now), false);
            if (!r.IsSuccessStatusCode) return (new Blok(n, n, null, null, null, $"AG HTTP {(int)r.StatusCode} {r.ReasonPhrase}{((int)r.StatusCode == 407 ? " (proxy kimlik istiyor / hesap yetkisiz)" : (int)r.StatusCode == 403 ? " (proxy ya da RDAP engelledi)" : "")}{(r.Headers.Location is { } yer ? $" → yönlendirme: {yer}" : "")}", DateTime.Now), false);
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
        catch (JsonException ex) { return (new Blok(n, n, null, null, null, Kes("JSON: " + ex.Message, 400), DateTime.Now), false); }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException && !ct.IsCancellationRequested)
        { return (new Blok(n, n, null, null, null, Kes("AG " + ex.GetType().Name + ": " + ex.Message, 400), DateTime.Now), false); }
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

    // IP → ASN (DF_IP_ASN, gece servisi her gün iptoasn dosyasından yükler): 300'lük parçalarla tek sorgu, BAS <= ip en yakın aralık (PK seek) ve BIT >= ip
    string AsnTablo => T("AsnTablo", "dbo.DF_IP_ASN");
    bool _asnYok;
    public string? AsnHata { get; private set; }
    async Task<Dictionary<string, (int Asn, string? Ad, string? Ulke)>> AsnAsync(List<string> ipler, CancellationToken ct)
    {
        var d = new Dictionary<string, (int, string?, string?)>();
        if (_asnYok) return d;
        var sayilar = ipler.Select(ip => (ip, n: Sayi(ip))).Where(x => x.n != null).ToList();
        try
        {
            await using var c = new SqlConnection(Baglanti);
            await c.OpenAsync(ct);
            foreach (var grup in sayilar.Chunk(300))
            {
                await using var cmd = new SqlCommand($"""
                    SELECT v.IP, a.ASN, a.AD, a.ULKE FROM (VALUES {string.Join(", ", grup.Select((_, i) => $"(@i{i}, @n{i})"))}) v(IP, N)
                    CROSS APPLY (SELECT TOP 1 ASN, AD, ULKE, BIT FROM {AsnTablo} WHERE BAS <= v.N ORDER BY BAS DESC) a WHERE a.BIT >= v.N
                    """, c) { CommandTimeout = 60 };
                for (int i = 0; i < grup.Length; i++) { cmd.Parameters.AddWithValue($"@i{i}", grup[i].ip); cmd.Parameters.AddWithValue($"@n{i}", grup[i].n!.Value); }
                await using var r = await cmd.ExecuteReaderAsync(ct);
                while (await r.ReadAsync(ct)) d[r.GetString(0)] = (r.GetInt32(1), r.IsDBNull(2) ? null : r.GetString(2), r.IsDBNull(3) ? null : r.GetString(3));
            }
        }
        catch (SqlException ex) when (ex.Number == 208) { _asnYok = true; }   // tablo yok (sql/ip_asn.sql çalışmamış): sessizce yalnız RDAP
        catch (Exception ex) when (ex is not OperationCanceledException) { AsnHata = ex.Message; }   // ASN okunamazsa netname / düğme bozulmasın (canlı: düğme kayboldu)
        return d;
    }

    // TANI (kullanıcı: "gerçek sebebe odaklanalım, prod'da Visual Studio yok"): DeltaFlow'un KENDİ hesabıyla (IIS havuzu) — kimlik, yüklenen ayar dosyaları, gördüğü IpKurum
    // ayarları, proxy portuna TCP, RDAP'a doğrudan / ayardaki proxy / sistem varsayılan proxy ile istek (her biri 15 sn) → düz metin. Yalnız okur, tabloya yazmaz.
    public async Task<string> TaniAsync(CancellationToken ct)
    {
        var sb = new System.Text.StringBuilder();
        void Y(string s) => sb.AppendLine(s);
        Y($"Zaman: {DateTime.Now:yyyy-MM-dd HH:mm:ss} · Makine: {Environment.MachineName}");
        try { Y($"Çalışan hesap: {System.Security.Principal.WindowsIdentity.GetCurrent().Name}"); } catch (Exception ex) { Y("Çalışan hesap: ? " + ex.Message); }
        Y($"Ortam (ASPNETCORE_ENVIRONMENT): {Environment.GetEnvironmentVariable("ASPNETCORE_ENVIRONMENT") ?? "(yok → Production)"} · Klasör: {AppContext.BaseDirectory}");
        if (cfg is IConfigurationRoot kok)
            foreach (var pr in kok.Providers)
                Y("Ayar kaynağı: " + (pr is Microsoft.Extensions.Configuration.Json.JsonConfigurationProvider j ? $"JSON {j.Source.Path} (var: {File.Exists(Path.Combine(AppContext.BaseDirectory, j.Source.Path ?? ""))})" : pr.GetType().Name));
        string url = (K["RdapUrl"] is { Length: > 0 } u ? u.TrimEnd('/') : "https://rdap.db.ripe.net/ip") + "/8.8.8.8";
        string? px = K["Proxy"];
        Y($"IpKurum:Proxy = {(string.IsNullOrEmpty(px) ? "(BOŞ — ayar okunmuyor ya da yok)" : px)} · ProxyKimlik = {K.GetValue("ProxyKimlik", true)} · RdapUrl = {url}");
        foreach (var c in K.GetChildren()) Y($"  IpKurum:{c.Key} = {c.Value}");
        try { Y($"Sistem varsayılan proxy (bu hesap için) {url} → {HttpClient.DefaultProxy.GetProxy(new Uri(url))?.ToString() ?? "(doğrudan)"}"); } catch (Exception ex) { Y("Sistem varsayılan proxy: ? " + ex.Message); }
        if (!string.IsNullOrEmpty(px) && Uri.TryCreate(px, UriKind.Absolute, out var pu))
        {
            try
            {
                using var tcp = new System.Net.Sockets.TcpClient();
                var sw = System.Diagnostics.Stopwatch.StartNew();
                using var zc = CancellationTokenSource.CreateLinkedTokenSource(ct); zc.CancelAfter(10000);
                await tcp.ConnectAsync(pu.Host, pu.Port, zc.Token);
                Y($"TCP {pu.Host}:{pu.Port} → BAĞLANDI ({sw.ElapsedMilliseconds} ms)");
            }
            catch (Exception ex) { Y($"TCP {pu.Host}:{pu.Port} → BAĞLANAMADI: {ex.GetType().Name}: {ex.Message}"); }
        }
        async Task Dene(string ad, HttpClientHandler h)
        {
            var sw = System.Diagnostics.Stopwatch.StartNew();
            try
            {
                using var http = new HttpClient(h) { Timeout = TimeSpan.FromSeconds(15) };
                http.DefaultRequestHeaders.UserAgent.ParseAdd("DeltaFlow-RDAP/1.0");
                using var r = await http.GetAsync(url, ct);
                string govde = await r.Content.ReadAsStringAsync(ct);
                Y($"{ad} → HTTP {(int)r.StatusCode} {r.ReasonPhrase} ({sw.ElapsedMilliseconds} ms) · {govde[..Math.Min(120, govde.Length)].Replace('\n', ' ')}");
            }
            catch (Exception ex) { Y($"{ad} → HATA ({sw.ElapsedMilliseconds} ms): {ex.GetType().Name}: {ex.Message}{(ex.InnerException != null ? " ← " + ex.InnerException.Message : "")}"); }
        }
        await Dene("1) Doğrudan (proxy yok)", new HttpClientHandler { UseProxy = false });
        if (!string.IsNullOrEmpty(px))
        {
            await Dene("2) Ayardaki proxy, Windows kimliğiyle", new HttpClientHandler { Proxy = new WebProxy(px) { UseDefaultCredentials = true }, UseProxy = true });
            await Dene("3) Ayardaki proxy, kimliksiz", new HttpClientHandler { Proxy = new WebProxy(px), UseProxy = true });
        }
        await Dene("4) Sistem varsayılan proxy", new HttpClientHandler { UseProxy = true, DefaultProxyCredentials = CredentialCache.DefaultCredentials });
        await Dene("5) Uygulamanın kullandığı yol (Handler)", Handler());
        return sb.ToString();
    }
}

record IpKurumIstek(List<string>? Ipler);
