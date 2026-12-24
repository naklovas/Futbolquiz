using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Data.SqlClient;

namespace DisErisimServisi;

// DIŞ IP → NETNAME / KURUM / ÜLKE (RDAP) — GECE SERVİSİNDE (kullanıcı: "dış erişim servisi yapacak diye anlamıştım"; DeltaFlow IIS'te, havuz boşta kapanır / recycle olur).
// Gece taraması bitince (ve servis açılışında) DF_DIS_ERISIM_KAYNAK.DIS_IP (son IpKurum:Gun=30 gün, özel adresler hariç) içinde DF_IP_KURUM bloklarına düşmeyenler
// IpKurum:RdapUrl'a (varsayılan RIPE; RIPE dışını yönlendirir) IpKurum:AralikMs=1000 aralıkla, çalıştırma başına en çok IpKurum:TurMax=20000 sorulur; 429 → durur, sonraki çalıştırmada
// devam. Blok MERGE ile DF_IP_KURUM'a (sql/ip_kurum.sql, IpAkisTopoloji'de) → aynı bloktaki IP bir daha sorulmaz; kişi (individual) kaydı alınmaz, kurum = kind org fn.
// Hata alan IP IpKurum:HataGun=7 gün sonra yeniden. DeltaFlow yalnız okur (dış erişim paneli "Netname · ülke"). IpKurum:Acik=false kapatır. Elle: --ipkurum (--deneme ile yalnız sayı).
sealed partial class Tarayici
{
    sealed record Blok(long Bas, long Bit, string? Netname, string? Kurum, string? Ulke, string? Hata, DateTime Tarih);
    IConfigurationSection K => cfg.GetSection("IpKurum");
    public bool IpKurumAcik => K.GetValue("Acik", false);   // varsayılan KAPALI: 30 günde ~4 milyon dış IP, toplu doldurma bitmez (DeltaFlow panel düğmesiyle sorulur)
    string KTablo => K["Tablo"] is { Length: > 0 } x && Regex.IsMatch(x, @"^[A-Za-z0-9_.\[\]]+$") ? x : "dbo.DF_IP_KURUM";
    List<Blok> _kBloklar = [];
    string KDurum = "";

    static long? Sayi(string? ip) => IPAddress.TryParse(ip?.Trim(), out var a) && a.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork
        ? a.GetAddressBytes().Aggregate(0L, (s, b) => s * 256 + b) : null;
    static string Ip(long n) => $"{n >> 24 & 255}.{n >> 16 & 255}.{n >> 8 & 255}.{n & 255}";
    static bool OzelIp(long n) => (n >> 24) is 10 or 127 or 0 || (n >> 20) == (172L << 4 | 1) || (n >> 16) == (192L << 8 | 168) || (n >> 16) == (169L << 8 | 254) || (n >> 22) == (100L << 2 | 1) || (n >> 28) >= 14;

    Blok? Bul(long n)
    {
        Blok? en = null;
        foreach (var b in _kBloklar) if (b.Bas <= n && n <= b.Bit && (en == null || b.Bit - b.Bas < en.Bit - en.Bas)) en = b;
        return en;
    }

    async Task<bool> YukleAsync(CancellationToken ct)
    {
        try
        {
            await using var c = new SqlConnection(Baglanti);
            await c.OpenAsync(ct);
            await using var cmd = new SqlCommand($"SELECT BAS, BIT, NETNAME, KURUM, ULKE, HATA, TARIH FROM {KTablo}", c) { CommandTimeout = 120 };
            await using var r = await cmd.ExecuteReaderAsync(ct);
            var l = new List<Blok>();
            string? S(int i) => r.IsDBNull(i) ? null : r.GetString(i);
            while (await r.ReadAsync(ct)) l.Add(new Blok(r.GetInt64(0), r.GetInt64(1), S(2), S(3), S(4), S(5), r.GetDateTime(6)));
            _kBloklar = l;
            return true;
        }
        catch (SqlException ex) when (ex.Number == 208) { log.LogWarning("IP kurum (RDAP): {T} yok — IpAkisTopoloji/sql/ip_kurum.sql betiğini çalıştırın; atlandı", KTablo); return false; }
    }

    // Bir tur: sorulmamış dış IP'ler sırayla (IpKurum:AralikMs=1000 aralıkla, en çok IpKurum:TurMax=3000)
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

    static readonly SemaphoreSlim _tek = new(1, 1);   // zamanlayıcı ile elle çalıştırma çakışmasın

    public async Task IpKurumDoldurAsync(bool deneme, CancellationToken ct)
    {
        if (!await _tek.WaitAsync(0, ct)) { log.LogInformation("IP kurum (RDAP): başka bir tur sürüyor, atlandı"); return; }
        try { await IpKurumDoldur0Async(deneme, ct); } finally { _tek.Release(); }
    }

    async Task IpKurumDoldur0Async(bool deneme, CancellationToken ct)
    {
        if (!await YukleAsync(ct)) return;
        int gun = K.GetValue("Gun", 30), hataGun = K.GetValue("HataGun", 7), max = K.GetValue("TurMax", 20000), aralik = Math.Max(200, K.GetValue("AralikMs", 1000));
        var adaylar = new List<long>();
        await using (var c = new SqlConnection(Baglanti))
        {
            await c.OpenAsync(ct);
            await using var cmd = new SqlCommand($"SELECT DISTINCT DIS_IP FROM {TKaynak} WHERE SON_GORULME >= @s", c) { CommandTimeout = 300 };
            cmd.Parameters.AddWithValue("@s", DateTime.Now.AddDays(-gun));
            await using var r = await cmd.ExecuteReaderAsync(ct);
            while (await r.ReadAsync(ct)) if (Sayi(Convert.ToString(r.GetValue(0))) is { } n && !OzelIp(n)) adaylar.Add(n);
        }
        var bekleyen = adaylar.Where(n => Bul(n) is not { } b || (b.Hata != null && b.Tarih < DateTime.Now.AddDays(-hataGun))).ToList();
        int sorulan = 0, bulunan = 0, hata = 0, ayniBlok = 0, agHata = 0;
        KDurum = $"tur sürüyor: {bekleyen.Count} IP bekliyor";
        log.LogInformation("IP kurum (RDAP): {B} dış IP içinde {N} IP sorulmayı bekliyor ({K} blok kayıtlı){P}", adaylar.Count, bekleyen.Count, _kBloklar.Count, K["Proxy"] is { Length: > 0 } px1 ? $" · proxy {px1}" : " · proxy ayarı yok (sistem varsayılanı)");
        if (deneme) { log.LogInformation("IP kurum (RDAP): {N} IP sorulmayı bekliyor (deneme: sorulmadı)", bekleyen.Count); return; }
        using var http = new HttpClient(Handler()) { Timeout = TimeSpan.FromSeconds(30) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("DeltaFlow-RDAP/1.0");
        foreach (var n in bekleyen)
        {
            if (sorulan >= max || ct.IsCancellationRequested) break;
            if (Bul(n) is { Hata: null }) { ayniBlok++; continue; }   // bu turda aynı bloktan başka bir IP sorulup bulundu
            sorulan++;
            if (sorulan % 100 == 0) log.LogInformation("IP kurum (RDAP): {S} / {N} soruldu · {B} blok bulundu, {H} hata", sorulan, bekleyen.Count, bulunan, hata);
            var (b, dur) = await SorAsync(http, n, ct);
            if (dur) { KDurum = "RDAP sorgu sınırı (429): tur durduruldu, sonraki turda devam"; break; }
            // BAĞLANTI HATASI (ağ / proxy / zaman aşımı) kaydedilmez: ağ yokken tüm IP'ler 7 gün "hata" diye kilitlenmesin; arka arkaya 5'te tur durur
            if (b.Hata?.StartsWith("AG ") == true)
            {
                if (++agHata >= 5) { KDurum = $"RDAP'a ulaşılamıyor ({b.Hata[3..]}): tur durduruldu, sonraki çalıştırmada yeniden denenir"; break; }
                await Task.Delay(aralik, ct); continue;
            }
            agHata = 0;
            if (b.Hata == null) bulunan++; else hata++;
            await YazAsync(b, ct);
            _kBloklar = [.. _kBloklar.Where(x => !(x.Bas == b.Bas && x.Bit == b.Bit)), b];
            await Task.Delay(aralik, ct);
        }
        var sonTur = DateTime.Now;
        if (!KDurum.StartsWith("RDAP")) KDurum = $"{sonTur:dd.MM HH:mm} turu: {sorulan} soruldu, {bulunan} blok bulundu, {hata} hata, {ayniBlok} IP aynı bloktan; {Math.Max(0, bekleyen.Count - sorulan - ayniBlok)} IP sonraki turlara kaldı";
        log.LogInformation("IP kurum (RDAP): {D}{P}", KDurum, K["Proxy"] is { Length: > 0 } px0 ? $" · proxy {px0}" : "");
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
            MERGE {KTablo} t USING (SELECT @b AS BAS, @e AS BIT) s ON t.BAS = s.BAS AND t.BIT = s.BIT
            WHEN MATCHED THEN UPDATE SET NETNAME = @n, KURUM = @k, ULKE = @u, HATA = @h, TARIH = SYSDATETIME()
            WHEN NOT MATCHED THEN INSERT (BAS, BIT, NETNAME, KURUM, ULKE, HATA, TARIH) VALUES (@b, @e, @n, @k, @u, @h, SYSDATETIME());
            """, c);
        cmd.Parameters.AddWithValue("@b", b.Bas); cmd.Parameters.AddWithValue("@e", b.Bit);
        cmd.Parameters.AddWithValue("@n", (object?)b.Netname ?? DBNull.Value); cmd.Parameters.AddWithValue("@k", (object?)b.Kurum ?? DBNull.Value);
        cmd.Parameters.AddWithValue("@u", (object?)b.Ulke ?? DBNull.Value); cmd.Parameters.AddWithValue("@h", (object?)b.Hata ?? DBNull.Value);
        await cmd.ExecuteNonQueryAsync(ct);
    }
}

// RDAP İŞİ TARAMADAN BAĞIMSIZ (kullanıcı: "RDAP job'u başlarda olsun"): servis açılıştan IpKurum:IlkDakika=1 dk sonra, sonra her IpKurum:Saat=6 saatte bir;
// gece taramasını beklemez, tarama da onu beklemez (aynı anda iki tur çalışmaz). IpKurum:Acik=false kapatır.
sealed class IpKurumZamanlayici(Tarayici t, IConfiguration cfg, ILogger<IpKurumZamanlayici> log) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        try { await Task.Delay(TimeSpan.FromMinutes(cfg.GetValue("IpKurum:IlkDakika", 1.0)), ct); } catch (OperationCanceledException) { return; }
        while (!ct.IsCancellationRequested)
        {
            if (t.IpKurumAcik)
                try { await t.IpKurumDoldurAsync(false, ct); }
                catch (OperationCanceledException) when (ct.IsCancellationRequested) { return; }
                catch (Exception ex) { log.LogError(ex, "IP kurum (RDAP) doldurulamadı (sonraki turda yeniden denenir; elle: --ipkurum)"); }
            try { await Task.Delay(TimeSpan.FromHours(Math.Max(0.5, cfg.GetValue("IpKurum:Saat", 6.0))), ct); } catch (OperationCanceledException) { return; }
        }
    }
}
