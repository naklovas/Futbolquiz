using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Data.SqlClient;

// DOLDURMA GECE SERVİSİNDE (DisErisimServisi/IpKurum.cs; kullanıcı: "dış erişim servisi yapacak diye anlamıştım"): DeltaFlow YALNIZ OKUR, 10 dk'da bir yeniden yükler.
// DIŞ IP → NETNAME / KURUM / ÜLKE (kullanıcı: "IP atıp kurum adı alacağım, whois gibi; netname alanı daha iyi, person bilgisi gereksiz"; "dışarıdan gelen IP'ler
// için bu bilgiyi çekmemiz lazım" → yalnız arka plan, yalnız dış erişim paneli; sunucu RDAP'a doğrudan çıkıyor). RDAP (WHOIS'in JSON hâli, anahtarsız):
// IpKurum:RdapUrl (varsayılan RIPE; RIPE dışı bloklarda ilgili kayıt kuruluşuna yönlendirir). Kişi (individual) kayıtları alınmaz; kurum yalnız kind=org varlığın fn'i.
// Sonuç IP BLOĞU olarak DF_IP_KURUM'a (sql/ip_kurum.sql) yazılır → aynı bloktaki IP'ler bir daha sorulmaz. Kaynak IP'ler DF_DIS_ERISIM_KAYNAK.DIS_IP (son IpKurum:Gun=30 gün).
// Dışarıdan gelen metin güvenilmez: uzunluk sınırlı saklanır, arayüzde kaçışlı basılır. Hata alan IP IpKurum:HataGun=7 gün yeniden sorulmaz.
sealed class IpKurumService(IConfiguration cfg)
{
    public sealed record Blok(long Bas, long Bit, string? Netname, string? Kurum, string? Ulke, string? Hata, DateTime Tarih);
    public sealed record Sonuc(string? Netname, string? Kurum, string? Ulke, string? Aralik, string? Hata = null);

    IConfigurationSection K => cfg.GetSection("IpKurum");
    public bool Acik => K.GetValue("Acik", true);
    static readonly Regex Ad = new(@"^[A-Za-z0-9_\.\[\]]+$");
    string T(string anahtar, string v) => K[anahtar] is { Length: > 0 } x && Ad.IsMatch(x) ? x : v;
    string Tablo => T("Tablo", "dbo.DF_IP_KURUM");
    string Baglanti => cfg["DisErisim:Baglanti"] is { Length: > 0 } b ? b
        : cfg.GetConnectionString("Envanter") ?? throw new InvalidOperationException("ConnectionStrings:Envanter tanımlı değil.");

    volatile List<Blok> _bloklar = [];
    DateTime _yukleme = DateTime.MinValue;
    public string Durum { get; private set; } = "gece servisi (DisErisimServisi) doldurur";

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
            _bloklar = l; _yukleme = DateTime.Now;
            Durum = $"{l.Count(b => b.Hata == null)} blok kayıtlı · gece servisi doldurur";
        }
        catch (SqlException ex) when (ex.Number == 208) { _yukleme = DateTime.Now; Durum = $"{Tablo} yok: sql/ip_kurum.sql betiğini çalıştırın"; throw new InvalidOperationException(Durum); }
    }
}
