using System.Net;
using System.Security.Cryptography;
using System.Text;

// API ANAHTARI (kullanıcı: "İnternete Açık Servisler" uygulaması domain dışı Ubuntu sunucusundan /api/ipbilgi'yi çağırıyor, Windows kimliği yok → 401; "bu API'ye özel anahtar verelim"):
// İstekte X-Api-Key başlığı varsa Windows kimliği / DokuPanel yetkisi YERİNE bu doğrulanır. Ayar (anahtarın KENDİSİ değil SHA-256 özeti; repoya girmez, sunucudaki appsettings'te):
//   "ApiAnahtarlari": [ { "Ad": "internete-acik-servisler", "AnahtarHash": "<64 hane hex>", "Ipler": ["10.x.x.x", "10.y.y.0/24"], "Yollar": ["/api/ipbilgi"] } ]
// Üçü birden şart: özet eşleşir (sabit zamanlı karşılaştırma), istek IP'si Ipler'de (boş liste = hiçbir IP), yol Yollar'dan biriyle başlar (boşsa yalnız /api/ipbilgi).
// Başarılı / başarısız her deneme loglanır; başarısızda 401 + kısa neden. Başlık yoksa eski davranış (Windows kimliği).
static class ApiAnahtar
{
    public static bool Dogrula(HttpContext ctx, IConfiguration cfg, ILogger log, out string sonuc)
    {
        string anahtar = ctx.Request.Headers["X-Api-Key"].ToString().Trim();
        var ip = ctx.Connection.RemoteIpAddress is { } a ? (a.IsIPv4MappedToIPv6 ? a.MapToIPv4() : a) : null;
        string yol = ctx.Request.Path.Value ?? "";
        byte[] ozet = SHA256.HashData(Encoding.UTF8.GetBytes(anahtar));
        foreach (var t in cfg.GetSection("ApiAnahtarlari").GetChildren())
        {
            string? hex = t["AnahtarHash"]?.Trim();
            if (hex is not { Length: 64 }) continue;
            byte[] beklenen;
            try { beklenen = Convert.FromHexString(hex); } catch (FormatException) { continue; }
            if (!CryptographicOperations.FixedTimeEquals(ozet, beklenen)) continue;
            string ad = t["Ad"] is { Length: > 0 } x ? x : "api";
            var ipler = t.GetSection("Ipler").Get<string[]>() ?? [];
            var yollar = t.GetSection("Yollar").Get<string[]>() is { Length: > 0 } yl ? yl : ["/api/ipbilgi"];
            if (!yollar.Any(y => yol.StartsWith(y, StringComparison.OrdinalIgnoreCase)))
            { log.LogWarning("API anahtarı {Ad}: izinsiz yol {Yol} ({Ip})", ad, yol, ip); sonuc = "Bu anahtar bu adres için geçerli değil."; return false; }
            if (ip == null || !ipler.Any(i => IpUyar(i.Trim(), ip)))
            { log.LogWarning("API anahtarı {Ad}: izinsiz kaynak IP {Ip} ({Yol})", ad, ip, yol); sonuc = $"Bu anahtar bu kaynak IP için geçerli değil ({ip})."; return false; }
            log.LogInformation("API anahtarı {Ad}: {Ip} {Yol}{Q}", ad, ip, yol, ctx.Request.QueryString);
            sonuc = ad;
            return true;
        }
        log.LogWarning("Geçersiz API anahtarı: {Ip} {Yol}", ip, yol);
        sonuc = "Geçersiz API anahtarı.";
        return false;
    }

    // tek IP ("10.1.2.3") ya da aralık ("10.1.2.0/24")
    static bool IpUyar(string izin, IPAddress ip)
    {
        if (!izin.Contains('/')) return IPAddress.TryParse(izin, out var t) && t.Equals(ip);
        var p = izin.Split('/');
        return IPAddress.TryParse(p[0], out var ag) && int.TryParse(p[1], out int n) && ag.AddressFamily == ip.AddressFamily
            && new System.Net.IPNetwork(ag, n).Contains(ip);
    }
}
