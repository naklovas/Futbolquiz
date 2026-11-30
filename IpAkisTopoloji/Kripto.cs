using System.Globalization;
using System.IO.Compression;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Data.SqlClient;

// ---------------------------------------------------------------------------
// Kripto envanteri (wwwroot/kripto.html; kullanıcı: "RSA-2048 çözüldü deniyor — elimizdekilerle bunun envanteri çıkar mı?" → "ayrı sayfa olsun").
// YENİ TARAMA YOK: Tenable.sc'deki birikmiş Nessus sonuçlarından sunucu × port bazında:
//   10863 SSL sertifika bilgisi → anahtar türü + boyu, imza algoritması, bitiş, veren, kendinden imzalı
//   21643 desteklenen şifre takımları → anahtar değişimi (RSA = ileri gizlilik yok / ECDHE / DHE), zayıf şifreler, sürümler
//   70657 SSH algoritmaları → kex (kuantum sonrası hibrit mlkem / sntrup var mı), host anahtar türleri, zayıf algoritmalar
//   56984 / 20007 / 104743 / 121010 / 157288 / 136318 / 138330 TLS / SSL sürümleri; 69551 / 35291 / 57582 / 51192 / 15901 / 42873 / 65821 / 31705 / 26928 bulgu adları
// Zenginleştirme: ERT uygulama + sunucu adı, segment / VLAN / kurum, DMZ sınıfı (DisErisimService.Sinifla), Nessus DMZ asset'i, internetten erişilen
// (DF_DIS_ERISIM). Seviye: acil (bugün zayıf) | yuksek (ileri gizlilik yok, sertifika bitiyor) | plan (klasik algoritma — PQC geçişine) | pq | bilinmiyor.
// Sonuç bellekte + DF_KRIPTO_ENVANTER (sql/kripto_envanter.sql; gzip JSON, son Kripto:KayitSayisi). Kör noktalar sayfada yazılı (yalnız Nessus'un gördüğü).
// ---------------------------------------------------------------------------
record KriptoIstek(string? Kapsam, List<string>? Ipler, List<string>? Segmentler);

sealed class KriptoSatir
{
    public string Ip { get; set; } = "";
    public string Port { get; set; } = "";
    public string Protokol { get; set; } = "tcp";
    public string? Tur { get; set; }                 // TLS | SSH
    public string? Dns { get; set; }
    public string? Sunucu { get; set; }
    public string? Uygulama { get; set; }
    public string? Segment { get; set; }
    public string? Vlan { get; set; }
    public string? Kurum { get; set; }
    public string? Domain { get; set; }
    public string? DmzSinif { get; set; }            // DMZ | CORE | TEST | null (EPG > domain > IP aralığı)
    public bool? NessusDmz { get; set; }
    public string? Internet { get; set; }            // "port" (bu IP:port internetten erişiliyor) | "sunucu" (IP'nin başka portu) | null
    // sertifika
    public string? Konu { get; set; }
    public string? Veren { get; set; }
    public string? AnahtarAlg { get; set; }          // RSA | EC | DSA | Ed25519 | (SSH'ta) "RSA, Ed25519"
    public int? AnahtarBit { get; set; }
    public string? ImzaAlg { get; set; }
    public DateTime? Bitis { get; set; }
    public bool KendindenImzali { get; set; }
    // TLS
    public List<string> Surumler { get; set; } = [];
    public List<string> Kex { get; set; } = [];      // RSA | ECDHE | DHE | ECDHE (TLS 1.3)
    public bool? IleriGizlilik { get; set; }          // null = şifre takımı listesi (21643) yok
    public bool RsaKex { get; set; }
    public int Sifreler { get; set; }
    public List<string> Zayif { get; set; } = [];
    // SSH
    public List<string> SshKex { get; set; } = [];
    public List<string> SshAnahtar { get; set; } = [];
    public List<string> SshSifre { get; set; } = [];
    public bool PqKex { get; set; }
    public List<string> Bulgular { get; set; } = [];
    public string? Son { get; set; }
    public string Seviye { get; set; } = "bilinmiyor";
    public List<string> Nedenler { get; set; } = [];
}

sealed class KriptoIs
{
    public string Id { get; } = Guid.NewGuid().ToString("N")[..12];
    public string Kapsam { get; set; } = "";
    public string Kullanici { get; set; } = "";
    public DateTime Baslangic { get; } = DateTime.Now;
    public DateTime? Bitis { get; set; }
    public string Durum { get; set; } = "calisiyor";   // calisiyor | bitti | hata | durduruldu
    public string Asama { get; set; } = "başlıyor";
    public int Okunan { get; set; }
    public long Toplam { get; set; }
    public bool Kesik { get; set; }
    public string? Hata { get; set; }
    public List<string> Uyarilar { get; } = [];
    public List<KriptoSatir>? Satirlar { get; set; }
    public int? KayitId { get; set; }
    public CancellationTokenSource Cts { get; } = new();
}

record KriptoExcelIstek(int? Kayit, List<string>? Anahtarlar, string? Suzgec);
record KriptoKayit(int Id, string Kapsam, DateTime Tarih, string? Kullanici, int Satir, bool Kesik);

sealed class KriptoService(IConfiguration cfg, NessusService nessus, EnvanterService envanter, DisErisimService dis, ILogger<KriptoService> log)
{
    static readonly int[] VarsayilanPluginler = [10863, 21643, 70657, 56984, 20007, 104743, 121010, 157288, 136318, 138330,
        69551, 35291, 57582, 51192, 15901, 42873, 65821, 31705, 26928];
    // Bulgu adı olarak satıra yazılanlar (çıktısı ayrıca ayrıştırılmayanlar)
    static readonly HashSet<string> BulguPluginleri = ["69551", "35291", "57582", "51192", "15901", "42873", "65821", "31705", "26928"];
    static readonly HashSet<string> AcilBulgular = ["69551", "35291", "15901", "42873", "65821", "31705", "26928"];

    // çıktısı ayrıştırılan plugin'ler; diğerlerinde (TLS sürüm plugin'leri, bulgular) yalnız varlık / ad yeter
    static bool MetinGerek(int p) => p is 10863 or 21643 or 70657 or 56984 or 20007 || !(BulguPluginleri.Contains(p.ToString()) || p is 104743 or 121010 or 157288 or 136318 or 138330);

    IConfigurationSection K => cfg.GetSection("Kripto");
    int[] Pluginler => K.GetSection("Pluginler").Get<int[]>() is { Length: > 0 } p ? p : VarsayilanPluginler;
    string Tablo => K["Tablo"] is { Length: > 0 } t && Regex.IsMatch(t, @"^[A-Za-z0-9_.\[\]]+$") ? t : "dbo.DF_KRIPTO_ENVANTER";
    string? Baglanti => K["Baglanti"] is { Length: > 0 } b ? b : cfg.GetConnectionString("Envanter");

    readonly object _kilit = new();
    KriptoIs? _is;
    public KriptoIs? Is => _is;

    public KriptoIs Baslat(KriptoIstek r, string kim)
    {
        string kapsam = (r.Kapsam ?? "tum").ToLowerInvariant();
        if (kapsam is not ("tum" or "dmz" or "ip" or "segment")) throw new InvalidOperationException("Kapsam tum | dmz | ip | segment olmalı.");
        if (kapsam == "ip" && !(r.Ipler?.Any(x => !string.IsNullOrWhiteSpace(x)) ?? false)) throw new InvalidOperationException("IP listesi boş.");
        if (kapsam == "segment" && !(r.Segmentler?.Any(x => !string.IsNullOrWhiteSpace(x)) ?? false)) throw new InvalidOperationException("Segment seçilmedi.");
        if (!nessus.Acik) throw new InvalidOperationException("Nessus tanımlı değil (Nessus:BaseUrl) — kripto envanteri Nessus sonuçlarından çıkarılır.");
        lock (_kilit)
        {
            if (_is is { Durum: "calisiyor" }) throw new InvalidOperationException("Bir kripto envanteri taraması zaten sürüyor.");
            var j = new KriptoIs { Kullanici = kim };
            _is = j;
            _ = Task.Run(() => CalisAsync(j, kapsam, r));
            return j;
        }
    }

    public void Durdur() => _is?.Cts.Cancel();

    async Task CalisAsync(KriptoIs j, string kapsam, KriptoIstek r)
    {
        var ct = j.Cts.Token;
        try
        {
            j.Asama = "envanter okunuyor";
            EnvanterSnapshot? env = null;
            try { env = await envanter.GetAsync(false, ct); }
            catch (Exception ex) when (ex is not OperationCanceledException) { j.Uyarilar.Add("Envanter okunamadı (uygulama / segment boş kalır): " + ex.Message); }

            List<string>? ipler = null; string? assetId = null;
            switch (kapsam)
            {
                case "tum":
                    j.Kapsam = "Tüm Nessus repository" + (nessus.RepoListesi.Length > 0 ? $" ({string.Join(", ", nessus.RepoListesi)})" : "");
                    break;
                case "dmz":
                    string tanim = cfg["Zafiyet:DmzAsset"] ?? throw new InvalidOperationException("Zafiyet:DmzAsset tanımlı değil.");
                    j.Asama = "Nessus DMZ asset'i aranıyor";
                    var (a, h) = await nessus.AssetBulAsync(tanim, ct);
                    assetId = a?.Id ?? throw new InvalidOperationException(h ?? "DMZ asset'i bulunamadı.");
                    j.Kapsam = $"Nessus DMZ asset'i: {a.Ad}";
                    break;
                case "ip":
                    ipler = r.Ipler!.SelectMany(x => Regex.Matches(x, @"\b\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?\b").Select(m => m.Value)).Distinct().ToList();
                    if (ipler.Count == 0) throw new InvalidOperationException("Listede IP bulunamadı.");
                    j.Kapsam = $"{ipler.Count} IP / CIDR";
                    break;
                case "segment":
                    if (env == null) throw new InvalidOperationException("Segment kapsamı için envanter gerekli.");
                    var istenen = r.Segmentler!.Select(x => x.Trim()).Where(x => x != "").ToList();
                    ipler = env.Segments.Where(s => istenen.Any(i => string.Equals(s.Label, i, StringComparison.OrdinalIgnoreCase) || s.Cidr == i))
                        .Select(s => s.Cidr).Union(istenen.Where(i => Regex.IsMatch(i, @"^\d{1,3}(\.\d{1,3}){3}/\d{1,2}$"))).Distinct().ToList();
                    if (ipler.Count == 0) throw new InvalidOperationException("Seçilen segmentlerin CIDR'ı bulunamadı.");
                    j.Kapsam = $"Segment: {string.Join(", ", istenen.Take(5))}{(istenen.Count > 5 ? $" +{istenen.Count - 5}" : "")} ({ipler.Count} CIDR)";
                    break;
            }

            // Plugin BAŞINA ayrı sorgu (kullanıcı: tüm repo 200.000 kayıtta kesildi): hepsi tek sorguda iken sınıra kalabalık plugin'ler (21643 şifre listesi,
            // 10863 sertifika…) dolduruyor, sıradaki plugin'ler HİÇ okunmayabiliyordu. Artık her plugin kendi Kripto:MaxSayfa sınırıyla okunur, kesilen plugin
            // ve gerçek toplamı uyarıda yazılır. Çıktısı ayrıştırılmayan (yalnız varlığı önemli) plugin'lerin metni bellekte tutulmaz.
            int gun = K.GetValue("NessusGun", nessus.AcikGun), maxSayfa = Math.Max(1, K.GetValue("MaxSayfa", 100));
            var kayitlar = new List<NessusService.NessusKayit>();
            var kesilen = new List<string>();
            var pl = Pluginler.Distinct().ToList();
            long oncekiToplam = 0;
            for (int i = 0; i < pl.Count; i++)
            {
                int p = pl[i];
                j.Asama = $"Nessus sonuçları okunuyor: plugin {p} ({i + 1}/{pl.Count})";
                long top = 0; int bas = kayitlar.Count;
                var (l, kes) = await nessus.PluginKayitlariAsync([p], ipler, assetId, gun, maxSayfa,
                    (o, t) => { top = t; j.Okunan = bas + o; j.Toplam = oncekiToplam + t; }, ct, metin: MetinGerek(p));
                kayitlar.AddRange(l);
                oncekiToplam += Math.Max(top, l.Count);
                if (kes) kesilen.Add($"{p} ({l.Count:N0} / {top:N0})");
            }
            j.Kesik = kesilen.Count > 0;
            if (j.Kesik) j.Uyarilar.Add($"Nessus sonucu Kripto:MaxSayfa={maxSayfa} sınırında (plugin başına {maxSayfa * Math.Clamp(cfg.GetValue("Nessus:SayfaBoyutu", 2000), 100, 10000):N0} kayıt) " +
                $"kesildi — okunan / toplam: {string.Join(", ", kesilen)}. Kripto:MaxSayfa'yı artırın ya da kapsamı daraltın.");

            j.Asama = "ayrıştırılıyor";
            var satirlar = kayitlar.Where(k => k.Port != "0").GroupBy(k => (k.Ip, k.Port, k.Protokol)).Select(g => Coz(g.Key.Ip, g.Key.Port, g.Key.Protokol, g.ToList())).ToList();

            j.Asama = "envanterle zenginleştiriliyor";
            Func<string, bool>? dmz = null;
            try { (dmz, var dh) = await dis.DmzIcerirAsync(ct); if (dh != null) j.Uyarilar.Add(dh); }
            catch (Exception ex) when (ex is not OperationCanceledException) { j.Uyarilar.Add("Nessus DMZ asset'i okunamadı: " + ex.Message); }
            HashSet<string>? internet = null;
            try { internet = await dis.DisErisilenlerAsync(ct); }
            catch (Exception ex) when (ex is not OperationCanceledException) { j.Uyarilar.Add("İnternetten erişilenler (DF_DIS_ERISIM) okunamadı: " + ex.Message); }
            var internetIp = internet?.Select(x => x[..x.LastIndexOf(':')]).ToHashSet();
            foreach (var s in satirlar)
            {
                if (env != null)
                {
                    var m = env.Match(s.Ip, s.Port);
                    var uyg = m.Apps.Where(h => m.Kind is "ip-port" or "vip" || !env.IsSystemApp(h.AppName)).Select(h => h.AppName).OfType<string>()
                        .Where(x => !string.IsNullOrWhiteSpace(x)).Distinct(StringComparer.OrdinalIgnoreCase).Take(4).ToList();
                    if (uyg.Count > 0) s.Uygulama = string.Join(" | ", uyg) + (m.Kind is "ip" ? " (IP)" : m.Kind is "vip-ip" ? " (VIP IP)" : "");
                    s.Sunucu = env.AppsOnIp(s.Ip).Select(h => h.UnixName).FirstOrDefault(x => !string.IsNullOrWhiteSpace(x));
                    var seg = env.FindSegment(s.Ip);
                    s.Segment = seg?.Label; s.Vlan = seg?.Vlan; s.Domain = seg?.Domain;
                    s.Kurum = KurumBilgi.Of(cfg, env, s.Ip);
                    s.DmzSinif = dis.Sinifla(s.Ip, seg?.EpgName, seg?.Domain).Sinif;
                }
                s.Sunucu ??= s.Dns;
                if (dmz != null) s.NessusDmz = dmz(s.Ip);
                if (internet != null) s.Internet = internet.Contains($"{s.Ip}:{s.Port}") ? "port" : internetIp!.Contains(s.Ip) ? "sunucu" : null;
                Seviyele(s);
            }
            j.Satirlar = satirlar.OrderBy(s => SeviyeSira(s.Seviye)).ThenBy(s => s.Internet == null).ThenBy(s => s.Ip, StringComparer.Ordinal).ThenBy(s => int.TryParse(s.Port, out int p) ? p : 0).ToList();

            j.Asama = "kaydediliyor";
            try { j.KayitId = await KaydetAsync(j, CancellationToken.None); }
            catch (Exception ex) { j.Uyarilar.Add($"Sonuç veritabanına kaydedilemedi (yalnız bellekte; sql/kripto_envanter.sql çalıştırıldı mı?): {ex.Message}"); }
            j.Asama = "bitti"; j.Durum = "bitti";
        }
        catch (OperationCanceledException) { j.Durum = "durduruldu"; j.Asama = "durduruldu"; }
        catch (Exception ex)
        {
            j.Durum = "hata"; j.Hata = ex.Message; j.Asama = "hata";
            log.LogWarning(ex, "Kripto envanteri hata verdi");
        }
        finally { j.Bitis = DateTime.Now; }
    }

    // ---------------- ayrıştırma ----------------
    static KriptoSatir Coz(string ip, string port, string proto, List<NessusService.NessusKayit> l)
    {
        var s = new KriptoSatir { Ip = ip, Port = port, Protokol = proto, Dns = l.Select(x => x.Dns ?? x.Netbios).FirstOrDefault(x => x != null) };
        var surum = new SortedSet<string>(StringComparer.Ordinal);
        long son = 0;
        foreach (var k in l)
        {
            son = Math.Max(son, k.Son);
            string o = k.Metin;
            switch (k.PluginId)
            {
                case "10863": Sertifika(s, o); s.Tur ??= "TLS"; break;
                case "21643": Sifreler(s, o, surum); s.Tur ??= "TLS"; break;
                case "70657": Ssh(s, o); s.Tur = "SSH"; break;
                case "56984": foreach (var v in NessusService.TlsSurumleri(o)) surum.Add(v); s.Tur ??= "TLS"; break;
                case "20007": foreach (var v in NessusService.TlsSurumleri(o).Where(x => x.StartsWith("SSL"))) surum.Add(v); s.Tur ??= "TLS"; break;
                case "104743": surum.Add("TLS 1.0"); s.Tur ??= "TLS"; break;
                case "121010": case "157288": surum.Add("TLS 1.1"); s.Tur ??= "TLS"; break;
                case "136318": surum.Add("TLS 1.2"); s.Tur ??= "TLS"; break;
                case "138330": surum.Add("TLS 1.3"); s.Tur ??= "TLS"; break;
            }
            if (BulguPluginleri.Contains(k.PluginId) && !s.Bulgular.Contains($"{k.PluginId} {k.PluginAd}")) s.Bulgular.Add($"{k.PluginId} {k.PluginAd}");
            if (k.PluginId == "57582") s.KendindenImzali = true;
        }
        s.Surumler = [.. surum];
        s.Son = son > 0 ? DateTimeOffset.FromUnixTimeSeconds(son).ToLocalTime().ToString("yyyy-MM-dd") : null;
        return s;
    }

    static string? Alan(string o, string ad) =>
        Regex.Match(o, $@"^\s*{Regex.Escape(ad)}\s*:\s*(.+?)\s*$", RegexOptions.Multiline | RegexOptions.IgnoreCase) is { Success: true } m ? m.Groups[1].Value : null;
    static string Norm(string x) => Regex.Replace(x, @"\s+", " ").Trim().ToLowerInvariant();

    internal static void Sertifika(KriptoSatir s, string o)
    {
        string Bolum(string bas, string son) =>
            Regex.Match(o, $@"{bas}\s*:(.*?)(?:{son})", RegexOptions.Singleline | RegexOptions.IgnoreCase) is { Success: true } m ? m.Groups[1].Value : "";
        string konu = Bolum("Subject Name", @"Issuer Name|Serial Number"), veren = Bolum("Issuer Name", @"Serial Number|^\s*Version\s*:");
        s.Konu ??= Alan(konu, "Common Name");
        s.Veren ??= Alan(veren, "Common Name") ?? Alan(veren, "Organization");
        if (konu.Trim() != "" && Norm(konu) == Norm(veren)) s.KendindenImzali = true;
        s.ImzaAlg ??= Alan(o, "Signature Algorithm");
        string pk = Regex.Match(o, @"Public Key Info\s*:(.*?)(?:Signature Length|^\s*Signature\s*:|Extension\s*:|\z)", RegexOptions.Singleline | RegexOptions.IgnoreCase | RegexOptions.Multiline)
            is { Success: true } p ? p.Groups[1].Value : "";
        if (Alan(pk, "Algorithm") is { } alg) s.AnahtarAlg ??= AlgAd(alg);
        if (Regex.Match(pk, @"Key Length\s*:\s*(\d+)", RegexOptions.IgnoreCase) is { Success: true } b) s.AnahtarBit ??= int.Parse(b.Groups[1].Value);
        s.Bitis ??= TarihCoz(Alan(o, "Not Valid After"));
    }
    static string AlgAd(string a)
    {
        string x = a.ToLowerInvariant();
        return x.Contains("rsa") ? "RSA" : x.Contains("ed25519") ? "Ed25519" : x.Contains("ed448") ? "Ed448" : x.Contains("elliptic") || x.Contains("ec public") || x.Contains("ecpublic") || x.StartsWith("ec") ? "EC"
            : x.Contains("dsa") ? "DSA" : a.Trim();
    }
    internal static DateTime? TarihCoz(string? t)
    {
        if (string.IsNullOrWhiteSpace(t)) return null;
        t = Regex.Replace(Regex.Replace(t, @"\s+(GMT|UTC)\s*$", ""), @"\s+", " ").Trim();
        string[] bicim = ["MMM d HH:mm:ss yyyy", "MMM dd HH:mm:ss yyyy", "ddd MMM d HH:mm:ss yyyy", "yyyy-MM-dd HH:mm:ss", "yyyy-MM-dd"];
        return DateTime.TryParseExact(t, bicim, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var d) ? d : null;
    }

    static readonly Regex SifreYeni = new(@"^\s*(\S+)\s+0x[0-9A-Fa-f]{2}\s*,\s*0x[0-9A-Fa-f]{2}\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s*$");
    static readonly Regex SifreEski = new(@"^\s*(\S+)\s+Kx=(\S+)\s+Au=(\S+)\s+Enc=(\S+)\s+Mac=(\S+)", RegexOptions.IgnoreCase);
    static readonly Regex ZayifSifre = new(@"rc4|(?<![a-z])3?des(?![a-z])|des-cbc|null|exp(ort)?(?![a-z])|anon|idea|seed|rc2|md5", RegexOptions.IgnoreCase);
    internal static void Sifreler(KriptoSatir s, string o, SortedSet<string> surum)
    {
        string? v = null, guc = null;
        var kex = new SortedSet<string>(s.Kex, StringComparer.Ordinal);
        foreach (var l in o.Split('\n'))
        {
            if (Regex.Match(l, @"SSL Version\s*:\s*(\S+)", RegexOptions.IgnoreCase) is { Success: true } mv) { v = SurumAd(mv.Groups[1].Value); if (v != null) surum.Add(v); continue; }
            if (Regex.Match(l, @"^\s*(Low|Medium|High|Null)\b.*Ciphers", RegexOptions.IgnoreCase) is { Success: true } mg) { guc = mg.Groups[1].Value.ToLowerInvariant(); continue; }
            var m = SifreYeni.Match(l);
            if (!m.Success) m = SifreEski.Match(l);
            if (!m.Success || m.Groups[1].Value is "Name" || m.Groups[1].Value.StartsWith("---")) continue;
            string ad = m.Groups[1].Value, kx = m.Groups[2].Value, au = m.Groups[3].Value, enc = m.Groups[4].Value;
            s.Sifreler++;
            string k = Regex.Replace(kx, @"\(.*\)$", "").ToUpperInvariant();
            k = k is "-" or "" or "NONE" ? (v == "TLS 1.3" || ad.StartsWith("TLS_AES") || ad.StartsWith("TLS_CHACHA") ? "ECDHE (TLS 1.3)" : "?")
                : k.StartsWith("ECDH") ? "ECDHE" : k.StartsWith("DH") || k == "EDH" ? "DHE" : k.StartsWith("RSA") ? "RSA" : k;
            kex.Add(k);
            if (k == "RSA") s.RsaKex = true;
            if (guc is "low" or "medium" or "null" || ZayifSifre.IsMatch(ad) || ZayifSifre.IsMatch(enc) || au.Equals("None", StringComparison.OrdinalIgnoreCase))
                if (!s.Zayif.Contains(ad)) s.Zayif.Add(ad);
        }
        s.Kex = [.. kex];
        if (s.Sifreler > 0) s.IleriGizlilik = kex.Any(x => x.StartsWith("ECDHE") || x == "DHE");
    }
    static string? SurumAd(string v)
    {
        string x = v.ToUpperInvariant().Replace("V", "").Replace(".", "");
        return x switch
        {
            "SSL2" => "SSL 2.0", "SSL3" => "SSL 3.0", "TLS1" or "TLS10" => "TLS 1.0", "TLS11" => "TLS 1.1", "TLS12" => "TLS 1.2", "TLS13" => "TLS 1.3", _ => null
        };
    }

    static readonly Regex SshZayif = new(@"^(diffie-hellman-group1-sha1|ssh-dss|arcfour.*|.*-cbc|3des.*|blowfish.*|cast128.*|des.*|hmac-md5.*|rsa1024.*)$", RegexOptions.IgnoreCase);
    static readonly Regex SshSha1 = new(@"^(diffie-hellman-group14-sha1|diffie-hellman-group-exchange-sha1|ssh-rsa|hmac-sha1.*)$", RegexOptions.IgnoreCase);
    internal static void Ssh(KriptoSatir s, string o)
    {
        string? bolum = null;
        var d = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
        foreach (var l0 in o.Split('\n'))
        {
            string l = l0.TrimEnd();
            if (Regex.Match(l, @"options for (\S+?)\s*:", RegexOptions.IgnoreCase) is { Success: true } m) { bolum = m.Groups[1].Value; continue; }
            if (bolum == null || l.Trim() == "") continue;
            if (!char.IsWhiteSpace(l[0])) { bolum = null; continue; }
            (d.TryGetValue(bolum, out var x) ? x : d[bolum] = []).Add(l.Trim());
        }
        List<string> Al(params string[] k) => k.SelectMany(a => d.TryGetValue(a, out var v) ? v : []).Distinct().ToList();
        s.SshKex = Al("kex_algorithms");
        s.SshAnahtar = Al("server_host_key_algorithms");
        s.SshSifre = Al("encryption_algorithms_server_to_client", "encryption_algorithms_client_to_server");
        s.PqKex = s.SshKex.Any(x => Regex.IsMatch(x, "mlkem|sntrup|kyber", RegexOptions.IgnoreCase));
        var tur = s.SshAnahtar.Select(a => a.Contains("rsa") ? "RSA" : a.Contains("ed25519") ? "Ed25519" : a.Contains("ecdsa") ? "EC" : a.Contains("dss") ? "DSA" : null)
            .OfType<string>().Distinct().ToList();
        if (tur.Count > 0) s.AnahtarAlg = string.Join(", ", tur);
        foreach (var a in s.SshKex.Concat(s.SshAnahtar).Concat(s.SshSifre).Concat(Al("mac_algorithms_server_to_client")).Where(a => SshZayif.IsMatch(a)))
            if (!s.Zayif.Contains(a)) s.Zayif.Add(a);
    }

    // ---------------- seviye ----------------
    static int SeviyeSira(string s) => s switch { "acil" => 0, "yuksek" => 1, "plan" => 2, "pq" => 3, _ => 4 };
    internal static void Seviyele(KriptoSatir s)
    {
        var acil = new List<string>(); var yuk = new List<string>(); var not = new List<string>();
        bool rsa = s.AnahtarAlg?.Contains("RSA") == true;
        if (rsa && s.AnahtarBit is int b && b < 2048) acil.Add($"RSA {b} bit (2048'den kısa)");
        if (s.AnahtarAlg?.Contains("DSA") == true && s.AnahtarAlg?.Contains("ECDSA") != true) acil.Add("DSA anahtarı");
        if (s.ImzaAlg != null && Regex.IsMatch(s.ImzaAlg, @"md5|md2|sha-?1(?![0-9])", RegexOptions.IgnoreCase)) acil.Add($"zayıf imza: {s.ImzaAlg}");
        var eski = s.Surumler.Where(v => v.StartsWith("SSL") || v is "TLS 1.0" or "TLS 1.1").ToList();
        if (eski.Count > 0) acil.Add("eski protokol: " + string.Join(", ", eski));
        if (s.Zayif.Count > 0) acil.Add("zayıf algoritma: " + string.Join(", ", s.Zayif.Take(4)) + (s.Zayif.Count > 4 ? $" +{s.Zayif.Count - 4}" : ""));
        if (s.Bitis is DateTime bt && bt < DateTime.UtcNow) acil.Add($"sertifikanın süresi dolmuş ({bt:dd.MM.yyyy})");
        foreach (var bl in s.Bulgular.Where(x => AcilBulgular.Contains(x.Split(' ')[0])))
            if (!acil.Any(a => a.Contains(bl))) acil.Add("Nessus: " + bl);
        if (s.RsaKex) yuk.Add("RSA anahtar değişimi (ileri gizlilik yok): özel anahtar ele geçerse ya da kırılırsa kaydedilmiş TÜM trafik çözülür");
        if (s.Bitis is DateTime bt2 && bt2 >= DateTime.UtcNow && bt2 < DateTime.UtcNow.AddDays(30)) yuk.Add($"sertifika {(int)(bt2 - DateTime.UtcNow).TotalDays} gün içinde doluyor");
        if (s.KendindenImzali) not.Add("kendinden imzalı sertifika");
        if (s.Bulgular.Any(x => x.StartsWith("51192 "))) not.Add("güvenilmeyen sertifika (Nessus 51192)");
        if (s.Tur == "SSH" && s.SshKex.Concat(s.SshAnahtar).Any(a => SshSha1.IsMatch(a))) not.Add("SHA-1 tabanlı SSH algoritmaları da sunuluyor");
        bool bilgi = s.AnahtarAlg != null || s.Sifreler > 0 || s.Surumler.Count > 0 || s.SshKex.Count > 0;
        string plan = s.Tur == "SSH"
            ? (s.PqKex ? "SSH'ta kuantum sonrası hibrit anahtar değişimi var; host anahtarı klasik (" + (s.AnahtarAlg ?? "?") + ")"
                : "klasik SSH anahtar değişimi — kuantuma dayanıksız, PQC geçiş planına")
            : $"klasik algoritma ({(s.AnahtarAlg ?? "anahtar türü bilinmiyor")}{(s.AnahtarBit is int kb ? " " + kb : "")}) — kuantuma dayanıksız, PQC geçiş planına";
        s.Seviye = acil.Count > 0 ? "acil" : yuk.Count > 0 ? "yuksek" : s.PqKex ? "pq" : bilgi ? "plan" : "bilinmiyor";
        s.Nedenler = [.. acil, .. yuk, .. not];
        if (bilgi) s.Nedenler.Add(plan);
    }

    // ---------------- kayıt (DF_KRIPTO_ENVANTER) ----------------
    static readonly JsonSerializerOptions Js = new(JsonSerializerDefaults.Web);
    async Task<int?> KaydetAsync(KriptoIs j, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(Baglanti)) return null;
        using var ms = new MemoryStream();
        using (var gz = new GZipStream(ms, CompressionLevel.Optimal, true)) await JsonSerializer.SerializeAsync(gz, new { j.Uyarilar, j.Satirlar }, Js, ct);
        await using var c = new SqlConnection(Baglanti);
        await c.OpenAsync(ct);
        await using var cmd = new SqlCommand($"""
            INSERT INTO {Tablo} (KAPSAM, TARIH, KULLANICI, SATIR, KESIK, SONUC) OUTPUT inserted.ID VALUES (@k, SYSDATETIME(), @u, @n, @ke, @s);
            DELETE FROM {Tablo} WHERE ID NOT IN (SELECT TOP (@m) ID FROM {Tablo} ORDER BY ID DESC);
            """, c);
        cmd.Parameters.AddWithValue("@k", j.Kapsam.Length > 1000 ? j.Kapsam[..1000] : j.Kapsam);
        cmd.Parameters.AddWithValue("@u", j.Kullanici);
        cmd.Parameters.AddWithValue("@n", j.Satirlar?.Count ?? 0);
        cmd.Parameters.AddWithValue("@ke", j.Kesik);
        cmd.Parameters.AddWithValue("@s", ms.ToArray());
        cmd.Parameters.AddWithValue("@m", Math.Max(1, K.GetValue("KayitSayisi", 10)));
        try { return (int)(await cmd.ExecuteScalarAsync(ct))!; }
        catch (SqlException ex) when (ex.Number == 208) { throw new InvalidOperationException($"{Tablo} tablosu yok"); }
    }

    public async Task<List<KriptoKayit>> KayitlarAsync(CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(Baglanti)) return [];
        await using var c = new SqlConnection(Baglanti);
        await c.OpenAsync(ct);
        await using var cmd = new SqlCommand($"SELECT ID, KAPSAM, TARIH, KULLANICI, SATIR, KESIK FROM {Tablo} ORDER BY ID DESC", c);
        var l = new List<KriptoKayit>();
        try
        {
            await using var r = await cmd.ExecuteReaderAsync(ct);
            while (await r.ReadAsync(ct))
                l.Add(new KriptoKayit(r.GetInt32(0), r.GetString(1), r.GetDateTime(2), r.IsDBNull(3) ? null : r.GetString(3), r.GetInt32(4), r.GetBoolean(5)));
        }
        catch (SqlException ex) when (ex.Number == 208) { throw new InvalidOperationException($"{Tablo} tablosu yok — sql/kripto_envanter.sql betiğini doku DB'de çalıştırın (sonuçlar şimdilik yalnız bellekte)."); }
        return l;
    }

    sealed record Paket(List<string>? Uyarilar, List<KriptoSatir>? Satirlar);
    // kayit verilmezse: bellekteki biten iş, yoksa en son kayıt
    public async Task<(KriptoKayit? Kayit, List<string> Uyarilar, List<KriptoSatir> Satirlar)?> SonucAsync(int? kayit, CancellationToken ct)
    {
        if (kayit == null && _is is { Durum: "bitti", Satirlar: { } st } j)
            return (j.KayitId is int id ? new KriptoKayit(id, j.Kapsam, j.Bitis ?? j.Baslangic, j.Kullanici, st.Count, j.Kesik)
                : new KriptoKayit(0, j.Kapsam, j.Bitis ?? j.Baslangic, j.Kullanici, st.Count, j.Kesik), j.Uyarilar, st);
        if (string.IsNullOrWhiteSpace(Baglanti)) return null;
        await using var c = new SqlConnection(Baglanti);
        await c.OpenAsync(ct);
        await using var cmd = new SqlCommand($"SELECT TOP 1 ID, KAPSAM, TARIH, KULLANICI, SATIR, KESIK, SONUC FROM {Tablo} {(kayit != null ? "WHERE ID = @id" : "")} ORDER BY ID DESC", c);
        if (kayit != null) cmd.Parameters.AddWithValue("@id", kayit.Value);
        try
        {
            await using var r = await cmd.ExecuteReaderAsync(ct);
            if (!await r.ReadAsync(ct)) return null;
            var k = new KriptoKayit(r.GetInt32(0), r.GetString(1), r.GetDateTime(2), r.IsDBNull(3) ? null : r.GetString(3), r.GetInt32(4), r.GetBoolean(5));
            using var gz = new GZipStream(new MemoryStream((byte[])r.GetValue(6)), CompressionMode.Decompress);
            var p = await JsonSerializer.DeserializeAsync<Paket>(gz, Js, ct);
            var satirlar = p?.Satirlar ?? [];
            foreach (var s in satirlar) Seviyele(s);   // "süresi dolmuş / doluyor" bugüne göre yeniden
            return (k, p?.Uyarilar ?? [], satirlar);
        }
        catch (SqlException ex) when (ex.Number == 208) { return null; }
    }

    // ---------------- Excel ----------------
    public static byte[] Excel(KriptoKayit? k, List<string> uyarilar, List<KriptoSatir> l, string? suzgec = null, int? tumSatir = null)
    {
        static string Ad(string s) => s switch { "acil" => "ACİL", "yuksek" => "YÜKSEK", "plan" => "PLANLA (kuantum)", "pq" => "PQ hibrit", _ => "bilinmiyor" };
        string J(IEnumerable<string> x) => string.Join(", ", x);
        object?[] Satir(KriptoSatir s) => [Ad(s.Seviye), s.Ip, int.TryParse(s.Port, out int p) ? p : s.Port, s.Tur, s.Sunucu, s.Uygulama, s.Segment, s.Vlan, s.Kurum,
            s.DmzSinif, s.NessusDmz switch { true => "evet", false => "hayır", _ => "" }, s.Internet switch { "port" => "bu port", "sunucu" => "sunucunun başka portu", _ => "" },
            s.AnahtarAlg, s.AnahtarBit, s.ImzaAlg, s.Bitis?.ToString("yyyy-MM-dd"), s.Veren, s.Konu, s.KendindenImzali ? "evet" : "",
            J(s.Surumler), J(s.Kex), s.IleriGizlilik switch { true => "var", false => "YOK", _ => "" }, J(s.Zayif), J(s.SshKex), J(s.SshAnahtar), s.PqKex ? "evet" : "",
            J(s.Bulgular), string.Join(" · ", s.Nedenler), s.Son];
        object?[] Bas = ["SEVİYE", "IP", "PORT", "TÜR", "SUNUCU", "UYGULAMA (ERT)", "SEGMENT", "VLAN", "KURUM", "DMZ SINIFI", "NESSUS DMZ", "İNTERNETTEN ERİŞİM",
            "ANAHTAR TÜRÜ", "ANAHTAR BİT", "İMZA ALGORİTMASI", "SERTİFİKA BİTİŞ", "VEREN (CA)", "KONU (CN)", "KENDİNDEN İMZALI", "TLS / SSL SÜRÜMLERİ",
            "ANAHTAR DEĞİŞİMİ", "İLERİ GİZLİLİK", "ZAYIF ALGORİTMALAR", "SSH KEX", "SSH HOST ANAHTARI", "SSH PQ HİBRİT", "NESSUS BULGULARI", "NEDENLER", "SON GÖRÜLME"];
        List<object?[]> ozet = [["ALAN", "DEĞER"], ["Kapsam", k?.Kapsam], ["Tarih", k?.Tarih.ToString("yyyy-MM-dd HH:mm")], ["Çalıştıran", k?.Kullanici],
            ["Satır (sunucu × port)", l.Count], ["Sunucu", l.Select(s => s.Ip).Distinct().Count()]];
        if (!string.IsNullOrWhiteSpace(suzgec)) { ozet.Insert(4, ["Süzgeç (ekranda)", suzgec]); ozet.Insert(5, ["Tüm sonuçtaki satır", tumSatir]); }
        foreach (var g in new[] { "acil", "yuksek", "plan", "pq", "bilinmiyor" }) ozet.Add([Ad(g), l.Count(s => s.Seviye == g)]);
        ozet.Add(["RSA < 2048", l.Count(s => s.AnahtarAlg == "RSA" && s.AnahtarBit < 2048)]);
        ozet.Add(["RSA 2048", l.Count(s => s.AnahtarAlg == "RSA" && s.AnahtarBit == 2048)]);
        ozet.Add(["RSA ≥ 3072", l.Count(s => s.AnahtarAlg == "RSA" && s.AnahtarBit >= 3072)]);
        ozet.Add(["EC sertifika", l.Count(s => s.AnahtarAlg == "EC")]);
        ozet.Add(["RSA anahtar değişimi (ileri gizlilik yok)", l.Count(s => s.RsaKex)]);
        ozet.Add(["İnternetten erişilen (bu port)", l.Count(s => s.Internet == "port")]);
        foreach (var u in uyarilar) ozet.Add(["Uyarı", u]);
        ozet.Add(["Not", "Kaynak yalnız Nessus (Tenable.sc) birikmiş sonuçları: taranmayan sunucu / port, uygulama içindeki anahtarlar (kod imzalama, HSM, DB TDE, VPN, iç PKI), istemci tarafı ve TLS'te kuantum sonrası hibrit grup (X25519MLKEM768) desteği bu listede görünmez."]);
        ozet.Add(["Not", "EC (ECDSA / ECDHE) da kuantuma dayanıklı DEĞİLDİR; 'Planla' seviyesi RSA ve EC'nin ikisini de kapsar. 'İleri gizlilik yok' satırlarında tek bir özel anahtar kaydedilmiş tüm trafiği açar."]);
        return Xlsx.Yaz([("Özet", ozet), ("Envanter", [Bas, .. l.Select(Satir)]),
            ("Acil ve yüksek", [Bas, .. l.Where(s => s.Seviye is "acil" or "yuksek").Select(Satir)])]);
    }
}
