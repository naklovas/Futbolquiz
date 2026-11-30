using Microsoft.Data.SqlClient;
using System.Text;
using System.Text.RegularExpressions;

// ---------------------------------------------------------------------------
// Dış erişim · SM (Service Manager) erişim talepleri — AI risk kararına ve görüşmeye kanıt (kullanıcı: "AI karar verirken SM tarafına da baktıralım";
// "ancak IP'nin hedef ya da kaynak olmasına göre AI'a doğru bilgi iletmemiz lazım, bu kritik").
// Sorgu ERT eksikleriyle AYNI kaynak: Eksik:SmTablolari (dbo.REQUESTM1), Eksik:SmTarihKolonu (SUBMIT_DATE) ≥ son DisErisim:SmYil (5) yıl, NOLOCK
// (kullanıcı: "SM'de hep son 5 yıl var, 5 yıldan eski girilenler yok" → dış erişim tüm SM verisine bakar; ERT eksikleri / işlev haritası kendi ayarında);
// eşleşme ZT_HEDEF / ZT_KAYNAK'ta IP (tam IP, regex) ya da o tarafta HİÇ IP yazılmamışsa ZT_HEDEFHOSTNAME / ZT_KAYNAKHOSTNAME = sunucu adı (ERT UNIXNAME kısa ad).
// ROL talep başına kolondan belirlenir ve AI'a gruplanmış gider:
//   A) sunucu HEDEF ve ZT_HEDEFPORT bu servisin portunu içeriyor → bu servise gelen erişim talebi (kaynak tarafı dış / internet mi ayrıca işaretlenir)
//   B) sunucu HEDEF ama başka port → bu servisi açıklamaz
//   C) sunucu KAYNAK → bu sunucu başka yere erişiyor; internetten GELEN erişimi AÇIKLAMAZ
// Ad eşleşmesi "(ad eşleşmesi, IP yazılmamış)" diye işaretlenir. Sonuç bellekte IP başına DisErisim:SmOnbellekDakika (30).
// ---------------------------------------------------------------------------
record DeSmTalep(string? No, string? Tarih, bool Hedef, bool Kaynak, bool AdEslesme, string? HedefPort, string? KaynakAdres, string? HedefAdres,
    string? KaynakAciklama, string? HedefAciklama, string? Kisa, string? HedefUyg, string? KaynakUyg, bool DisKaynak);

sealed partial class DisErisimService
{
    // SM'de veri yalnız son 5 yıl: dış erişim hepsine bakar (DisErisim:SmYil, 1–20)
    int SmYil => Math.Clamp(D.GetValue("SmYil", 5), 1, 20);

    static readonly Dictionary<string, (DateTime Zaman, List<DeSmTalep> L)> _sm = new();
    static readonly object _smKilit = new();
    static string? _smHata;

    static readonly Regex _ipRx = new(@"(?<![\d.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![\d])", RegexOptions.Compiled);
    static bool OzelIp(Match m)
    {
        int a = int.Parse(m.Groups[1].Value), b = int.Parse(m.Groups[2].Value);
        return a is 10 or 127 or 0 || (a == 172 && b is >= 16 and <= 31) || (a == 192 && b == 168) || (a == 169 && b == 254) || (a == 100 && b is >= 64 and <= 127) || a >= 224;
    }
    // Talebin kaynak tarafı dış / internet mi: kaynak adresinde özel olmayan IP ya da DisErisim:SmDisIfadeleri (internet, any, 0.0.0.0 …) — kaynak adres VE açıklamasında
    bool DisKaynakMi(string? adres, string? aciklama)
    {
        string t = ((adres ?? "") + " " + (aciklama ?? "")).ToLowerInvariant();
        if (_ipRx.Matches(adres ?? "").Any(m => !OzelIp(m))) return true;
        return Ifadeler("SmDisIfadeleri", ["internet", "any", "0.0.0.0", "dış kurum", "dis kurum", "dış kaynak", "external", "public ip", "tüm ip", "herkes"]).Any(t.Contains);
    }

    // IP'lerin SM talepleri (bellek önbellekli); SM okunamazsa boş liste + _smHata
    async Task<Dictionary<string, List<DeSmTalep>>> SmTalepleriAsync(IReadOnlyCollection<string> ips, CancellationToken ct)
    {
        var sonuc = new Dictionary<string, List<DeSmTalep>>();
        var sor = new List<string>();
        double dk = D.GetValue("SmOnbellekDakika", 30.0);
        lock (_smKilit)
            foreach (var ip in ips.Distinct())
                if (_sm.TryGetValue(ip, out var c) && DateTime.Now - c.Zaman < TimeSpan.FromMinutes(dk)) sonuc[ip] = c.L; else sor.Add(ip);
        if (sor.Count == 0 || !D.GetValue("SmKaniti", true)) return sonuc;
        EnvanterSnapshot? env = null;
        try { env = await envanter.GetAsync(false, ct); } catch (Exception ex) when (ex is not OperationCanceledException) { }
        var tablolar = cfg.GetSection("Eksik:SmTablolari").GetChildren().Select(c => c.Value).OfType<string>().ToList();
        if (tablolar.Count == 0) tablolar = ["dbo.REQUESTM1"];
        string tarihKol = cfg["Eksik:SmTarihKolonu"] is { Length: > 0 } dc && Regex.IsMatch(dc, "^[A-Za-z_][A-Za-z0-9_]*$") ? dc : "SUBMIT_DATE";
        var since = DateTime.Today.AddYears(-SmYil);
        string[] kol = ["NUMBER", "TARIH", "ZT_HEDEF", "ZT_KAYNAK", "ZT_HEDEFHOSTNAME", "ZT_KAYNAKHOSTNAME", "ZT_HEDEFPORT", "BRIEF_DESCRIPTION",
            "ZT_HEDEFACIKLAMA", "ZT_KAYNAKACIKLAMA", "ZT_HEDEFUYGULAMA", "ZT_HEDEFUGULAMA", "ZT_KAYNAKUYGULAMA"];
        // sunucu adı (ERT UNIXNAME) — IP biçimli ad sayılmaz; kısa ad ≥ 4 harf ve yalnız rakam değil (ERT eksikleriyle aynı kural)
        static string? Kisa(string? x) => x == null || LookupQuery.TryParseIpv4(x.Trim(), out _) || x.Trim().Split('.')[0] is not { Length: >= 4 } k || k.All(char.IsDigit) ? null : k;
        var ad = sor.ToDictionary(ip => ip, ip => Kisa(env?.AppsOnIp(ip).Select(h => h.UnixName).OfType<string>().FirstOrDefault()));
        var satirlar = new List<Dictionary<string, string>>();
        _smHata = null;
        foreach (var parca in sor.Chunk(Math.Max(1, D.GetValue("SmParcaIp", 20))))
            foreach (var tablo in tablolar.Where(t => Regex.IsMatch(t, @"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*){0,2}$")))
            {
                try
                {
                    await using var c = new SqlConnection(cfg.GetConnectionString("Envanter") ?? Baglanti);
                    await c.OpenAsync(ct);
                    await using var cmd = new SqlCommand("", c) { CommandTimeout = cfg.GetValue("Islev:SqlTimeoutSaniye", 180) };
                    int n = 0;
                    string P(object v) { string a = "@f" + n++; cmd.Parameters.AddWithValue(a, v); return a; }
                    var kosul = new List<string>();
                    foreach (var ip in parca)
                    {
                        string l = P($"%{ip}%");
                        kosul.Add($"r.ZT_HEDEF LIKE {l} OR r.ZT_KAYNAK LIKE {l}");
                        if (ad[ip] is { } h) { string p = P(h + "%"); kosul.Add($"r.ZT_HEDEFHOSTNAME LIKE {p} OR r.ZT_KAYNAKHOSTNAME LIKE {p}"); }
                    }
                    cmd.Parameters.AddWithValue("@since", since);
                    string sel = string.Join(", ", kol.Select(k => k == "TARIH" ? $"r.[{tarihKol}]" : $"r.[{k}]"));
                    cmd.CommandText = $"SELECT TOP (1000) {sel} FROM {tablo} r WITH (NOLOCK) WHERE r.[{tarihKol}] >= @since AND ({string.Join(" OR ", kosul)}) ORDER BY r.[{tarihKol}] DESC";
                    await using var rd = await cmd.ExecuteReaderAsync(ct);
                    while (await rd.ReadAsync(ct))
                    {
                        var row = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                        for (int i = 0; i < kol.Length; i++)
                        {
                            if (rd.IsDBNull(i)) continue;
                            object v = rd.GetValue(i);
                            string s = v is DateTime dt ? dt.ToString("yyyy-MM-dd") : v is byte[] ? IslevService.ParseHexOrBinary(v) : Convert.ToString(v) ?? "";
                            if (!string.IsNullOrWhiteSpace(s)) row[kol[i]] = Regex.Replace(s.Trim(), @"\s+", " ");
                        }
                        satirlar.Add(row);
                    }
                }
                catch (SqlException ex) { _smHata = $"{tablo}: {ex.Message}"; }
            }
        static string? G(Dictionary<string, string> r, params string[] k) => k.Select(x => r.GetValueOrDefault(x)).FirstOrDefault(v => !string.IsNullOrWhiteSpace(v));
        static bool IpVar(string? t, string ip) => t != null && Regex.IsMatch(t, $@"(?<![\d.]){Regex.Escape(ip)}(?![\d])");
        static bool HerhangiIp(string? t) => t != null && _ipRx.IsMatch(t);
        foreach (var ip in sor)
        {
            string? hk = ad[ip];
            bool AdAyni(string? h) => hk != null && h != null && h.Split(',', ';', ' ', '\n', '/').Any(x => string.Equals(Kisa(x.Trim()), hk, StringComparison.OrdinalIgnoreCase));
            var l = new List<DeSmTalep>();
            foreach (var r in satirlar)
            {
                // ad eşleşmesi yalnız o tarafta IP YAZILMAMIŞSA (IP yazılı ve bizimki değilse talep başka sunucunundur — ERT eksiklerindeki kural)
                bool hIp = IpVar(G(r, "ZT_HEDEF"), ip), kIp = IpVar(G(r, "ZT_KAYNAK"), ip);
                bool hAd = !hIp && !HerhangiIp(G(r, "ZT_HEDEF")) && AdAyni(G(r, "ZT_HEDEFHOSTNAME"));
                bool kAd = !kIp && !HerhangiIp(G(r, "ZT_KAYNAK")) && AdAyni(G(r, "ZT_KAYNAKHOSTNAME"));
                bool hedef = hIp || hAd, kaynak = kIp || kAd;
                if (!hedef && !kaynak) continue;
                string? kAdres = G(r, "ZT_KAYNAK") ?? G(r, "ZT_KAYNAKHOSTNAME"), kAcik = G(r, "ZT_KAYNAKACIKLAMA");
                l.Add(new DeSmTalep(G(r, "NUMBER"), G(r, "TARIH"), hedef, kaynak, (hedef && !hIp) || (kaynak && !kIp), G(r, "ZT_HEDEFPORT"),
                    Kes(kAdres, 300), Kes(G(r, "ZT_HEDEF") ?? G(r, "ZT_HEDEFHOSTNAME"), 300), Kes(kAcik, 300), Kes(G(r, "ZT_HEDEFACIKLAMA"), 300),
                    Kes(G(r, "BRIEF_DESCRIPTION"), 300), G(r, "ZT_HEDEFUYGULAMA", "ZT_HEDEFUGULAMA"), G(r, "ZT_KAYNAKUYGULAMA"), hedef && DisKaynakMi(kAdres, kAcik)));
            }
            l = l.GroupBy(t => t.No ?? Guid.NewGuid().ToString()).Select(g => g.First()).ToList();
            sonuc[ip] = l;
            if (_smHata == null) lock (_smKilit) _sm[ip] = (DateTime.Now, l);   // hata varsa önbelleğe alınmaz
        }
        return sonuc;
    }
    static string? Kes(string? t, int n) => t is null ? null : t.Length > n ? t[..n] + "…" : t;
    static bool PortVar(string? t, int port) => t != null && Regex.IsMatch(t, $@"(?<!\d){port}(?!\d)");

    // Risk satırına giden KISA SM özeti (imzaya da girer: yeni talep açılınca satır yeniden değerlendirilir)
    string SmOzet(int port, List<DeSmTalep>? l)
    {
        if (_smHata != null && l == null) return "SM okunamadı";
        l ??= [];
        var a = l.Where(t => t.Hedef && PortVar(t.HedefPort, port)).ToList();
        int b = l.Count(t => t.Hedef && !PortVar(t.HedefPort, port)), c = l.Count(t => t.Kaynak && !t.Hedef);
        var aDis = a.Where(t => t.DisKaynak).ToList();
        if (l.Count == 0) return "SM: bu sunucu için hiç erişim talebi YOK";
        return $"SM: bu porta GELEN talep {a.Count} (kaynağı dış / internet: {aDis.Count}{(aDis.Count > 0 ? ", son " + aDis[0].No : "")}) · sunucu hedef ama başka port {b} · sunucu KAYNAK (gelen erişimi açıklamaz) {c}";
    }

    // Ayrıntılı SM bölümü (servis değerlendirmesi, core / test araştırması, AI görüşmesi): roller ayrı başlıklar altında
    string SmMetin(int port, List<DeSmTalep>? l, int max = 8)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"SM ERİŞİM TALEPLERİ (son {SmYil} yıl; ROL talepteki kolondan: ZT_HEDEF = sunucu HEDEF, ZT_KAYNAK = sunucu KAYNAK):");
        if (l == null || l.Count == 0) { sb.AppendLine(_smHata != null ? $"- SM okunamadı ({_smHata})" : "- Bu sunucu için SM'de hiç erişim talebi YOK."); return sb.ToString(); }
        string T(DeSmTalep t) => $"  · {t.No} ({t.Tarih}){(t.AdEslesme ? " (ad eşleşmesi, IP yazılmamış)" : "")}: {t.Kisa}" +
            $"{(t.HedefPort is { } hp ? " | hedef port " + hp : "")} | kaynak: {t.KaynakAdres ?? "-"}{(t.KaynakAciklama is { } ka ? " (" + ka + ")" : "")}" +
            $"{(t.DisKaynak ? " [KAYNAK DIŞ / İNTERNET]" : "")} | hedef: {t.HedefAdres ?? "-"}{(t.HedefAciklama is { } ha ? " (" + ha + ")" : "")}" +
            $"{(t.HedefUyg is { } hu ? " | hedef uygulama " + hu : "")}{(t.KaynakUyg is { } ku ? " | kaynak uygulama " + ku : "")}";
        var a = l.Where(t => t.Hedef && PortVar(t.HedefPort, port)).OrderByDescending(t => t.DisKaynak).ToList();
        var b = l.Where(t => t.Hedef && !PortVar(t.HedefPort, port)).ToList();
        var c = l.Where(t => t.Kaynak && !t.Hedef).ToList();
        sb.AppendLine($"A) BU SERVİSE ({port}) GELEN ERİŞİM TALEPLERİ — sunucu HEDEF, ZT_HEDEFPORT {port} içeriyor: {a.Count} (kaynağı dış / internet olan: {a.Count(t => t.DisKaynak)})");
        foreach (var t in a.Take(max)) sb.AppendLine(T(t));
        sb.AppendLine($"B) Sunucu HEDEF ama BAŞKA PORT için (bu servisi açıklamaz): {b.Count}");
        foreach (var t in b.Take(Math.Max(2, max / 3))) sb.AppendLine(T(t));
        sb.AppendLine($"C) Sunucu KAYNAK — bu sunucu başka bir yere erişiyor; İNTERNETTEN GELEN ERİŞİMİ AÇIKLAMAZ: {c.Count}");
        foreach (var t in c.Take(Math.Max(2, max / 3))) sb.AppendLine(T(t));
        sb.AppendLine(a.Any(t => t.DisKaynak) ? $"HÜKÜM: bu porta DIŞ / İNTERNET kaynaklı erişim talebi VAR ({a.Count(t => t.DisKaynak)})."
            : a.Count > 0 ? "HÜKÜM: bu porta talep var ama kaynağı dış / internet olarak YAZILMAMIŞ (iç kaynaklı) — internetten erişimi açıklamaz, kaynak tarafını yorumla."
            : "HÜKÜM: bu porta erişim talebi YOK — internetten erişim SM ile açıklanamıyor.");
        return sb.ToString();
    }

    // Arayüz (sağ panel / inceleme): talepler rolüne göre gruplu + AI'a giden metin
    public async Task<object> SmGosterAsync(string ip, int port, CancellationToken ct)
    {
        var l = (await SmTalepleriAsync([ip], ct)).GetValueOrDefault(ip) ?? [];
        string Grup(DeSmTalep t) => t.Hedef && PortVar(t.HedefPort, port) ? "A" : t.Hedef ? "B" : "C";
        return new
        {
            hata = _smHata, acik = D.GetValue("SmKaniti", true), yil = SmYil,
            satirlar = l.Select(t => new { grup = Grup(t), t.No, t.Tarih, t.Hedef, t.Kaynak, t.AdEslesme, t.HedefPort, t.KaynakAdres, t.HedefAdres, t.KaynakAciklama,
                t.HedefAciklama, t.Kisa, t.HedefUyg, t.KaynakUyg, t.DisKaynak }).OrderBy(t => t.grup).ThenByDescending(t => t.DisKaynak).ThenByDescending(t => t.Tarih),
            metin = SmMetin(port, l, 50)
        };
    }
}
