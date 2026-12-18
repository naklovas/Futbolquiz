// ---------------------------------------------------------------------------
// Update (güncelleme) raporu (kullanıcı: "Update adı altında bir rapor sayfası; makinaların IP'leri, dışa açık mı, domain, Entropi uygulama,
// varlık muhafızı…"; "CVE'ler için neler kurulmuş"):
//  - KB ↔ CVE: kullanıcının Microsoft Security Update Guide dışa aktarımını yüklediği doku tablosu (Update:KbTablosu; kolonlar Details = CVE,
//    Article = KB, Product, Platform, Max_Severity, Impact, Release_date, Build_Number). Bir CVE birden çok KB ile (ürün / sürüm başına), bir KB
//    birden çok CVE'yi kapatır; sunucuda CVE'nin KB'lerinden biri kuruluysa o CVE için "yamalı".
//  - Kurulu KB'ler: Splunk Windows olay logu (Update:Index, varsayılan wineventlog) EventCode 19 = Windows Update kurulum başarılı (son Update:Gun gün).
//    Hız için: log gönderen sunucular yalnız son Update:HostGun (1) gün (`tstats … by host`); kurulum olayları yalnız seçili CVE'lerin KB'leriyle (TERM).
//  - Zenginleştirme: Splunk host (kısa ad) → ERT UNIXNAME → IP'ler; segment / Domain, ERT uygulamaları, varlık muhafızı, işleten birim;
//    internete açık (İnternetten erişilen servisler: doğrudan ya da internete açık VIP'in üyesi; UcmdbService.DisAcikHarita).
//  - Sınır: daha yeni bir kümülatif KB eskisini kapsar; dışa aktarımda Supercedence yoksa bu ayırt edilmez ("KB görülmedi" = kesin yamasız değil).
//    CVE'nin KB'si sunucunun ürününe uygulanmıyor olabilir (ör. sunucuda o .NET sürümü yok).
// ---------------------------------------------------------------------------
using System.Collections.Concurrent;
using System.Globalization;
using System.Text.RegularExpressions;
using Microsoft.Data.SqlClient;

record UpdKb(string Cve, string Kb, string? Urun, string? Platform, string? Onem, string? Etki, string? Tarih, string? Build, List<string>? Yerine = null, string? Aile = null, string? Skor = null);
record UpdCveOzet(string Cve, string? Onem, string? Etki, string? Tarih, List<string> Kblar, List<string> Urunler, int Yamali, int Eksik, string? Ad = null, List<string>? Kapsayan = null, string? Skor = null);
// Kaynak: KB'nin görüldüğü yer (Splunk | UCMDB | Splunk + UCMDB | Nessus). Nessus: "açık" (CVE bulgusu son kimlikli taramada da var) | "temiz" (kimlikli taramada yok) | null.
record UpdCveDurum(string Cve, bool Yamali, List<string> KuruluKb, DateTime? Tarih, bool Dolayli = false, string? Kapsam = null, bool Kosullu = false, string? KapsadigiUrun = null,
    bool Gecersiz = false, string? Kaynak = null, string? Nessus = null, string? NessusNot = null, DateTime? NessusTarama = null,
    List<string>? AltKb = null, string? CatiKb = null);
// AltKb: .NET ÇATI paketi (ör. KB5139776) logda görüldüğünde CVE tablosundaki alt paketler (Get-HotFix'te görünenler, sunucudaki .NET sürümüne göre biri);
// CatiKb: alt paket doğrudan görüldüğünde (UCMDB / log) aynı sunucuda logda görülen çatı paket. Kullanıcı: "çatı ve altında alt KB olsun" (ekip Get-HotFix ile alt paketi görüyor).
record UpdSunucu(string Host, List<string> Ipler, string? Segment, string? Domain, string? Vlan, List<string> Uygulamalar, string? Muhafiz, string? IsletenBirim,
    string? DisAcik, DateTime? SonLog, DateTime? SonGuncelleme, int GuncellemeSayisi, List<string> KuruluKblar, List<UpdCveDurum> Cveler, string Durum, bool ErtteYok, string? Os = null, string? OsKaynak = null, string? IpKaynak = null, bool EnvanterDisi = false, bool SunucuAdi = false);
record UpdRapor(DateTime Tarih, int Gun, List<string> Cveler, List<UpdCveOzet> Ozet, List<UpdSunucu> Sunucular, List<UpdKb> Kblar, List<string> Uyarilar,
    string KbTablo, string Index, string? DisAcikBilgi, Dictionary<string, string>? Adlar = null, bool Canli = false, string? Kaynak = null, DateTime? VeriZamani = null,
    List<UpdSunucu>? EnvanterDisi = null, List<UpdLogsuz>? Logsuz = null);
// LİSTEDE OLMAYAN (EnvanterDisi'nin tersi; kullanıcı: "çsy ve msy de olup listede olmayanları da görmemiz lazım"): MSY / ÇSY'de Windows Server olarak duran ama
// Windows Update logunda (DF_UPDATE_HOST / kurulum tablosu) hiç görünmeyen makine — Splunk'a log göndermiyor ya da başka adla gönderiyor (IP eşleşmesi de aranır)
// Ad = Windows hostname (DnsName / DNS_Name kısa adı; yoksa VM adı), Vm = vCenter'daki VM adı (hostname'den farklıysa)
record UpdLogsuz(string Ad, string? Os, string Kaynak, List<string> Ipler, string? Guc, string? DisAcik, string? Vm = null);
record UpdCveSecenek(string Cve, string? Onem, string? Etki, string? Tarih, int Kb, int Urun, string? Ad = null, bool KodAdi = false);

sealed partial class UpdateService(IConfiguration cfg, EnvanterService envanter, IHttpClientFactory factory, DisErisimService disErisim, ILogger<UpdateService> log, UcmdbService ucmdb, NessusService nessus)
{
    // ---- Yama kontrol sayfasıyla (Yama.cs) ortak zenginleştirme: ERT ad → IP, segment, uygulama, internete açık, işletim sistemi ----
    internal sealed record Ortak(EnvanterSnapshot Env, Dictionary<string, List<string>> AdIp, Dictionary<string, string> Dis, string? DisBilgi,
        Dictionary<string, (string Os, string Kaynak)> OsAd, Dictionary<string, (string Os, string Kaynak)> OsIp,
        Dictionary<string, string> GucAd, Dictionary<string, string> GucIp, Dictionary<string, string> IpKaynak, HashSet<string> ErtAd);
    internal async Task<Ortak> OrtakAsync(List<string> uyari, CancellationToken ct)
    {
        var env = await envanter.GetAsync(false, ct);
        var osH = await OsHaritaAsync(ct);
        if (osH.Uyari != null) uyari.Add(osH.Uyari);
        Dictionary<string, string> dis = new(); string? disBilgi = null;
        try
        {
            var dl = await disErisim.ListeAsync(1, ct);
            dis = UcmdbService.DisAcikHarita(dl, env, AcikGun);
            disBilgi = $"İnternete açık: {dis.Count:N0} IP (internetten erişilen servisler · son {AcikGun} günde izinli internet oturumu olan, dışlananlar hariç · son tarama {dl.SonGun:dd.MM.yyyy}; VIP üyeleri dahil)";
        }
        catch (Exception ex) when (ex is not OperationCanceledException) { uyari.Add("İnternete açıklık okunamadı: " + ex.Message); }
        var (adIp, ipKaynak, ertAd) = AdIpHarita(env);
        return new Ortak(env, adIp, dis, disBilgi, osH.Ad, osH.Ip, _gucAd, _gucIp, ipKaynak, ertAd);
    }

    // MSY / ÇSY envanterinde bulunan sunucu: IP'si ya da işletim sistemi oradan geldi (kullanıcı: "MSY / ÇSY'den veri alamadığımız makineleri listeleyelim")
    // Kullanıcı bilgisayarları listeye girmez (kullanıcı: "user makineleri geliyor, ZT ya da ZF ile başlayıp N01 ile bitenler, 10 haneli"); Update:HaricAdDeseni ile değişir
    // (boş verilirse hiçbiri dışlanmaz). Kısa ada (domain'siz) uygulanır, büyük / küçük harf fark etmez.
    Regex? _haric; string? _haricDesen;
    internal Regex? HaricAd
    {
        get
        {
            var d = U.GetSection("HaricAdDeseni").Exists() ? U["HaricAdDeseni"] ?? "" : @"^(zt|zf)[a-z0-9]{5}n01$";
            if (d != _haricDesen)
                try { _haric = d.Length == 0 ? null : new Regex(d, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(200)); _haricDesen = d; }
                catch (ArgumentException ex) { log.LogWarning("Update:HaricAdDeseni geçersiz: {M}", ex.Message); _haric = null; _haricDesen = d; }
            return _haric;
        }
    }

    // İnternetten erişilen servisler sayfası (DisErisimService): IP → MSY / ÇSY makinesi (aynı okuma, 30 dk önbellek)
    internal async Task<Dictionary<string, (string Ad, string Kaynak, string? Os, string? Guc)>> VmIpAsync(CancellationToken ct)
    {
        await OsHaritaAsync(ct);
        var d = new Dictionary<string, (string Ad, string Kaynak, string? Os, string? Guc)>();
        foreach (var v in _vmListe) foreach (var ip in v.Ip) d.TryAdd(ip, (AyniAd(v.Host, v.Vm) ? v.Host : $"{v.Host} (VM adı: {v.Vm})", v.Kaynak, v.Os, v.Guc));
        return d;
    }

    // LİSTEDE OLMAYAN: MSY / ÇSY'de işletim sistemi Update:LogsuzOsDeseni'ne uyan (varsayılan Windows Server; Linux / Windows 10 VDI girmez) ama adı da IP'si de
    // listede (Windows Update logu gelen makineler) olmayan makineler. Kullanıcı bilgisayarı deseni (HaricAd) burada da dışlanır. Sıra: internete açık, açık (poweredOn), ad.
    internal List<UpdLogsuz> Logsuzlar(IEnumerable<string> listeAd, IEnumerable<string> listeIp, Dictionary<string, string> dis, out string desen)
    {
        desen = U["LogsuzOsDeseni"] is { Length: > 0 } d ? d : @"windows.*server|server.*windows";
        Regex rx;
        try { rx = new Regex(desen, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(200)); }
        catch (ArgumentException ex) { log.LogWarning("Update:LogsuzOsDeseni geçersiz: {M}", ex.Message); desen = @"windows.*server|server.*windows"; rx = new Regex(desen, RegexOptions.IgnoreCase); }
        var ad = listeAd.ToHashSet(StringComparer.OrdinalIgnoreCase); var ip = listeIp.ToHashSet(); var h = HaricAd;
        return _vmListe.Where(v => v.Os != null && rx.IsMatch(v.Os) && !v.Adlar.Any(a => ad.Contains(a) || h?.IsMatch(a) == true) && !v.Ip.Any(ip.Contains))
            .Select(v => new UpdLogsuz(v.Host, v.Os, v.Kaynak, v.Ip, v.Guc, v.Ip.Select(i => dis.GetValueOrDefault(i)).FirstOrDefault(x => x != null), AyniAd(v.Host, v.Vm) ? null : v.Vm))
            .OrderBy(x => x.DisAcik == null ? 1 : 0).ThenBy(x => x.Guc?.Contains("on", StringComparison.OrdinalIgnoreCase) == true ? 0 : 1).ThenBy(x => x.Ad, StringComparer.OrdinalIgnoreCase).ToList();
    }

    // ENVANTER DIŞI (kullanıcı: ZT…N / ZT…MP / ZD…N / ZF… / ZIZRYW… gibi yüzlerce kullanıcı bilgisayarı listeye giriyordu; ad deseni yetmedi):
    // ERT, MSY ve ÇSY'nin hiçbirinde olmayan (IP'si ve OS'u bulunamayan) makine ana listeden ve sayılardan çıkar, rapor.EnvanterDisi'nde ayrı durur.
    // İçlerinde sunucu ad standardına uyanlar (Update:SunucuAdDeseni, varsayılan ZB1PW… / ZD2PW… / ZD1TW… biçimi) SunucuAdi=true: "sunucu ama envanterde yok".
    internal static bool EnvanterDisiMi(List<string> ipler, string? os) => ipler.Count == 0 && string.IsNullOrEmpty(os);
    Regex? _sunAd; string? _sunAdDesen;
    internal bool SunucuAdiMi(string host)
    {
        var d = U["SunucuAdDeseni"] is { Length: > 0 } x ? x : @"^z[a-z]\d[a-z][wl][a-z0-9]{6,12}$";
        if (d != _sunAdDesen)
            try { _sunAd = new Regex(d, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(200)); _sunAdDesen = d; }
            catch (ArgumentException ex) { log.LogWarning("Update:SunucuAdDeseni geçersiz: {M}", ex.Message); _sunAd = null; _sunAdDesen = d; }
        return _sunAd?.IsMatch(KisaAd(host)) == true;
    }

    internal static bool VmDe(string? ipKaynak, string? osKaynak) => (ipKaynak is { Length: > 0 } k && k != "ERT") || osKaynak is { Length: > 0 };

    // Sunucu adı (kısa, küçük harf) → IP'ler. Kullanıcı: "ERT eksik olabilir, ana kaynak olarak almayalım, MSY / ÇSY envanterlerine bakalım"
    // (canlı: ZI1PWISTWBDBD01 ERT'de adıyla bulunamadı). Önce MSY / ÇSY (VMware'den gelen sanal sunucu envanteri, OsHaritaAsync'te okunur);
    // orada yoksa (fiziksel sunucu vb.) ERT UNIXNAME; ERT'de ek IP varsa o da eklenir. IpKaynak: ad → "MSY" | "ÇSY" | "ERT" | "MSY + ERT"…; ErtAd: ERT'de adı geçen sunucular ("ERT'de yok" rozeti için).
    (Dictionary<string, List<string>> AdIp, Dictionary<string, string> IpKaynak, HashSet<string> ErtAd) AdIpHarita(EnvanterSnapshot env)
    {
        var ert = new Dictionary<string, List<string>>();
        foreach (var ip in env.HostIps)
            foreach (var a in env.AppsOnIp(ip).Select(a => a.UnixName).Where(a => !string.IsNullOrWhiteSpace(a)).Select(KisaAd).Distinct())
            { if (!ert.TryGetValue(a, out var l)) ert[a] = l = []; if (!l.Contains(ip)) l.Add(ip); }
        var adIp = new Dictionary<string, List<string>>(); var kaynak = new Dictionary<string, string>();
        foreach (var (a, v) in _vmIp) { adIp[a] = [.. v.Ip]; kaynak[a] = v.Kaynak; }
        // ERT'deki ek IP'ler de eklenir (çok bacaklı sunucu / ERT'de farklı IP: internete açıklık kaçmasın)
        foreach (var (a, l) in ert)
            if (adIp.TryAdd(a, [.. l])) kaynak[a] = "ERT";
            else if (l.Where(x => !adIp[a].Contains(x)).ToList() is { Count: > 0 } ek) { adIp[a].AddRange(ek); kaynak[a] += " + ERT"; }
        return (adIp, kaynak, ert.Keys.ToHashSet());
    }
    internal string? BaglantiCumlesi => Baglanti;
    internal IConfigurationSection Ayar => U;
    int AcikGun => Math.Max(1, cfg.GetValue("DisErisim:AcikGun", 30));
    internal UcmdbService Ucmdb => ucmdb;

    // Nessus kararı: CVE bulgusu sunucunun son kimlikli taramasında da varsa "açık" (KB kurulu görünüyorsa uyarı: yeniden başlatma bekliyor olabilir);
    // bulgu yoksa ve sunucu CVE yayınından sonra kimlikli tarandıysa (ve bu CVE'nin Nessus plugin'i var: repoda en az bir bulgu) "temiz" → KB görülmese de yamalı (Kaynak "Nessus").
    static UpdCveDurum NessusIsle(UpdCveDurum d, List<string> ipler, NessusCve? nv, DateTime? yayin, ref int temiz)
    {
        if (nv == null || d.Gecersiz || ipler.Count == 0) return d;
        DateTime? tar = ipler.Select(i => nv.Kimlikli.TryGetValue(i, out var t) ? t : (DateTime?)null).Max();
        var a = nv.Acik.GetValueOrDefault(d.Cve);
        DateTime? bul = a == null ? null : ipler.Select(i => a.TryGetValue(i, out var t) ? t : (DateTime?)null).Max();
        // bulgu tarihi gün çözünürlüğünde: son kimlikli tarama günü ya da sonrası → hâlâ açık
        if (bul is { } b && (tar == null || b.Date >= tar.Value.Date))
            return d with { Nessus = "açık", NessusTarama = tar ?? b, NessusNot = d.Yamali ? $"Nessus {b:dd.MM.yyyy} taramasında bu CVE'yi hâlâ açık görüyor — KB kurulu ama sunucu yeniden başlatılmamış olabilir"
                : $"Nessus da açık görüyor ({b:dd.MM.yyyy})" };
        if (tar is { } tr && a is { Count: > 0 } && (yayin == null || tr >= yayin))
        {
            string ek = bul is { } eski ? $" (eski bulgu {eski:dd.MM.yyyy}, son taramada yok)" : "";
            if (d.Yamali) return d with { Nessus = "temiz", NessusTarama = tr, NessusNot = $"Nessus kimlikli tarama {tr:dd.MM.yyyy}: açık bulgusu yok{ek}" };
            temiz++;
            return d with { Yamali = true, Kaynak = "Nessus", Tarih = tr, Nessus = "temiz", NessusTarama = tr,
                NessusNot = $"KB Windows Update logunda / UCMDB'de görülmedi; Nessus {tr:dd.MM.yyyy} kimlikli taramasında bu CVE'nin açığını bulmadı{ek}" };
        }
        return d;
    }

    // ---- Nessus (kullanıcı: ekip "KB5143584 kurulu" dedi, logda yoktu → UCMDB ve Nessus da kaynak) ----
    // CVE → IP → bulgunun son görülmesi (Tenable.sc cveID süzgeci, Zafiyet:NessusGun); IP → son KİMLİKLİ tarama (plugin 19506 "Credentialed checks : yes").
    sealed record NessusCve(Dictionary<string, Dictionary<string, DateTime>> Acik, Dictionary<string, DateTime> Kimlikli, DateTime Zaman, string? Not);
    readonly ConcurrentDictionary<string, NessusCve> _nessus = new();
    Dictionary<string, DateTime>? _kimlikli; DateTime _kimlikliZaman;
    async Task<(NessusCve? V, string? Uyari)> NessusAsync(List<string> cveler, CancellationToken ct)
    {
        if (!nessus.Acik || !U.GetValue("Nessus", true)) return (null, null);
        string anahtar = string.Join(",", cveler.OrderBy(x => x));
        int dk = Math.Max(5, U.GetValue("NessusOnbellekDakika", 60));
        if (_nessus.TryGetValue(anahtar, out var o) && DateTime.Now - o.Zaman < TimeSpan.FromMinutes(dk)) return (o, null);
        try
        {
            var acik = new Dictionary<string, Dictionary<string, DateTime>>(StringComparer.OrdinalIgnoreCase);
            var notlar = new List<string>();
            foreach (var c in cveler)
            {
                var (l, kesik) = await nessus.CveAsync(c, ct);
                var d = new Dictionary<string, DateTime>();
                foreach (var b in l)
                    if (DateTime.TryParse(b.Son, CultureInfo.InvariantCulture, DateTimeStyles.None, out var t) && (!d.TryGetValue(b.Ip, out var e) || t > e)) d[b.Ip] = t;
                acik[c] = d;
                if (kesik) notlar.Add($"{c}: Nessus bulguları sayfa sınırında kesildi");
            }
            if (_kimlikli == null || DateTime.Now - _kimlikliZaman > TimeSpan.FromMinutes(dk))
            {
                var (k, kesik) = await nessus.PluginKayitlariAsync([19506], null, null, nessus.AcikGun, Math.Max(1, U.GetValue("NessusMaxSayfa", 40)), null, ct);
                var kd = new Dictionary<string, DateTime>();
                foreach (var x in k)
                    if (Regex.Match(x.Metin, @"Credentialed checks\s*:\s*yes", RegexOptions.IgnoreCase).Success && x.Son > 0)
                    {
                        var t = DateTimeOffset.FromUnixTimeSeconds(x.Son).LocalDateTime;
                        if (!kd.TryGetValue(x.Ip, out var e) || t > e) kd[x.Ip] = t;
                    }
                (_kimlikli, _kimlikliZaman) = (kd, DateTime.Now);
                if (kesik) notlar.Add("Nessus kimlikli tarama listesi sayfa sınırında kesildi (Update:NessusMaxSayfa)");
            }
            var v = new NessusCve(acik, _kimlikli, DateTime.Now, notlar.Count > 0 ? string.Join("; ", notlar) : null);
            _nessus[anahtar] = v;
            return (v, v.Not);
        }
        catch (Exception ex) when (ex is not OperationCanceledException) { log.LogWarning(ex, "Update: Nessus"); return (null, "Nessus okunamadı: " + ex.Message); }
    }

    IConfigurationSection U => cfg.GetSection("Update");
    string? Baglanti => U["Baglanti"] is { Length: > 0 } b ? b : cfg.GetConnectionString("Envanter");
    // tablo adı yalnız harf, rakam, _ . - [ ] (SQL'e metin olarak girer)
    public string KbTablo => U["KbTablosu"] is { Length: > 0 } t && Regex.IsMatch(t, @"^[\w\.\[\]\-]+$") ? t : "dbo.[CVE-KKB]";
    string Index => U["Index"] is { Length: > 0 } i && Regex.IsMatch(i, @"^[\w\-\*]+$") ? i : "wineventlog";
    public List<string> VarsayilanCve => U.GetSection("VarsayilanCve").Get<string[]>() is { Length: > 0 } v ? v.ToList()
        : ["CVE-2026-142748", "CVE-2026-145705", "CVE-2026-105519"];

    // CVE'nin okunur adı: Update:CveAdlari { "CVE-…": "ad" } (bilinen üçü varsayılan), yoksa katalogdan "etki · ürün ailesi"
    Dictionary<string, string> CveAdlari
    {
        get
        {
            var d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["CVE-2026-142748"] = "NemesIIS · .NET Framework uzaktan kod çalıştırma (IIS)",
                ["CVE-2026-145705"] = "iis2bleed · HTTP.sys (Windows) bellek sızıntısı",
                ["CVE-2026-105519"] = "IIS Forms kimlik doğrulama atlatma (istismar ediliyor, CISA KEV)",
            };
            foreach (var c in U.GetSection("CveAdlari").GetChildren()) if (!string.IsNullOrWhiteSpace(c.Value)) d[c.Key] = c.Value!;
            return d;
        }
    }
    static readonly Dictionary<string, string> _etkiTr = new(StringComparer.OrdinalIgnoreCase)
    {
        ["Remote Code Execution"] = "uzaktan kod çalıştırma", ["Elevation of Privilege"] = "yetki yükseltme", ["Security Feature Bypass"] = "güvenlik özelliği atlatma",
        ["Information Disclosure"] = "bilgi ifşası", ["Denial of Service"] = "hizmet engelleme", ["Spoofing"] = "sahtecilik", ["Tampering"] = "kurcalama",
    };
    internal static string EtkiTr(string? e) => e == null ? "" : _etkiTr.GetValueOrDefault(e.Trim()) ?? e.Trim();
    // "Microsoft .NET Framework 4.8.1 on Windows Server 2022" → "Microsoft .NET Framework"
    internal static string Aile(string u)
    {
        var x = Regex.Replace(u, @"\s+(on|for|installed on)\s+.*$", "", RegexOptions.IgnoreCase);
        x = Regex.Replace(x, @"\(.*?\)", "");
        x = Regex.Replace(x, @"\s+(version\s+)?\d[\w\.]*(\s+.*)?$", "", RegexOptions.IgnoreCase);
        return x.Trim();
    }
    string CveAd(string cve, IEnumerable<UpdKb> l)
    {
        if (CveAdlari.TryGetValue(cve, out var a)) return a;
        var aileler = l.Select(x => x.Urun).OfType<string>().Select(Aile).Where(x => x.Length > 0)
            .GroupBy(x => x, StringComparer.OrdinalIgnoreCase).OrderByDescending(g => g.Count()).Select(g => g.Key).Take(2).ToList();
        var etki = EtkiTr(l.Select(x => x.Etki).FirstOrDefault(x => !string.IsNullOrWhiteSpace(x)));
        return string.Join(" · ", new[] { string.Join(" / ", aileler), etki }.Where(x => x.Length > 0));
    }

    // ---- işletim sistemi: MSY dbo.Envanter.Os + ÇSY (RVTools) OS kolonu — İşlev haritası / fiziksel envanterle aynı tablolar (Islev:Tablolar:Msy / Csy), 30 dk önbellek ----
    (Dictionary<string, (string Os, string Kaynak)> Ad, Dictionary<string, (string Os, string Kaynak)> Ip, string? Uyari)? _os; DateTime _osZaman;
    // VMware güç durumu (aynı sorgudan; kullanıcı: "makineler açık mı kontrol edebilir miyiz") — kısa ad / IP → "poweredOn (MSY)"
    Dictionary<string, string> _gucAd = new(StringComparer.OrdinalIgnoreCase), _gucIp = new();
    Dictionary<string, (List<string> Ip, string Kaynak)> _vmIp = new();
    // MSY / ÇSY'deki her makine (ilk görülen kaynak): listede olmayanlar için (UpdLogsuz)
    List<(string Host, string Vm, List<string> Adlar, string? Os, string Kaynak, List<string> Ip, string? Guc)> _vmListe = [];
    async Task<(Dictionary<string, (string Os, string Kaynak)> Ad, Dictionary<string, (string Os, string Kaynak)> Ip, string? Uyari)> OsHaritaAsync(CancellationToken ct)
    {
        if (_os is { } o && DateTime.UtcNow - _osZaman < TimeSpan.FromMinutes(30)) return o;
        var ad = new Dictionary<string, (string, string)>(StringComparer.OrdinalIgnoreCase); var ip = new Dictionary<string, (string, string)>(); var uy = new List<string>();
        var gAd = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase); var gIp = new Dictionary<string, string>();
        var vIp = new Dictionary<string, (List<string> Ip, string Kaynak)>();
        var vL = new List<(string Host, string Vm, List<string> Adlar, string? Os, string Kaynak, List<string> Ip, string? Guc)>(); var vLAd = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        string T(string k, string d) => cfg[$"Islev:Tablolar:{k}"] is { } t && Regex.IsMatch(t, @"^[\w\.\[\]\-]+$") ? t : d;
        try
        {
            await using var conn = new SqlConnection(cfg.GetConnectionString("Envanter"));
            await conn.OpenAsync(ct);
            foreach (var (kaynak, tablo, ipK, adK) in new[] { ("MSY", T("Msy", "dbo.Envanter"), new[] { "Ip" }, new[] { "Vm", "DnsName" }),
                ("ÇSY", T("Csy", "dbo.CsyEnvanter"), new[] { "Primary_IP_Address" }, new[] { "VM", "DNS_Name" }) })
                try
                {
                    await using var cmd = new SqlCommand($"SELECT * FROM {tablo} WITH (NOLOCK)", conn) { CommandTimeout = 120 };
                    await using var rd = await cmd.ExecuteReaderAsync(ct);
                    var k = Enumerable.Range(0, rd.FieldCount).GroupBy(i => rd.GetName(i), StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase) /* aynı adlı kolon (id / ID) olabilir */;
                    // OS kolonu: Update:OsKolonu, yoksa Os / Guest_OS / "OS according to the VMware Tools" / "OS according to the configuration file" …
                    var osK = (U["OsKolonu"] is { Length: > 0 } ok ? new[] { ok } : [])
                        .Concat(new[] { "Os", "OsName", "Guest_OS", "GuestOS", "OS_according_to_the_VMware_Tools", "OS according to the VMware Tools",
                            "OS_according_to_the_configuration_file", "OS according to the configuration file" })
                        .Concat(k.Keys.Where(x => x.StartsWith("OS", StringComparison.OrdinalIgnoreCase))).Where(k.ContainsKey).ToList();
                    if (osK.Count == 0) uy.Add($"{kaynak}: OS kolonu yok");
                    // güç kolonu: Update:GucKolonu, yoksa PowerState / Powerstate (RVTools) / Power_State / Guc
                    var gucK = (U["GucKolonu"] is { Length: > 0 } gk ? new[] { gk } : []).Concat(new[] { "PowerState", "Powerstate", "Power_State", "Power state", "Guc" })
                        .Where(k.ContainsKey).ToList();
                    string? S(string a) => k.TryGetValue(a, out int i) && !rd.IsDBNull(i) ? Convert.ToString(rd.GetValue(i))?.Trim() is { Length: > 0 } v ? v : null : null;
                    while (await rd.ReadAsync(ct))
                    {
                        // yalnız işletim sistemine benzeyen değer (canlı: bir sunucuda OS yerine CPU / RAM yazıyordu)
                        // ad → IP (OS / güç boş olsa da): sunucu adından IP'ye MSY / ÇSY önce (AdIpHarita)
                        var vmIpler = ipK.Select(S).OfType<string>().SelectMany(x => x.Split(new[] { ',', ';', ' ', '\n', '\r', '\t' }, StringSplitOptions.RemoveEmptyEntries))
                            .Select(x => x.Trim()).Where(x => LookupQuery.TryParseIpv4(x, out _)).Distinct().ToList();
                        if (vmIpler.Count > 0)
                            foreach (var a in adK.Select(S).OfType<string>().Select(KisaAd).Where(a => a.Length > 0))
                                if (!vIp.TryGetValue(a, out var vv)) vIp[a] = (vmIpler.ToList(), kaynak);
                                else if (vv.Kaynak == kaynak) foreach (var x in vmIpler) if (!vv.Ip.Contains(x)) vv.Ip.Add(x);
                        var os = osK.Select(S).FirstOrDefault(x => x != null && OsGibi(x));
                        var guc = gucK.Select(S).FirstOrDefault(x => x != null) is { } g0 ? $"{g0} ({kaynak})" : null;
                        {
                            // ekip uyarısı: "hostname yerine VM name geliyor" — gösterilen ad Windows hostname'i (DnsName / DNS_Name kısa adı), VM adı ayrı tutulur.
                            // DNS alanında IP yazıyorsa ad sayılmaz ("10.1.2.3" → "10" olmasın).
                            string? vmHam = S(adK[0]), dnsHam = adK.Length > 1 ? S(adK[1]) : null;
                            if (dnsHam != null && LookupQuery.TryParseIpv4(dnsHam, out _)) dnsHam = null;
                            var adlar = new[] { vmHam, dnsHam }.OfType<string>().Where(x => !LookupQuery.TryParseIpv4(x, out _)).Select(KisaAd).Where(a => a.Length > 0)
                                .Distinct(StringComparer.OrdinalIgnoreCase).ToList();
                            if (adlar.Count > 0 && !adlar.Any(vLAd.Contains))
                            {
                                foreach (var a in adlar) vLAd.Add(a);
                                var host = (dnsHam ?? vmHam ?? adlar[0]).Split('.')[0].Trim();
                                vL.Add((host, vmHam ?? host, adlar, os, kaynak, vmIpler, guc));
                            }
                        }
                        if (os == null && guc == null) continue;
                        foreach (var a in adK.Select(S).OfType<string>().Select(KisaAd).Where(a => a.Length > 0))
                        { if (os != null) ad.TryAdd(a, (os, kaynak)); if (guc != null) gAd.TryAdd(a, guc); }
                        foreach (var a in ipK.Select(S).OfType<string>().SelectMany(x => x.Split(new[] { ',', ';', ' ', '\n', '\r', '\t' }, StringSplitOptions.RemoveEmptyEntries)))
                            if (LookupQuery.TryParseIpv4(a, out _)) { if (os != null) ip.TryAdd(a, (os, kaynak)); if (guc != null) gIp.TryAdd(a, guc); }
                    }
                }
                catch (Exception ex) when (ex is not OperationCanceledException) { uy.Add($"{kaynak} ({tablo}): {ex.Message}"); }  // bir kaynak hata verse de diğeri okunur
        }
        catch (Exception ex) when (ex is not OperationCanceledException) { uy.Add(ex.Message); }
        _os = (ad, ip, uy.Count > 0 ? "İşletim sistemi bilgisi: " + string.Join("; ", uy) : null); _osZaman = DateTime.UtcNow;
        (_gucAd, _gucIp, _vmIp, _vmListe) = (gAd, gIp, vIp, vL);
        return _os.Value;
    }
    // "Microsoft Windows Server 2016 (64-bit)" / "Windows Server 2016 (Server Core installation)" → "ws2016"; "… 2012 R2" → "ws2012r2"; Windows 10 / 11 → w10 / w11; Linux → linux; tanınmazsa null
    internal static bool OsGibi(string v) => Regex.IsMatch(v, @"windows|linux|server|red ?hat|rhel|centos|ubuntu|suse|oracle|debian|unix|aix|solaris|esx|vmware|microsoft", RegexOptions.IgnoreCase);
    internal static string? OsAnahtar(string? s)
    {
        if (string.IsNullOrWhiteSpace(s)) return null;
        var l = s.ToLowerInvariant();
        // VMware "Microsoft Windows Server 2016 or later (64-bit)" 2019 / 2022'yi de kapsar → sürüm belirsiz (canlı: Server 2022'nin .NET toplu güncellemesi "başka OS" diye
        // reddediliyordu); Windows olduğu bilinir ama anahtar verilmez
        if (Regex.IsMatch(l, @"or later|ve sonras|veya [üu]st")) return null;
        if (Regex.Match(l, @"server operating system,? version (21h2|23h2|24h2)") is { Success: true } so) return so.Groups[1].Value == "24h2" ? "ws2025" : "ws2022";
        if (Regex.Match(l, @"server[^0-9]{0,12}(20\d\d)(\s*r2)?") is { Success: true } m) return "ws" + m.Groups[1].Value + (m.Groups[2].Success ? "r2" : "");
        if (Regex.Match(l, @"windows\s*(10|11)\b") is { Success: true } w) return "w" + w.Groups[1].Value;
        if (Regex.IsMatch(l, @"linux|red ?hat|rhel|centos|ubuntu|suse|oracle linux|debian")) return "linux";
        return null;
    }

    const string NetRx = @"(?<nay>\d{4}-\d{2}) Cumulative Update for \.NET Framework (?<nsur>.+?) for (?<nplat>.+?) \(KB";
    // .NET aylık toplu güncellemesi mesajı → (ay, platform, sürümler); İngilizce ve TÜRKÇE (canlı: "x64 için Windows Server 2019 Üzerinde .NET Framework 3.5, 4.7.2 ve 4.8
    // için2026-12 Toplu Güncelleştirmesi (KB5139772)" — İngilizce kalıp tanımıyordu, KB5139772 de CVE tablosunda yok → sunucu NemesIIS'te yanlışlıkla "KB yok")
    internal static (string Ay, string? Plat, string? Sur)? NetCuCoz(string? m)
    {
        if (string.IsNullOrEmpty(m) || m.IndexOf(".NET Framework", StringComparison.OrdinalIgnoreCase) < 0) return null;
        if (Regex.IsMatch(m, @"Preview|Önizleme", RegexOptions.IgnoreCase)) return null;
        if (Regex.Match(m, NetRx) is { Success: true } e) return (e.Groups["nay"].Value, e.Groups["nplat"].Value, e.Groups["nsur"].Value);
        if (!Regex.IsMatch(m, @"Toplu G[üu]ncelle[şs]tirme", RegexOptions.IgnoreCase) || TrAy(m) is not { } ay) return null;
        var plat = Regex.Match(m, @"Windows Server \d{4}(?: R2)?(?: \(\d+\))?|server operating system,? version \w+|Windows 1[01](?: Version \w+)?", RegexOptions.IgnoreCase);
        var sur = Regex.Match(m, @"\.NET Framework (?<s>[\d\.]+(?:\s*(?:,|ve|and)\s*[\d\.]+)*)", RegexOptions.IgnoreCase);
        return (ay, plat.Success ? plat.Value : null, sur.Success ? sur.Groups["s"].Value : null);
    }
    // Türkçe başlıklarda ay: "2026-12 …" (herhangi bir yerde) ya da bölünmüş "2026-x64 tabanlı … 21H2 12 Toplu Güncelleştirmesi" (canlı, Server 2022)
    internal static string? TrAy(string m)
    {
        // \b KULLANMA: "için2026-12" yapışık yazılıyor (canlı Server 2019) — harf ile rakam arası kelime sınırı değil; yalnız rakam komşuluğu engellenir
        if (Regex.Match(m, @"(?<!\d)(?<y>20\d{2})-(?<a>0[1-9]|1[0-2])(?!\d)") is { Success: true } a) return $"{a.Groups["y"].Value}-{a.Groups["a"].Value}";
        if (Regex.Match(m, @"(?<!\d)(?<y>20\d{2})-.*?\s(?<a>0?[1-9]|1[0-2])\s+Toplu G", RegexOptions.IgnoreCase) is { Success: true } b)
            return $"{b.Groups["y"].Value}-{int.Parse(b.Groups["a"].Value):00}";
        return null;
    }
    public string KurulumTablo => U["KurulumTablosu"] is { Length: > 0 } t && Regex.IsMatch(t, @"^[\w\.\[\]\-]+$") ? t : "dbo.DF_UPDATE_KURULUM";
    public string HostTablo => U["HostTablosu"] is { Length: > 0 } t && Regex.IsMatch(t, @"^[\w\.\[\]\-]+$") ? t : "dbo.DF_UPDATE_HOST";

    // Saatlik tablodan oku → Splunk sonucuyla aynı biçim (host, son | host, kb, t, nay, nplat, nsur; t = unix saniye)
    async Task<(SplunkResult Host, SplunkResult Kb, DateTime? Son, string? Uyari)> TabloOkuAsync(DateTime bas, HashSet<string> kblar, bool net, CancellationToken ct)
    {
        static string Ep(DateTime d) => (new DateTimeOffset(d).ToUnixTimeMilliseconds() / 1000.0).ToString(CultureInfo.InvariantCulture);
        var hostR = new List<Dictionary<string, string>>(); var kbR = new List<Dictionary<string, string>>(); DateTime? son = null;
        await using var c = new SqlConnection(Baglanti ?? throw new InvalidOperationException("ConnectionStrings:Envanter tanımlı değil."));
        await c.OpenAsync(ct);
        try
        {
            await using (var cmd = new SqlCommand($"SELECT HOST, SON_LOG, GUNCELLEME FROM {HostTablo} WITH (NOLOCK)", c) { CommandTimeout = 120 })
            await using (var rd = await cmd.ExecuteReaderAsync(ct))
                while (await rd.ReadAsync(ct))
                {
                    if (rd.IsDBNull(0)) continue;
                    var d = new Dictionary<string, string> { ["host"] = rd.GetString(0) };
                    if (!rd.IsDBNull(1)) d["son"] = Ep(rd.GetDateTime(1));
                    if (!rd.IsDBNull(2) && (son == null || rd.GetDateTime(2) > son)) son = rd.GetDateTime(2);
                    hostR.Add(d);
                }
            var kl = kblar.Take(2000).ToList();
            var w = new List<string>();
            if (kl.Count > 0) w.Add($"KB IN ({string.Join(",", kl.Select((_, i) => "@k" + i))})");
            if (net) w.Add("(MESAJ LIKE N'%Cumulative Update for .NET Framework%' OR (MESAJ LIKE N'%.NET Framework%' AND MESAJ LIKE N'%Toplu G%'))");
            if (w.Count > 0)
            {
                await using var cmd = new SqlCommand($"SELECT HOST, KB, SON_KURULUM, MESAJ, GUNCELLEME FROM {KurulumTablo} WITH (NOLOCK) WHERE SON_KURULUM >= @bas AND ({string.Join(" OR ", w)})", c) { CommandTimeout = 120 };
                cmd.Parameters.AddWithValue("@bas", bas);
                for (int i = 0; i < kl.Count; i++) cmd.Parameters.AddWithValue("@k" + i, kl[i]);
                await using var rd = await cmd.ExecuteReaderAsync(ct);
                while (await rd.ReadAsync(ct))
                {
                    if (rd.IsDBNull(0) || rd.IsDBNull(1)) continue;
                    var d = new Dictionary<string, string> { ["host"] = rd.GetString(0), ["kb"] = rd.GetString(1) };
                    if (!rd.IsDBNull(2)) d["t"] = Ep(rd.GetDateTime(2));
                    if (!rd.IsDBNull(3) && NetCuCoz(rd.GetString(3)) is { } nc)
                    { d["nay"] = nc.Ay; if (nc.Plat != null) d["nplat"] = nc.Plat; if (nc.Sur != null) d["nsur"] = nc.Sur; }
                    if (!rd.IsDBNull(4) && (son == null || rd.GetDateTime(4) > son)) son = rd.GetDateTime(4);
                    kbR.Add(d);
                }
            }
        }
        catch (SqlException ex) when (ex.Number is 208 or 207)
        {
            throw new InvalidOperationException($"Saatlik tablo okunamadı ({KurulumTablo} / {HostTablo}): {ex.Message} — sql/update_kurulum.sql betiğini çalıştırın ve envanter job'una ekleyin; o zamana kadar 'Anlık veri getir'i kullanın.");
        }
        return (new SplunkResult(hostR, [], 0), new SplunkResult(kbR, [], 0), son,
            hostR.Count == 0 ? $"{HostTablo} boş — log gönderen sunucu listesi job'dan gelmemiş; yalnız kurulum kaydı olan sunucular listelenir." : null);
    }

    internal static bool NetMi(string? urun) => urun != null && urun.Contains(".NET", StringComparison.OrdinalIgnoreCase);

    static readonly Regex _cveRx = new(@"CVE-\d{4}-\d{4,7}", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    internal static string? KbAd(string? s) => s != null && Regex.Match(s, @"(\d{6,8})") is { Success: true } m ? "KB" + m.Groups[1].Value : null;
    // sunucu kısa adı (domain'siz, küçük harf). IP biçimindeyse olduğu gibi (kullanıcı: Sürüm kontrol'de "hostname 172, altında bir sürü IP" — adı bulunamayan /
    // host alanı IP olan kayıtlar ilk noktaya kadar kesilip "172" / "10" gibi tek bir sahte sunucuda birleşiyordu; Update / Yama kontrol de aynı fonksiyonu kullanır)
    internal static string KisaAd(string? h)
    {
        var t = (h ?? "").Trim();
        return LookupQuery.TryParseIpv4(t, out _) ? t : t.Split('.')[0].ToLowerInvariant();
    }

    // ---- KB ↔ CVE kataloğu (10 dk önbellek) ----
    List<UpdKb>? _katalog; DateTime _katalogZaman;
    readonly SemaphoreSlim _kilit = new(1, 1);
    public async Task<List<UpdKb>> KatalogAsync(CancellationToken ct, bool yenile = false)
    {
        if (!yenile && _katalog != null && DateTime.UtcNow - _katalogZaman < TimeSpan.FromMinutes(10)) return _katalog;
        await _kilit.WaitAsync(ct);
        try
        {
            if (!yenile && _katalog != null && DateTime.UtcNow - _katalogZaman < TimeSpan.FromMinutes(10)) return _katalog;
            await using var c = new SqlConnection(Baglanti ?? throw new InvalidOperationException("ConnectionStrings:Envanter tanımlı değil."));
            await c.OpenAsync(ct);
            await using var cmd = new SqlCommand($"SELECT * FROM {KbTablo}", c) { CommandTimeout = 120 };
            var l = new List<UpdKb>();
            try
            {
                await using var r = await cmd.ExecuteReaderAsync(ct);
                var ad = Enumerable.Range(0, r.FieldCount).GroupBy(i => r.GetName(i), StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase) /* aynı adlı kolon (id / ID) olabilir */;
                int? I(params string[] adlar) { foreach (var a in adlar) if (ad.TryGetValue(a, out var i)) return i; return null; }
                int? iCve = I("Details", "CVE", "CVE_Number"), iKb = I("Article", "KB", "KBArticle"), iUrun = I("Product", "Urun"), iPlat = I("Platform"),
                    iOnem = I("Max_Severity", "Severity", "MaxSeverity"), iEtki = I("Impact"), iTarih = I("Release_date", "ReleaseDate"), iBuild = I("Build_Number", "BuildNumber"),
                    iYerine = I("Supercedence", "Supersedence", "Supersedes"), iAile = I("Product_Family", "ProductFamily"), iSkor = I("Base_Score", "BaseScore");
                if (iCve == null || iKb == null)
                    throw new InvalidOperationException($"{KbTablo}: CVE (Details) ya da KB (Article) kolonu bulunamadı. Kolonlar: {string.Join(", ", ad.Keys)}");
                string? V(int? i) => i is { } x && !r.IsDBNull(x) ? Convert.ToString(r.GetValue(x), CultureInfo.InvariantCulture)?.Trim() : null;
                while (await r.ReadAsync(ct))
                {
                    var cveM = _cveRx.Match(V(iCve) ?? "");
                    if (!cveM.Success || KbAd(V(iKb)) is not { } kb) continue;
                    // Supercedence: bu KB'nin yerini aldığı eski KB('ler) ("5136000", "KB5136000; 5135999" …)
                    var yerine = Regex.Matches(V(iYerine) ?? "", @"\d{6,8}").Select(m => "KB" + m.Value).Where(x => !x.Equals(kb, StringComparison.OrdinalIgnoreCase)).Distinct().ToList();
                    l.Add(new UpdKb(cveM.Value.ToUpperInvariant(), kb, V(iUrun), V(iPlat), V(iOnem), V(iEtki), V(iTarih), V(iBuild), yerine, V(iAile), V(iSkor)));
                }
            }
            catch (SqlException ex) when (ex.Number == 208) { throw new InvalidOperationException($"KB tablosu {KbTablo} bulunamadı (Update:KbTablosu ayarını kontrol edin)."); }
            _katalog = l; _katalogZaman = DateTime.UtcNow;
            return l;
        }
        finally { _kilit.Release(); }
    }

    // CVE seçim listesi (kullanıcı: "neye göre sıralanıyor, çıkış tarihleri yazsın, kritikler gözüksün, 'kritik olmayanları göster' işaretlersem onlar da gelsin, kod adı
    // varsa (NemesIIS) koyalım"): yayın tarihi yeni → eski, sonra kritik, sonra CVE no; varsayılan yalnız Critical + kod adı olanlar (Update:CveAdlari; iis2bleed / IIS Forms
    // Important ama kod adlı), hepsi=true tümü. Arama CVE no, ürün, KB ve addaki metinde.
    public async Task<(List<UpdCveSecenek> Liste, int Gizlenen)> CvelerAsync(string? q, CancellationToken ct, bool hepsi = false)
    {
        var k = await KatalogAsync(ct);
        var adlar = CveAdlari; var t = q?.Trim() ?? "";
        static DateTime? Tar(string? v) => DateTime.TryParse(v, CultureInfo.InvariantCulture, DateTimeStyles.None, out var d) ? d : null;
        var tum = k.GroupBy(x => x.Cve)
            .Select(g => (Tarih: g.Select(x => Tar(x.Tarih)).Where(x => x != null).Min(), S: new UpdCveSecenek(g.Key,
                g.Select(x => x.Onem).FirstOrDefault(x => x == "Critical") ?? g.Select(x => x.Onem).FirstOrDefault(x => x != null),
                g.Select(x => x.Etki).FirstOrDefault(x => x != null), null, g.Select(x => x.Kb).Distinct().Count(), g.Select(x => x.Urun).Distinct().Count(),
                CveAd(g.Key, g), adlar.ContainsKey(g.Key)), Metin: string.Join(" ", g.Select(x => x.Urun + " " + x.Kb))))
            .Where(x => t.Length == 0 || x.S.Cve.Contains(t, StringComparison.OrdinalIgnoreCase) || x.Metin.Contains(t, StringComparison.OrdinalIgnoreCase)
                || (x.S.Ad ?? "").Contains(t, StringComparison.OrdinalIgnoreCase))
            .ToList();
        bool Gor((DateTime? Tarih, UpdCveSecenek S, string Metin) x) => hepsi || x.S.Onem == "Critical" || x.S.KodAdi;
        var liste = tum.Where(Gor)
            .OrderByDescending(x => x.Tarih ?? DateTime.MinValue).ThenByDescending(x => x.S.Onem == "Critical").ThenByDescending(x => x.S.KodAdi).ThenByDescending(x => x.S.Cve)
            .Take(500).Select(x => x.S with { Tarih = x.Tarih?.ToString("dd.MM.yyyy") }).ToList();
        return (liste, tum.Count(x => !Gor(x)));
    }

    // ---- rapor (aynı CVE + gün için Update:OnbellekDakika=15 önbellek) ----
    readonly ConcurrentDictionary<string, (DateTime Zaman, UpdRapor R)> _onbellek = new();
    public async Task<UpdRapor> RaporAsync(List<string>? cveler, int? gun, bool yenile, CancellationToken ct, bool canli = false)
    {
        var secili = (cveler is { Count: > 0 } ? cveler : VarsayilanCve).Select(x => _cveRx.Match(x)).Where(m => m.Success)
            .Select(m => m.Value.ToUpperInvariant()).Distinct().ToList();
        if (secili.Count == 0) throw new InvalidOperationException("Geçerli bir CVE numarası verin (CVE-YYYY-NNNN).");
        int g = Math.Clamp(gun ?? U.GetValue("Gun", 30), 1, 365);
        string anahtar = (canli ? "C|" : "T|") + g + "|" + string.Join(",", secili.OrderBy(x => x));
        // anlık (Splunk) sonucu Update:OnbellekDakika=15, saatlik tablo sonucu Update:TabloOnbellekDakika=2 dk önbellekte
        var onb = canli ? U.GetValue("OnbellekDakika", 15) : U.GetValue("TabloOnbellekDakika", 2);
        if (!yenile && _onbellek.TryGetValue(anahtar, out var o) && DateTime.UtcNow - o.Zaman < TimeSpan.FromMinutes(Math.Max(1, onb))) return o.R;

        var uyari = new List<string>();
        var katalog = await KatalogAsync(ct, yenile);
        var kbs = katalog.Where(x => secili.Contains(x.Cve)).ToList();
        foreach (var c in secili.Where(c => !kbs.Any(x => x.Cve == c))) uyari.Add($"{c}: KB tablosunda ({KbTablo}) kaydı yok — bu CVE için durum hesaplanamaz.");
        var cveKb = kbs.GroupBy(x => x.Cve).ToDictionary(x => x.Key, x => x.Select(y => y.Kb).ToHashSet(StringComparer.OrdinalIgnoreCase));
        // KAPSAMA (Supercedence): eski KB → onun yerini alan yeni KB'ler (tüm katalog, zincirleme). Yeni kümülatif güncellemeyi kuran sunucu da yamalı sayılır.
        var yeniOf = new Dictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase);
        foreach (var x in katalog) foreach (var e in x.Yerine ?? []) { if (!yeniOf.TryGetValue(e, out var h)) yeniOf[e] = h = new(StringComparer.OrdinalIgnoreCase); h.Add(x.Kb); }
        // CVE → (kapsayan KB → yerini aldığı CVE KB'si (kök))
        var cveKapsayan = cveKb.ToDictionary(x => x.Key, x =>
        {
            var kok = x.Value.ToDictionary(k => k, k => k, StringComparer.OrdinalIgnoreCase); var kuyruk = new Queue<string>(x.Value);
            while (kuyruk.Count > 0 && kok.Count < 500) { var e = kuyruk.Dequeue(); foreach (var n in yeniOf.GetValueOrDefault(e) ?? []) if (kok.TryAdd(n, kok[e])) kuyruk.Enqueue(n); }
            foreach (var k in x.Value) kok.Remove(k);
            return kok;
        });
        // KOŞULLU KAPSAMA (canlı: IIS Forms KB5143581 "Windows Server 2016" → NemesIIS KB5134786 ".NET Framework 3.5 AND 4.6.2/4.7/4.7.1/4.7.2"):
        // kapsayan KB başka ürün ailesindeyse kapsama yalnız kökün ürünü için geçerli (ör. Server 2016'ya sonradan .NET 4.8 kurulduysa onun güncellemesi ayrı)
        var kbUrun = katalog.GroupBy(x => x.Kb, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.Select(x => x.Urun).OfType<string>().Distinct().ToList(), StringComparer.OrdinalIgnoreCase);

        // Splunk: log gönderen sunucular (tstats, hızlı) + Windows Update kurulum olayları (EventCode 19)
        var simdi = DateTimeOffset.Now; var bas = simdi.AddDays(-g);
        var q = new LookupQuery("0.0.0.0", bas, simdi);
        var sure = TimeSpan.FromSeconds(Math.Max(30, U.GetValue("SureSaniye", 300)));
        string idx = Index;
        // HIZ (canlı: 30 günlük tüm wineventlog taraması 300 sn'de 0 satırla kesildi): log gönderen sunucular yalnız son Update:HostGun (1) gün;
        // kurulum olayları yalnız seçili CVE'lerin KB'leriyle (terim araması → Splunk yalnız bu KB'lerin geçtiği olayları okur)
        var qHost = new LookupQuery("0.0.0.0", simdi.AddDays(-Math.Clamp(U.GetValue("HostGun", 1), 1, 30)), simdi);
        // SAATLİK TABLO (kullanıcı: "sunucu taramasını saat başı envanter jobuma ekleyeyim, her defasında çekmeyelim; anlık veri butonu olsun, basmadıkça anlık gelmesin"):
        // varsayılan kaynak job'un doldurduğu Update:KurulumTablosu / Update:HostTablosu (sql/update_kurulum.sql); canli=true → Splunk
        string? kaynak = null; DateTime? veriZamani = null;
        var tHost = canli ? SplunkService.ExportAsync($"| tstats count as olay max(_time) as son where index={idx} by host", qHost, cfg, factory.CreateClient("splunk"), ct, "Update: log gönderen sunucular", sure)
            : Task.FromResult(new SplunkResult([], [], 0));
        var kbTerim = string.Join(" OR ", kbs.Select(x => x.Kb).Concat(cveKapsayan.Values.SelectMany(x => x.Keys)).Distinct(StringComparer.OrdinalIgnoreCase).Select(k => $"TERM({k})"));
        const string kbRx = @"KB\d{6,8}"; // $""" içinde {6,8} yazılırsa C# biçim ifadesi sanıyor ("KB\d       6" oluyordu → hiç KB yakalanmıyordu)
        // .NET TOPLU GÜNCELLEME (canlı: Server 2022'de "2026-12 Cumulative Update for .NET Framework 3.5, 4.8 and 4.8.1 for Microsoft server operating system version 21H2
        // for x64 (KB5139776)" kurulu, ama MS tablosu NemesIIS için alt KB'leri (KB5137284 / KB5137287) listeliyor; ana KB tabloda hiç yok) → bu olaylar da alınır,
        // mesajdan ay + platform okunur
        bool netVar = kbs.Any(x => NetMi(x.Urun));
        var tKb = !canli || kbTerim.Length == 0 ? Task.FromResult(new SplunkResult([], [], 0)) : SplunkService.ExportAsync($"""
            search index={idx} EventCode=19 (({kbTerim}){(netVar ? " OR \".NET Framework\"" : "")})
            | rex field=_raw max_match=5 "(?<kb>{kbRx})"
            | eval nmsg=if(like(_raw, "%.NET Framework%"), substr(coalesce(Message, _raw), 1, 600), null())
            | mvexpand kb
            | stats max(_time) as t values(nmsg) as nmsg by host kb
            """, q, cfg, factory.CreateClient("splunk"), ct, "Update: kurulan güncellemeler", sure);
        // İKİNCİ / ÜÇÜNCÜ KAYNAK (canlı: ZB1PWIBWEBSRW13'te IIS Forms OOB KB5143584 Get-HotFix'te kurulu, Windows Update logunda (EventCode 19) yok —
        // Catalog'dan elle (MSU / wusa) kurulan yama EventCode 19 üretmez): UCMDB kurulu yazılım (Get-HotFix listesi) + Nessus CVE bulgusu
        var tUcmdb = U.GetValue("Ucmdb", true) ? ucmdb.HotfixAsync(TimeSpan.FromSeconds(Math.Clamp(U.GetValue("UcmdbBekleSaniye", 15), 0, 300)), ct)
            : Task.FromResult<(UcmdbHotfix?, string?)>((null, null));
        var tNessus = NessusAsync(secili.Where(cveKb.ContainsKey).ToList(), ct);
        var env = await envanter.GetAsync(false, ct);
        var osH = await OsHaritaAsync(ct);
        if (osH.Uyari != null) uyari.Add(osH.Uyari);
        // CVE başına KB ürünlerinin OS anahtarları; OS dışı ürün (.NET, Office…) varsa OS'a göre "geçerli değil" denmez
        var cveOs = kbs.GroupBy(x => x.Cve).ToDictionary(g => g.Key, g => (Os: g.Select(x => OsAnahtar(x.Urun)).OfType<string>().ToHashSet(), Disi: g.Any(x => OsAnahtar(x.Urun) == null)));
        // CVE'nin .NET satırları: yayın ayı (yyyy-MM, en erken) ve platform OS anahtarları
        var cveNet = kbs.Where(x => NetMi(x.Urun)).GroupBy(x => x.Cve).ToDictionary(g => g.Key, g => (
            Ay: g.Select(x => DateTime.TryParse(x.Tarih, CultureInfo.InvariantCulture, DateTimeStyles.None, out var dt) ? dt.ToString("yyyy-MM") : null).OfType<string>().DefaultIfEmpty("").Min()!,
            Os: g.Select(x => OsAnahtar(x.Platform)).OfType<string>().ToHashSet()));
        var kbOs = katalog.GroupBy(x => x.Kb, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.Select(x => OsAnahtar(x.Urun)).ToList(), StringComparer.OrdinalIgnoreCase);
        Dictionary<string, string> dis = new(); string? disBilgi = null;
        try
        {
            var dl = await disErisim.ListeAsync(1, ct);
            dis = UcmdbService.DisAcikHarita(dl, env, AcikGun);
            disBilgi = $"İnternete açık: {dis.Count:N0} IP (internetten erişilen servisler · son {AcikGun} günde izinli internet oturumu olan, dışlananlar hariç · son tarama {dl.SonGun:dd.MM.yyyy}; VIP üyeleri dahil)";
        }
        catch (Exception ex) when (ex is not OperationCanceledException) { uyari.Add("İnternete açıklık okunamadı: " + ex.Message); }
        var rHost = await tHost; var rKb = await tKb;
        if (canli) { kaynak = $"Anlık: Splunk index={idx}"; veriZamani = DateTime.Now; }
        else
        {
            var tb = await TabloOkuAsync(DateTime.Now.AddDays(-g), kbs.Select(x => x.Kb).Concat(cveKapsayan.Values.SelectMany(x => x.Keys)).ToHashSet(StringComparer.OrdinalIgnoreCase), netVar, ct);
            rHost = tb.Host; rKb = tb.Kb; veriZamani = tb.Son;
            kaynak = $"Saatlik tablo: {KurulumTablo} + {HostTablo}" + (tb.Son is { } ts ? $" · son yükleme {ts:dd.MM.yyyy HH:mm}" : " · tablo boş");
            if (tb.Son is { } ts2 && DateTime.Now - ts2 > TimeSpan.FromHours(Math.Max(1, U.GetValue("TabloEskiSaat", 3))))
                uyari.Add($"Saatlik tablo {ts2:dd.MM.yyyy HH:mm}'den beri güncellenmemiş — envanter job'unu kontrol edin ya da 'Anlık veri getir'i kullanın.");
            if (tb.Uyari != null) uyari.Add(tb.Uyari);
        }
        foreach (var m in rHost.Messages.Concat(rKb.Messages).Where(m => m.StartsWith("WARN") || m.StartsWith("ERROR"))) uyari.Add("Splunk: " + m);

        static DateTime? Zaman(string? v) => double.TryParse(v, NumberStyles.Float, CultureInfo.InvariantCulture, out var t)
            ? DateTimeOffset.FromUnixTimeMilliseconds((long)(t * 1000)).LocalDateTime : null;
        // host kısa adına göre birleştir (FQDN / kısa ad / büyük-küçük harf farkı)
        var hostlar = new Dictionary<string, (string Ad, DateTime? SonLog)>();
        foreach (var r in rHost.Rows)
            if (r.GetValueOrDefault("host") is { Length: > 0 } h) { var k = KisaAd(h); var t = Zaman(r.GetValueOrDefault("son")); if (!hostlar.TryGetValue(k, out var e) || t > e.SonLog) hostlar[k] = (h, t); }
        var kurulu = new Dictionary<string, Dictionary<string, DateTime?>>();
        var netCu = new Dictionary<string, List<(string Kb, string Ay, string? Plat, string? Sur, DateTime? T)>>();
        foreach (var r in rKb.Rows)
            if (r.GetValueOrDefault("host") is { Length: > 0 } h && KbAd(r.GetValueOrDefault("kb")) is { } kb)
            {
                var k = KisaAd(h);
                if (!kurulu.TryGetValue(k, out var d)) kurulu[k] = d = new(StringComparer.OrdinalIgnoreCase);
                var t = Zaman(r.GetValueOrDefault("t"));
                if (!d.TryGetValue(kb, out var e) || t > e) d[kb] = t;
                if (!hostlar.ContainsKey(k)) hostlar[k] = (h, t);
                // .NET toplu güncellemesi: tablodan gelende nay / nplat / nsur hazır, anlık Splunk'ta nmsg (ham mesaj) C#'ta çözülür (Türkçe mesaj da)
                var nc = Ilk(r.GetValueOrDefault("nay")) is { } nay0 ? (nay0, Ilk(r.GetValueOrDefault("nplat")), Ilk(r.GetValueOrDefault("nsur")))
                    : NetCuCoz(r.GetValueOrDefault("nmsg")) is { } nc0 ? (nc0.Ay, nc0.Plat, nc0.Sur) : ((string, string?, string?)?)null;
                if (nc is { } n)
                {
                    if (!netCu.TryGetValue(k, out var nl)) netCu[k] = nl = [];
                    nl.Add((kb, n.Item1, n.Item2, n.Item3, t));
                }
            }
        // UCMDB'deki kurulu KB'ler (yalnız seçili CVE'lerin KB'leri ve onları kapsayanlar; yalnız listedeki sunuculara) — KB'nin kaynağı tutulur
        var ilgili = cveKb.Values.SelectMany(x => x).Concat(cveKapsayan.Values.SelectMany(x => x.Keys)).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var kbKaynak = new Dictionary<string, Dictionary<string, string>>();
        foreach (var (k, d) in kurulu) kbKaynak[k] = d.Keys.ToDictionary(x => x, _ => "Splunk", StringComparer.OrdinalIgnoreCase);
        var (hf, hfDurum) = await tUcmdb;
        if (hfDurum != null) uyari.Add(hfDurum);
        int ucmdbKb = 0, ucmdbSunucu = 0;
        if (hf != null)
            foreach (var k in hostlar.Keys)
            {
                bool ek = false;
                foreach (var (kb, t) in hf.Sunucu.GetValueOrDefault(k) ?? [])
                {
                    if (!ilgili.Contains(kb)) continue;
                    if (!kurulu.TryGetValue(k, out var d)) kurulu[k] = d = new(StringComparer.OrdinalIgnoreCase);
                    if (!kbKaynak.TryGetValue(k, out var kk)) kbKaynak[k] = kk = new(StringComparer.OrdinalIgnoreCase);
                    if (d.TryGetValue(kb, out var e)) { if (kk.GetValueOrDefault(kb) == "Splunk") kk[kb] = "Splunk + UCMDB"; if (e == null && t != null) d[kb] = t; }
                    else { d[kb] = t; kk[kb] = "UCMDB"; ucmdbKb++; ek = true; }
                }
                if (ek) ucmdbSunucu++;
            }
        var (nv, nUyari) = await tNessus;
        if (nUyari != null) uyari.Add(nUyari);
        var cveYayin = kbs.GroupBy(x => x.Cve).ToDictionary(g => g.Key, g => g.Select(x => DateTime.TryParse(x.Tarih, CultureInfo.InvariantCulture, DateTimeStyles.None, out var dt) ? dt : (DateTime?)null)
            .Where(x => x != null).Min());
        int nessusTemiz = 0;
        static string? Ilk(string? v) => v?.Split(new[] { "|||", "\n" }, StringSplitOptions.RemoveEmptyEntries).Select(x => x.Trim()).FirstOrDefault(x => x.Length > 0);
        if (canli && rHost.Rows.Count == 0 && !rHost.Messages.Any(m => m.Contains("sınırında"))) uyari.Add($"Splunk'ta index={idx} için son 1 günde log gönderen sunucu bulunamadı (Update:Index ayarını kontrol edin).");

        // kısa sunucu adı → IP'ler: önce MSY / ÇSY, yoksa ERT
        var (adIp, ipKaynak, ertAd) = AdIpHarita(env);

        var sunucular = new List<UpdSunucu>();
        var haricRx = HaricAd; int haricSay = 0;
        foreach (var (k, (ad, sonLog)) in hostlar)
        {
            if (haricRx?.IsMatch(k) == true) { haricSay++; continue; }   // kullanıcı bilgisayarı
            var ipler = adIp.GetValueOrDefault(k) ?? [];
            var apps = ipler.SelectMany(env.AppsOnIp).ToList();
            var seg = ipler.Select(env.FindSegment).FirstOrDefault(s => s != null);
            var kur = kurulu.GetValueOrDefault(k) ?? new(StringComparer.OrdinalIgnoreCase);
            (string Os, string Kaynak)? osB = osH.Ad.TryGetValue(k, out var oa) ? oa : ipler.Select(i => osH.Ip.TryGetValue(i, out var oi) ? oi : ((string, string)?)null).FirstOrDefault(x => x != null);
            // kurulum mesajındaki platform envanterden önce gelir: sunucuya Server 2022 .NET güncellemesi kurulduysa sunucu Server 2022'dir
            // (canlı: ZB1PWIBWEBSRW13 — envanterde OS yerine alakasız değer, doğru güncelleme "başka OS" diye reddediliyordu)
            var osA = netCu.GetValueOrDefault(k)?.Select(n => OsAnahtar(n.Plat)).FirstOrDefault(x => x != null) ?? OsAnahtar(osB?.Os);
            var cd = secili.Where(cveKb.ContainsKey).Select(c =>
            {
                var es = kur.Where(x => cveKb[c].Contains(x.Key)).OrderByDescending(x => x.Value).ToList();
                if (es.Count > 0)
                {
                    var e0 = es[0].Key;
                    string? cati = !cveNet.TryGetValue(c, out var cn0) ? null : netCu.GetValueOrDefault(k)?
                        .Where(n => string.CompareOrdinal(n.Ay, cn0.Ay) >= 0 && !n.Kb.Equals(e0, StringComparison.OrdinalIgnoreCase)
                            && kbs.Any(x => x.Cve == c && NetMi(x.Urun) && x.Kb.Equals(e0, StringComparison.OrdinalIgnoreCase)
                                && (OsAnahtar(n.Plat) is not { } p1 || OsAnahtar(x.Platform) == p1)))
                        .OrderByDescending(n => n.T).Select(n => n.Kb).FirstOrDefault();
                    return new UpdCveDurum(c, true, es.Select(x => x.Key).ToList(), es.Select(x => x.Value).FirstOrDefault(), CatiKb: cati);
                }
                // .NET toplu güncellemesi: aynı ya da sonraki ayın, aynı Windows sürümünün .NET Cumulative Update'i kuruluysa CVE'nin .NET KB'leri içinde sayılır
                if (cveNet.TryGetValue(c, out var cn) && netCu.GetValueOrDefault(k) is { } nl2)
                {
                    var uy = nl2.Where(n => string.CompareOrdinal(n.Ay, cn.Ay) >= 0
                            && (OsAnahtar(n.Plat) is not { } np || cn.Os.Count == 0 || cn.Os.Contains(np)) /* sunucuya kurulmuş olması yeterli; OS uyumu yukarıda CVE platformlarıyla */)
                        .OrderByDescending(n => n.T).ToList();
                    if (uy.Count > 0)
                    {
                        var n0 = uy[0];
                        var alt = kbs.Where(x => x.Cve == c && NetMi(x.Urun) && (OsAnahtar(n0.Plat) is not { } p0 || OsAnahtar(x.Platform) == p0)).Select(x => x.Kb).Distinct().ToList();
                        return new UpdCveDurum(c, true, uy.Select(n => n.Kb).Distinct().ToList(), n0.T, true,
                            $"{n0.Kb} = {n0.Ay} .NET Framework toplu güncellemesi ({n0.Sur} · {n0.Plat}); tablodaki alt KB'leri ({string.Join(", ", alt)}) içerir", false, ".NET " + n0.Ay + " toplu güncellemesi",
                            AltKb: alt);
                    }
                }
                // OS biliniyor, CVE'nin yalnız işletim sistemi KB'leri var ve hiçbiri bu OS için değil → bu sunucuya uygulanmaz
                if (osA != null && cveOs.TryGetValue(c, out var co) && !co.Disi && co.Os.Count > 0 && !co.Os.Contains(osA))
                    return new UpdCveDurum(c, false, [], null, Gecersiz: true, Kapsam: $"Bu CVE'nin KB'leri {string.Join(", ", co.Os)} için; sunucu {osB?.Os}");
                // kapsayan KB başka bir OS'un güncellemesiyse sayılmaz
                var ky = kur.Where(x => cveKapsayan[c].ContainsKey(x.Key)
                        && (osA == null || kbOs.GetValueOrDefault(x.Key) is not { } ko || ko.Contains(null) || ko.Contains(osA)))
                    .OrderByDescending(x => x.Value).ToList();
                if (ky.Count == 0) return new UpdCveDurum(c, false, [], null);
                var yeni = ky[0].Key; var kok = cveKapsayan[c][yeni];
                var kokUrun = kbs.Where(x => x.Cve == c && x.Kb.Equals(kok, StringComparison.OrdinalIgnoreCase)).Select(x => x.Urun).OfType<string>().Distinct().ToList();
                var yeniUrun = kbUrun.GetValueOrDefault(yeni) ?? [];
                bool kosullu = kokUrun.Count > 0 && !kokUrun.Select(Aile).Intersect(yeniUrun.Select(Aile), StringComparer.OrdinalIgnoreCase).Any();
                string kapsam = $"{yeni} ({string.Join(", ", yeniUrun.Take(2))}) → {kok} yerine geçiyor; {kok}'nin ürünü: {string.Join(", ", kokUrun.Take(2))}";
                return new UpdCveDurum(c, true, ky.Select(x => x.Key).ToList(), ky[0].Value, true, kapsam, kosullu, string.Join(" | ", kokUrun.Take(2)));
            }).ToList();
            var kk0 = kbKaynak.GetValueOrDefault(k);
            cd = [.. cd.Select(d =>
            {
                // .NET toplu güncellemesi mesajdan (Splunk); diğerlerinde ilk KB'nin görüldüğü kaynak
                if (d.Yamali) d = d with { Kaynak = d.Kapsam?.Contains(".NET Framework toplu") == true ? "Splunk"
                    : d.KuruluKb.Select(x => kk0?.GetValueOrDefault(x)).FirstOrDefault(x => x != null) ?? "Splunk" };
                return NessusIsle(d, ipler, nv, cveYayin.GetValueOrDefault(d.Cve), ref nessusTemiz);
            })];
            var gecerli = cd.Where(x => !x.Gecersiz).ToList();
            string durum = cd.Count == 0 ? "bilinmiyor" : gecerli.Count == 0 ? "bu OS'a uygulanmaz" : gecerli.All(x => x.Yamali) ? "yamalı" : gecerli.Any(x => x.Yamali) ? "kısmen" : "KB görülmedi";
            sunucular.Add(new UpdSunucu(ad, ipler, seg?.Label, seg?.Domain, seg?.Vlan,
                apps.Select(a => a.AppName).OfType<string>().Where(a => a.Length > 0 && !env.IsSystemApp(a)).Distinct().Take(6).ToList(),
                apps.Select(a => a.VarlikMuhafizi).FirstOrDefault(a => !string.IsNullOrWhiteSpace(a)),
                apps.Select(a => a.SunucuIsletenBirim).FirstOrDefault(a => !string.IsNullOrWhiteSpace(a)),
                ipler.Select(i => dis.GetValueOrDefault(i)).FirstOrDefault(x => x != null),
                sonLog, kur.Values.Max(), kur.Count, kur.OrderByDescending(x => x.Value).Select(x => x.Key).Take(30).ToList(), cd, durum, !ertAd.Contains(k), osB?.Os, osB?.Kaynak,
                ipKaynak.GetValueOrDefault(k)));
        }
        string[] sira = ["KB görülmedi", "kısmen", "bilinmiyor", "yamalı", "bu OS'a uygulanmaz"];
        sunucular = [.. sunucular.OrderBy(s => s.DisAcik == null ? 1 : 0).ThenBy(s => Array.IndexOf(sira, s.Durum)).ThenBy(s => s.Host, StringComparer.OrdinalIgnoreCase)];
        var envDisi = sunucular.Where(s => EnvanterDisiMi(s.Ipler, s.Os)).Select(s => s with { EnvanterDisi = true, SunucuAdi = SunucuAdiMi(s.Host) })
            .OrderByDescending(s => s.SunucuAdi).ThenBy(s => s.Host, StringComparer.OrdinalIgnoreCase).ToList();
        var logsuz = Logsuzlar(hostlar.Keys, sunucular.SelectMany(s => s.Ipler), dis, out var lsDesen);
        sunucular = [.. sunucular.Where(s => !EnvanterDisiMi(s.Ipler, s.Os))];

        var ozet = secili.Select(c =>
        {
            var l = kbs.Where(x => x.Cve == c).ToList();
            return new UpdCveOzet(c, l.Select(x => x.Onem).FirstOrDefault(x => x != null), l.Select(x => x.Etki).FirstOrDefault(x => x != null), l.Select(x => x.Tarih).FirstOrDefault(x => x != null),
                l.Select(x => x.Kb).Distinct().ToList(), l.Select(x => x.Urun).OfType<string>().Distinct().ToList(),
                sunucular.Count(s => s.Cveler.Any(x => x.Cve == c && x.Yamali)), sunucular.Count(s => s.Cveler.Any(x => x.Cve == c && !x.Yamali && !x.Gecersiz)), CveAd(c, l),
                cveKapsayan.GetValueOrDefault(c)?.Keys.OrderBy(x => x).ToList() ?? [], l.Select(x => x.Skor).Where(x => !string.IsNullOrEmpty(x)).Max());
        }).ToList();
        // OS eşleşme özeti (kullanıcı: "ÇSY'den hiç kayıt gelmiyor, boşlar var")
        if (haricSay > 0) kaynak += $" · {haricSay:N0} kullanıcı bilgisayarı listeden çıkarıldı (ad deseni {_haricDesen})";
        kaynak += hf != null ? $" · UCMDB kurulu yazılım: {hf.Not} (okuma {hf.Zaman:dd.MM HH:mm}) · {ucmdbKb:N0} KB yalnız UCMDB'de görüldü ({ucmdbSunucu:N0} sunucu)" : " · UCMDB: okunmadı";
        kaynak += nv != null ? $" · Nessus: {nv.Kimlikli.Count:N0} IP son {nessus.AcikGun} günde kimlikli tarandı · {nessusTemiz:N0} CVE durumu Nessus'a göre temiz (log / UCMDB'de KB yok)" : " · Nessus: okunmadı";
        kaynak += $" · İşletim sistemi: MSY {sunucular.Count(x => x.OsKaynak == "MSY"):N0}, ÇSY {sunucular.Count(x => x.OsKaynak == "ÇSY"):N0}, bulunamadı {sunucular.Count(x => x.Os == null):N0} sunucu";
        var rapor = new UpdRapor(DateTime.Now, g, secili, ozet, sunucular, kbs.OrderBy(x => x.Cve).ThenBy(x => x.Urun).ToList(), uyari, KbTablo, idx, disBilgi, ozet.Where(o => !string.IsNullOrEmpty(o.Ad)).ToDictionary(o => o.Cve, o => o.Ad!), canli, kaynak + (envDisi.Count > 0 ? $" · {envDisi.Count:N0} makine ERT / MSY / ÇSY'de olmadığı için ana listeden ayrıldı ({envDisi.Count(x => x.SunucuAdi):N0}'i sunucu adlı)" : "")
            + $" · MSY / ÇSY'de olup listede olmayan: {logsuz.Count:N0} (OS deseni {lsDesen})",
            veriZamani, envDisi, logsuz);
        _onbellek[anahtar] = (DateTime.UtcNow, rapor);
        log.LogInformation("Update raporu: {Cve} CVE, {Sunucu} sunucu, {Gun} gün", secili.Count, sunucular.Count, g);
        return rapor;
    }

    static bool AyniAd(string host, string vm) => string.Equals(host, vm.Split('.')[0].Trim(), StringComparison.OrdinalIgnoreCase);
    internal static List<object?[]> LogsuzSayfa(List<UpdLogsuz>? l)
    {
        var s = new List<object?[]> { new object?[] { "HOSTNAME (DNS ADI)", "VM ADI (FARKLIYSA)", "IP", "İŞLETİM SİSTEMİ", "KAYNAK", "GÜÇ", "İNTERNETE AÇIK", "AÇIKLAMA" } };
        s.AddRange((l ?? []).Select(x => new object?[] { x.Ad, x.Vm, string.Join(", ", x.Ipler), x.Os, x.Kaynak, x.Guc, x.DisAcik,
            "Envanterde Windows Server, Windows Update logu (Splunk) hiç gelmiyor — log göndermiyor ya da Splunk'ta başka adla" }));
        return s;
    }

    public static byte[] Excel(UpdRapor r)
    {
        static string T(DateTime? d) => d?.ToString("dd.MM.yyyy HH:mm") ?? "";
        var s1 = new List<object?[]> { new object?[] { "SUNUCU", "IP", "DOMAIN", "SEGMENT", "VLAN", "İNTERNETE AÇIK", "UYGULAMA (ERT)", "VARLIK MUHAFIZI", "İŞLETEN BİRİM", "İŞLETİM SİSTEMİ", "DURUM" }
            .Concat(r.Cveler.Select(c => (object?)(r.Adlar?.GetValueOrDefault(c) is { } ad ? $"{c} ({ad})" : c))).Concat(new object?[] { "SON KURULUM (SEÇİLİ KB)", "KURULU SEÇİLİ KB SAYISI", "KURULU KB'LER (SEÇİLİ CVE'LER)", "SON LOG", "ERT'DE" }).ToArray() };
        foreach (var s in r.Sunucular)
            s1.Add(new object?[] { s.Host, string.Join(", ", s.Ipler), s.Domain, s.Segment, s.Vlan, s.DisAcik != null ? "evet · " + s.DisAcik : "", string.Join(" | ", s.Uygulamalar),
                    s.Muhafiz, s.IsletenBirim, s.Os, s.Durum }
                .Concat(r.Cveler.Select(c => s.Cveler.FirstOrDefault(x => x.Cve == c) is { } d ? (object?)(d.Yamali && d.Kaynak == "Nessus" ? "yamalı (Nessus) · " + d.NessusNot
                    : d.Yamali && d.AltKb is { Count: > 0 } ? $"yamalı · {d.KuruluKb[0]} (.NET çatı paketi) · Get-HotFix'te alt paket: {string.Join(" ya da ", d.AltKb)} · {T(d.Tarih)}"
                        + (d.Nessus == "açık" ? " · NESSUS: " + d.NessusNot : d.Nessus == "temiz" ? " · Nessus: açık yok" : "")
                    : (d.Yamali ? (d.Dolayli ? (d.Kosullu ? $"KOŞULLU yamalı · {d.KuruluKb[0]} kapsıyor — yalnız {d.KapsadigiUrun} için (sunucuda başka sürüm, ör. .NET 4.8 varsa ayrı güncelleme gerekir)" : $"yamalı · {string.Join(", ", d.KuruluKb)} kapsıyor (doğrudan KB'si kurulu değil)") : "yamalı · " + string.Join(", ", d.KuruluKb)) + (d.CatiKb != null ? $" (çatı paket {d.CatiKb})" : "") + " · " + T(d.Tarih) + (d.Kaynak is { } kn && kn != "Splunk" ? " · kaynak: " + kn : "") : d.Gecersiz ? "bu OS'a uygulanmaz" : "KB görülmedi")
                    + (d.Nessus == "açık" ? " · NESSUS: " + d.NessusNot : d.Nessus == "temiz" && d.Kaynak != "Nessus" ? " · Nessus: açık yok" : "")) : "—"))
                .Concat(new object?[] { T(s.SonGuncelleme), s.GuncellemeSayisi, string.Join(", ", s.KuruluKblar), T(s.SonLog), s.ErtteYok ? "yok" : "var" }).ToArray());
        var s2 = new List<object?[]> { new object?[] { "CVE", "AD", "ÖNEM", "CVSS", "ETKİ", "YAYIN", "KB'LER", "YERİNE GEÇEN (KAPSAYAN) KB'LER", "ÜRÜNLER", "YAMALI SUNUCU", "KB GÖRÜLMEYEN SUNUCU" } };
        s2.AddRange(r.Ozet.Select(o => new object?[] { o.Cve, o.Ad, o.Onem, o.Skor, o.Etki, o.Tarih, string.Join(", ", o.Kblar), string.Join(", ", o.Kapsayan ?? []), string.Join(" | ", o.Urunler), o.Yamali, o.Eksik }));
        var s3 = new List<object?[]> { new object?[] { "CVE", "KB", "ÜRÜN", "PLATFORM", "ÖNEM", "ETKİ", "YAYIN", "BUILD", "YERİNE GEÇTİĞİ KB (SUPERCEDENCE)" } };
        s3.AddRange(r.Kblar.Select(k => new object?[] { k.Cve, k.Kb, k.Urun, k.Platform, k.Onem, k.Etki, k.Tarih, k.Build, string.Join(", ", k.Yerine ?? []) }));
        var s4 = new List<object?[]> { new object?[] { "BİLGİ" },
            new object?[] { $"Rapor: {r.Tarih:dd.MM.yyyy HH:mm} · son {r.Gun} gün · KB tablosu {r.KbTablo} · Splunk index={r.Index} (EventCode 19 = Windows Update kurulum başarılı)" },
            new object?[] { "Veri kaynağı: " + (r.Kaynak ?? "") },
            new object?[] { "Bir CVE'nin KB'lerinden biri ya da onların yerini alan (Supercedence zinciri, tablodaki aylar kadar) daha yeni bir KB sunucuda kuruluysa 'yamalı' ('KBxxxx kapsıyor' notuyla). KB üç kaynaktan aranır: Windows Update logu (Splunk EventCode 19), UCMDB kurulu yazılım listesi (Get-HotFix; elle kurulan OOB yamalar yalnız burada) ve Nessus (sunucu CVE yayınından sonra kimlikli tarandıysa ve CVE'nin açığı bulunmadıysa 'yamalı (Nessus)'; KB kurulu görünüp Nessus hâlâ açık görüyorsa not düşülür — yeniden başlatma bekliyor olabilir). 'KB görülmedi' kesin yamasız demek değil: CVE o sunucunun ürününe uygulanmıyor olabilir ya da kurulum Splunk'a loglanmamış olabilir." },
            new object?[] { "Sunucu listesi: son 1 günde Splunk'a Windows logu gönderen sunucular + seçili KB'lerden birini kurmuş sunucular. Log göndermeyen sunucular listede görünmez. Yalnız seçili CVE'lerin KB'leri aranır (diğer güncellemeler sayılmaz)." } };
        if (r.DisAcikBilgi != null) s4.Add([r.DisAcikBilgi]);
        s4.AddRange(r.Uyarilar.Select(u => new object?[] { u }));
        var s5 = new List<object?[]> { new object?[] { "SUNUCU", "IP", "IP KAYNAĞI", "ERT'DE", "DOMAIN", "SEGMENT", "DURUM", "SON LOG" } };
        s5.AddRange(r.Sunucular.Where(x => !VmDe(x.IpKaynak, x.OsKaynak))
            .Select(x => new object?[] { x.Host, string.Join(", ", x.Ipler), x.IpKaynak ?? "bulunamadı", x.ErtteYok ? "yok" : "var", x.Domain, x.Segment, x.Durum, T(x.SonLog) }));
        var s6 = new List<object?[]> { new object?[] { "MAKİNE", "SUNUCU AD STANDARDINA UYUYOR", "SON LOG", "DURUM", "KURULU SEÇİLİ KB" } };
        s6.AddRange((r.EnvanterDisi ?? []).Select(x => new object?[] { x.Host, x.SunucuAdi ? "evet — sunucu ama envanterde yok" : "hayır (kullanıcı bilgisayarı olabilir)", T(x.SonLog), x.Durum, string.Join(", ", x.KuruluKblar) }));
        return Xlsx.Yaz([("Sunucular", s1), ("CVE özeti", s2), ("CVE → KB", s3), ("MSY-ÇSY'de olmayan", s5), ("Envanterde olmayan", s6), ("Listede olmayan", LogsuzSayfa(r.Logsuz)), ("Bilgi", s4)]);
    }
}
