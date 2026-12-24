using Microsoft.Data.SqlClient;
using System.Text.RegularExpressions;

// ---------------------------------------------------------------------------
// İnternetten erişilen servisler raporu (wwwroot/diserisim.html). Veriyi DeltaFlow TOPLAMAZ: repo kökündeki DisErisimServisi (Windows servisi)
// her gece bir önceki günün firewall (Palo Alto) + Carbon Black verisinden doku DB'deki DF_DIS_ERISIM* tablolarına yazar (sql/dis_erisim.sql);
// burası yalnız okur ve envanterle (ERT uygulaması, segment / kurum, VIP havuzu, etiket) zenginleştirir.
// Tablo adları DisErisim:Tablolar:* (servisle aynı), bağlantı DisErisim:Baglanti ya da ConnectionStrings:Envanter.
// ---------------------------------------------------------------------------
record DeServis(string Ip, int Port, DateTime? Ilk, DateTime? Son, DateTime? FwIlk, DateTime? FwSon, DateTime? CbIlk, DateTime? CbSon, long Toplam, int Gun,
    long? SonOturum, int? SonDisIp, long? SonEngel, int? SonEngelDisIp, string? DisHedef, string? Kural, string? FwUygulama, string? Exe, string? Sunucu,
    string? Kaynak, DateTime? SonTarama)
{
    public string? Uygulama { get; set; }
    public string? ErtSunucu { get; set; }
    public string? Segment { get; set; }
    public string? Kurum { get; set; }
    public string? Vlan { get; set; }
    public string? Vip { get; set; }          // bu IP:port bir VIP ise havuz; üyeyse üyesi olduğu VIP(ler)
    public List<string>? VipUyeler { get; set; }
    public List<DeVipUye>? VipUyeDetay { get; set; }   // sağ panel tablosu: havuz üyeleri (VIP satırı) ya da üyesi olunan VIP'ler (üye satırı)
    public string? VipTur { get; set; }
    public string? Dislama { get; set; }     // dışlanma nedeni (segment X / IP x — DF_DIS_ERISIM_DISLAMA); null = dışlanmadı      // vip (IP:port VIP envanterinde) | vip-port (IP VIP ama bu port envanterde yok) | uye (havuz üyesi) | null
    public List<string>? Etiketler { get; set; }
    public long[]? Seri { get; set; }        // son N günün izinli oturum sayısı (eski → yeni)
    public long[]? EngelSeri { get; set; }
    public bool? Dmz { get; set; }           // Nessus DMZ asset'inde mi (Zafiyet:DmzAsset); null = bilinmiyor (asset tanımsız / okunamadı)
    public string? DomainSinif { get; set; } // DMZ | CORE | TEST (riskli) | null — Sinifla(): EPG > domain > IP aralığı
    public string? DmzKaynak { get; set; }   // sınıfın dayanağı: EPG | domain | IP aralığı
    public string? Epg { get; set; }         // segment EPGName
    public string? DmzNot { get; set; }      // VIP ise üyelerden DMZ'de olanlar vb.
    // KAYNAK ZONU (gece servisi, sql/dis_erisim.sql sonundaki kolonlar): internet zonundan / karşı kurum zonundan (ipsec… = S2S VPN, diğer = özel hat) son izinli oturum
    public DateTime? NetSon { get; set; }
    public DateTime? KkSon { get; set; }
    public string? KkZon { get; set; }
    public DateTime? ZonTarama { get; set; }  // null = zon bilgisi olmayan eski kayıt
    // İÇ FIREWALL ENGELİ (kullanıcı: "ACCESS'te kural var allow, ama CORE FW'ye geçerken hep deny yiyor; core'a geliyor diyemeyiz, core'a gelmeye çalışıyor diyelim —
    // core olduğu için alarm oluyor, risk artıyor"): FwEngelCihaz = son taramada bu servise gelen oturumları engelleyip hiç izin vermeyen firewall(lar) (gece servisi
    // FW_ENGEL_CIHAZ); IcEngel = o cihaz(lar) — yalnız firewall kanıtı varsa (Carbon Black hedefte gelen bağlantı görmediyse) ve son gün engel ≥ izinli oturumun yarısıysa.
    public string? FwEngelCihaz { get; set; }
    public string? IcEngel { get; set; }
    public string? FwCihaz { get; set; }      // izinli oturumların görüldüğü firewall(lar), " | " ile (gece servisi FW_CIHAZ; null = eski kayıt / yalnız CB)
    public string? Erisim { get; set; }       // internet | vpn (S2S VPN) | ozelhat (karşı kurum özel hattı) | vpngw (VPN ağ geçidi: IKE / IPsec) | null (yalnız CB)
    public string? ErisimNot { get; set; }
    // MSY / ÇSY sanal sunucu envanteri (UpdateService.VmIpAsync; kullanıcı: "dış erişim sayfasına MSY ÇSY koy, ekrana, Excel'e, filtre olarak"):
    // IP doğrudan bulunursa o makine; VIP ise (IP'nin kendisi envanterde yoksa) havuz üyelerinin makineleri, VmVip = true
    public string? VmKaynak { get; set; }     // MSY | ÇSY | MSY + ÇSY (yalnız VIP üyelerinde) | null = ikisinde de yok
    public string? VmAd { get; set; }
    public string? VmOs { get; set; }
    public string? VmGuc { get; set; }
    public bool VmVip { get; set; }
}
// Havuz üyesi / VIP satırı (sağ panel): Ip:Port, F5'teki ad, ERT sunucu adı, ERT uygulaması, segment · VLAN, havuz
record DeVipUye(string Ip, string? Port, string? Hostname, string? Sunucu, string? Uygulama, string? Segment, string? Vlan, string? Havuz);
record DeGun(DateTime Tarih, string Ip, int Port, long Izin, int IzinDisIp, long Engel, int EngelDisIp, bool Fw, bool Cb, DateTime? Ilk, DateTime? Son)
{
    public string? Uygulama { get; set; }
    public string? ErtSunucu { get; set; }
    public string? Segment { get; set; }
    public string? Kurum { get; set; }
    public string? Vip { get; set; }
    public bool? Dmz { get; set; }
    public string? DomainSinif { get; set; }
    public string? DmzKaynak { get; set; }
    public string? Dislama { get; set; }
    // MSY / ÇSY sanal sunucu envanteri (UpdateService.VmIpAsync; kullanıcı: "dış erişim sayfasına MSY ÇSY koy, ekrana, Excel'e, filtre olarak"):
    // IP doğrudan bulunursa o makine; VIP ise (IP'nin kendisi envanterde yoksa) havuz üyelerinin makineleri, VmVip = true
    public string? VmKaynak { get; set; }     // MSY | ÇSY | MSY + ÇSY (yalnız VIP üyelerinde) | null = ikisinde de yok
    public string? VmAd { get; set; }
    public string? VmOs { get; set; }
    public string? VmGuc { get; set; }
    public bool VmVip { get; set; }
}
record DeKaynak(string Ip, int Port, string DisIp, DateTime? Ilk, DateTime? Son, long Toplam, int Gun, DateTime? SonTarih) { public string? Zon { get; set; } }
record DeDetay(DateTime Tarih, string DisIp, string Kaynak, long Oturum, DateTime? Ilk, DateTime? Son) { public string? Zon { get; set; } }
record DeListe(DateTime? SonGun, DateTime? IlkGun, List<DateTime> Gunler, int YeniGun, string? EnvHata, string? DmzBilgi, string? DmzHata, List<DeCalisma> Calismalar, List<DeServis> Servisler, List<DeGun> Engel, string? VmHata = null)
{
    // adım süreleri (ms) — yavaşlık tanısı (kullanıcı: "dış erişim çok yavaş, gün geçtikçe yavaşlıyor")
    public List<string>? Sureler { get; init; }
}
record DeCalisma(int Id, DateTime Baslangic, DateTime? Bitis, DateTime AralikBas, DateTime AralikBit, string Durum, int? Servis, int? Yeni, int? Detay, int? Kesik,
    string? Mesaj, string? Makine);

sealed partial class DisErisimService(IConfiguration cfg, EnvanterService envanter, NessusService nessus, IslevService islev, ILogger<DisErisimService> log, IServiceProvider sp)
{
    // Nessus DMZ asset'i (Zafiyet sayfasıyla aynı: Zafiyet:DmzAsset, isteğe bağlı Zafiyet:DmzRepolar) — 1 saat bellekte
    (DateTime Zaman, NessusService.NessusAssetIp? A, string? Hata)? _dmz;
    readonly SemaphoreSlim _dmzKilit = new(1, 1);
    List<string> DmzRepolar => cfg.GetSection("Zafiyet:DmzRepolar").GetChildren().Select(c => c.Value?.Trim()).OfType<string>().Where(v => v != "").ToList();
    async Task<(NessusService.NessusAssetIp? A, string? Hata)> DmzAsync(CancellationToken ct)
    {
        string? tanim = cfg["Zafiyet:DmzAsset"];
        if (string.IsNullOrWhiteSpace(tanim)) return (null, "Zafiyet:DmzAsset tanımlı değil — DMZ işareti gösterilemiyor.");
        if (!nessus.Acik) return (null, "Nessus tanımlı değil (Nessus:BaseUrl) — DMZ işareti gösterilemiyor.");
        await _dmzKilit.WaitAsync(ct);
        try
        {
            // hata (Nessus geçici erişilemedi) yalnız 5 dk tutulur, başarılı sonuç DmzOnbellekDakika
            if (_dmz is { } c && DateTime.Now - c.Zaman < TimeSpan.FromMinutes(c.A == null ? 5 : D.GetValue("DmzOnbellekDakika", 60.0))) return (c.A, c.Hata);
            NessusService.NessusAssetIp? a = null; string? hata = null;
            try
            {
                var (asset, h) = await nessus.AssetBulAsync(tanim, ct);
                if (asset == null) hata = h ?? "DMZ asset'i bulunamadı.";
                else a = await nessus.AssetIpleriAsync(asset, ct);
            }
            catch (Exception ex) when (ex is not OperationCanceledException) { hata = "DMZ asset'i okunamadı: " + ex.Message; }
            _dmz = (DateTime.Now, a, hata);
            return (a, hata);
        }
        finally { _dmzKilit.Release(); }
    }

    // Kripto envanteri (Kripto.cs) için: Nessus DMZ asset'inde mi (asset tanımsız / okunamadıysa null + neden) ve internetten erişilen IP:port'lar (DF_DIS_ERISIM)
    internal async Task<(Func<string, bool>? Icerir, string? Hata)> DmzIcerirAsync(CancellationToken ct)
    {
        var (a, h) = await DmzAsync(ct);
        if (a == null) return (null, h);
        var repo = DmzRepolar;
        return (ip => a.Icerir(ip, null, repo), null);
    }
    internal async Task<HashSet<string>> DisErisilenlerAsync(CancellationToken ct) =>
        (await OkuAsync($"SELECT IP, PORT FROM {TAna}", r => $"{Convert.ToString(r.GetValue(0))}:{Convert.ToInt32(r.GetValue(1))}", ct)).ToHashSet();

    // Dış firewall izin veriyor ama iç firewall (ör. CORE) bu servise gelenleri engelliyor → hedefe ulaşmıyor olabilir. Carbon Black hedefte gelen bağlantı gördüyse ulaşmıştır.
    internal static string? IcEngelHesapla(DeServis x) =>
        x.FwEngelCihaz is { Length: > 0 } c && x.Kaynak == "FW" && (x.SonEngel ?? 0) > 0 && (x.SonEngel ?? 0) * 2 >= (x.SonOturum ?? 0) ? c : null;
    // Yalnız Carbon Black'te görülen servis = doğrulanmamış (firewall'da dışarıdan izinli oturum yok)
    internal static bool YalnizCb(DeServis x) => x.Kaynak == "CB";
    // Karşı kurum (S2S VPN / özel hat) ya da VPN ağ geçidi: internet erişimi sayılmaz → alarm bandına ve AI risk taramasına girmez
    internal static bool KarsiKurum(DeServis x) => x.Erisim is "vpn" or "ozelhat" or "vpngw";
    internal static string ErisimMetin(DeServis x) => x.Erisim switch
    {
        "internet" => "internet", "vpn" => "karşı kurum · S2S VPN", "ozelhat" => "karşı kurum · özel hat", "vpngw" => "VPN ağ geçidi (IKE / IPsec)", _ => "doğrulanmamış (yalnız Carbon Black)"
    } + (x.KkZon is { Length: > 0 } z && x.Erisim != "internet" ? $" ({z})" : "") + (x.ErisimNot is { } n ? $" — {n}" : "");
    // Erişim türü: zon kolonları (kaynak zonu) + port / App-ID (VPN ağ geçidi). Zon bilgisi olmayan eski kayıt internet sayılır (eski davranış).
    internal static void ErisimHesapla(DeServis x)
    {
        static string N(string? z) => Regex.Replace(z ?? "", @"[\s_\-]", "").ToLowerInvariant();
        if (x.Kaynak == "CB") { x.Erisim = null; return; }
        bool gw = x.Port is 500 or 4500 || Regex.IsMatch(x.FwUygulama ?? "", @"\b(ike|ipsec[\w-]*)\b", RegexOptions.IgnoreCase);
        if (x.ZonTarama == null) { x.Erisim = gw ? "vpngw" : "internet"; x.ErisimNot = "zon bilgisi yok (eski kayıt)"; return; }
        if (x.NetSon != null)
        {
            x.Erisim = gw ? "vpngw" : "internet";
            if (x.KkSon != null) x.ErisimNot = $"ayrıca karşı kurum zonundan da erişiliyor ({x.KkZon})";
            return;
        }
        if (x.KkSon != null) { x.Erisim = (x.KkZon ?? "").Split('|').Any(z => N(z).Contains("ipsec")) ? "vpn" : "ozelhat"; return; }
        x.Erisim = gw ? "vpngw" : "internet";
    }

    IConfigurationSection D => cfg.GetSection("DisErisim");
    string Tablo(string ad, string v)
    {
        string t = D[$"Tablolar:{ad}"] is { Length: > 0 } x ? x : v;
        return Regex.IsMatch(t, @"^[A-Za-z0-9_.\[\]]+$") ? t : throw new InvalidOperationException($"Geçersiz tablo adı: {t}");
    }
    string TAna => Tablo("Ana", "dbo.DF_DIS_ERISIM");
    string TGun => Tablo("Gun", "dbo.DF_DIS_ERISIM_GUN");
    string TDetay => Tablo("Detay", "dbo.DF_DIS_ERISIM_DETAY");
    string TKaynak => Tablo("Kaynak", "dbo.DF_DIS_ERISIM_KAYNAK");
    string TCalisma => Tablo("Calisma", "dbo.DF_DIS_ERISIM_CALISMA");
    string Baglanti => D["Baglanti"] is { Length: > 0 } b ? b
        : cfg.GetConnectionString("Envanter") ?? throw new InvalidOperationException("ConnectionStrings:Envanter tanımlı değil.");

    async Task<List<T>> OkuAsync<T>(string sql, Func<SqlDataReader, T> f, CancellationToken ct, params (string, object)[] p)
    {
        await using var c = new SqlConnection(Baglanti);
        await c.OpenAsync(ct);
        await using var cmd = new SqlCommand(sql, c) { CommandTimeout = 120 };
        foreach (var (a, v) in p) cmd.Parameters.AddWithValue(a, v);
        var l = new List<T>();
        try
        {
            await using var r = await cmd.ExecuteReaderAsync(ct);
            while (await r.ReadAsync(ct)) l.Add(f(r));
        }
        catch (SqlException ex) when (ex.Number == 208)
        { throw new InvalidOperationException("DF_DIS_ERISIM tabloları yok — sql/dis_erisim.sql betiğini doku DB'de çalıştırın ve DisErisimServisi'ni kurun."); }
        return l;
    }
    static DateTime? Dt(SqlDataReader r, int i) => r.IsDBNull(i) ? null : r.GetDateTime(i);
    static string? St(SqlDataReader r, int i) => r.IsDBNull(i) ? null : Convert.ToString(r.GetValue(i));
    static long? Ln(SqlDataReader r, int i) => r.IsDBNull(i) ? null : Convert.ToInt64(r.GetValue(i));
    static int? In(SqlDataReader r, int i) => r.IsDBNull(i) ? null : Convert.ToInt32(r.GetValue(i));

    public Task<List<DeCalisma>> CalismalarAsync(int n, CancellationToken ct) => OkuAsync($"""
        SELECT TOP (@n) ID, BASLANGIC, BITIS, ARALIK_BAS, ARALIK_BIT, DURUM, SERVIS, YENI_SERVIS, DETAY_SATIR, KAYNAK_KESIK, MESAJ, MAKINE
        FROM {TCalisma} ORDER BY ID DESC
        """, r => new DeCalisma(r.GetInt32(0), r.GetDateTime(1), Dt(r, 2), r.GetDateTime(3), r.GetDateTime(4), r.GetString(5), In(r, 6), In(r, 7), In(r, 8), In(r, 9),
        St(r, 10), St(r, 11)), ct, ("@n", n));

    // Özet + servis listesi (envanterle zenginleştirilmiş) + son seriGun günün günlük sayıları
    public async Task<DeListe> ListeAsync(int seriGun, CancellationToken ct)
    {
        var sw = System.Diagnostics.Stopwatch.StartNew(); long onceki = 0;
        var sureler = new List<string>();
        void Sure(string ad) { long t = sw.ElapsedMilliseconds; sureler.Add($"{ad} {t - onceki} ms"); onceki = t; }
        var calismalar = await CalismalarAsync(30, ct);
        var servis = await OkuAsync($"""
            SELECT IP, PORT, ILK_GORULME, SON_GORULME, FW_ILK, FW_SON, CB_ILK, CB_SON, TOPLAM_OTURUM, GUN_SAYISI, SON_OTURUM, SON_DIS_IP, SON_ENGEL, SON_ENGEL_DIS_IP,
                   DIS_HEDEF, KURAL, FW_UYGULAMA, EXE, SUNUCU, KAYNAK, SON_TARAMA FROM {TAna}
            """, r => new DeServis(r.GetString(0), r.GetInt32(1), Dt(r, 2), Dt(r, 3), Dt(r, 4), Dt(r, 5), Dt(r, 6), Dt(r, 7), r.GetInt64(8), r.GetInt32(9),
            Ln(r, 10), In(r, 11), Ln(r, 12), In(r, 13), St(r, 14), St(r, 15), St(r, 16), St(r, 17), St(r, 18), St(r, 19), Dt(r, 20)), ct);
        // zon kolonları ayrı okunur: kolonlar yoksa (sql/dis_erisim.sql yeniden çalıştırılmadı) rapor eskisi gibi çalışır
        try
        {
            var zon = (await OkuAsync($"SELECT IP, PORT, NET_SON, KK_SON, KK_ZON, ZON_TARAMA FROM {TAna}",
                r => (r.GetString(0), r.GetInt32(1), Dt(r, 2), Dt(r, 3), St(r, 4), Dt(r, 5)), ct)).ToDictionary(z => (z.Item1, z.Item2));
            foreach (var x in servis)
                if (zon.TryGetValue((x.Ip, x.Port), out var z)) (x.NetSon, x.KkSon, x.KkZon, x.ZonTarama) = (z.Item3, z.Item4, z.Item5, z.Item6);
        }
        catch (SqlException ex) when (ex.Number == 207) { }
        // firewall cihazı da ayrı okunur (FW_CIHAZ kolonu yoksa sessiz)
        try
        {
            var fw = (await OkuAsync($"SELECT IP, PORT, FW_CIHAZ FROM {TAna} WHERE FW_CIHAZ IS NOT NULL", r => (r.GetString(0), r.GetInt32(1), St(r, 2)), ct))
                .ToDictionary(z => (z.Item1, z.Item2), z => z.Item3);
            foreach (var x in servis) if (fw.TryGetValue((x.Ip, x.Port), out var f)) x.FwCihaz = f;
        }
        catch (SqlException ex) when (ex.Number == 207) { }
        try
        {
            var fe = (await OkuAsync($"SELECT IP, PORT, FW_ENGEL_CIHAZ FROM {TAna} WHERE FW_ENGEL_CIHAZ IS NOT NULL", r => (r.GetString(0), r.GetInt32(1), St(r, 2)), ct))
                .ToDictionary(z => (z.Item1, z.Item2), z => z.Item3);
            foreach (var x in servis) if (fe.TryGetValue((x.Ip, x.Port), out var f)) { x.FwEngelCihaz = f; x.IcEngel = IcEngelHesapla(x); }
        }
        catch (SqlException ex) when (ex.Number == 207) { }
        Sure($"servis tablosu ({servis.Count:N0} satır)");
        foreach (var x in servis) ErisimHesapla(x);
        var sonGun = calismalar.Where(c => c.Durum == "tamam").Select(c => (DateTime?)c.AralikBas).Max();
        var ilkGun = await OkuAsync($"SELECT MIN(ARALIK_BAS) FROM {TCalisma} WHERE DURUM = 'tamam'", r => Dt(r, 0), ct);
        var gunler = new List<DateTime>();
        if (sonGun is { } sg) for (int i = seriGun - 1; i >= 0; i--) gunler.Add(sg.Date.AddDays(-i));
        var seri = new Dictionary<(string, int), (long[] Izin, long[] Engel)>();
        if (gunler.Count > 0)
        {
            var g = await OkuAsync($"SELECT TARIH, IP, PORT, IZIN_OTURUM, ENGEL_OTURUM FROM {TGun} WHERE TARIH >= @t",
                r => (r.GetDateTime(0), r.GetString(1), r.GetInt32(2), r.GetInt64(3), r.GetInt64(4)), ct, ("@t", gunler[0]));
            foreach (var (t, ip, port, iz, en) in g)
            {
                int i = gunler.IndexOf(t.Date);
                if (i < 0) continue;
                if (!seri.TryGetValue((ip, port), out var s)) seri[(ip, port)] = s = (new long[gunler.Count], new long[gunler.Count]);
                s.Izin[i] += iz; s.Engel[i] += en;
            }
        }
        Sure($"günlük seri ({seri.Count:N0} servis × {gunler.Count} gün)");
        // yalnız engellenen (son günde izinli erişimi olmayan, engellenen denemesi olan) servisler
        List<DeGun> engel = sonGun == null ? [] : await OkuAsync($"""
            SELECT TOP (@n) TARIH, IP, PORT, IZIN_OTURUM, IZIN_DIS_IP, ENGEL_OTURUM, ENGEL_DIS_IP, FW, CB, ILK, SON FROM {TGun}
            WHERE TARIH = @t AND IZIN_OTURUM = 0 AND ENGEL_OTURUM > 0 ORDER BY ENGEL_OTURUM DESC
            """, Gun, ct, ("@t", sonGun.Value.Date), ("@n", D.GetValue("RaporMaxEngel", 2000)));
        Sure($"engellenenler ({engel.Count:N0})");
        EnvanterSnapshot? env = null;
        string? envHata = null;
        try { env = await envanter.GetAsync(false, ct); } catch (Exception ex) when (ex is not OperationCanceledException) { envHata = ex.Message; }
        Sure("envanter");
        foreach (var x in servis)
        {
            if (env != null) Zengin(env, x.Ip, x.Port, a => x.Uygulama = a, s => x.ErtSunucu = s, (sg2, k, v) => { x.Segment = sg2; x.Kurum = k; x.Vlan = v; },
                (v, u, t, d) => { x.Vip = v; x.VipUyeler = u; x.VipTur = t; x.VipUyeDetay = d; }, e => x.Etiketler = e);
            if (seri.TryGetValue((x.Ip, x.Port), out var s)) { x.Seri = s.Izin; x.EngelSeri = s.Engel; }
            x.Epg = env?.FindSegment(x.Ip)?.EpgName;
            (x.DomainSinif, x.DmzKaynak) = Sinifla(x.Ip, x.Epg, x.Kurum);
        }
        foreach (var x in engel)
        {
            if (env != null) Zengin(env, x.Ip, x.Port, a => x.Uygulama = a, s => x.ErtSunucu = s, (sg2, k, _) => { x.Segment = sg2; x.Kurum = k; }, (v, _, _, _) => x.Vip = v, _ => { });
            (x.DomainSinif, x.DmzKaynak) = Sinifla(x.Ip, env?.FindSegment(x.Ip)?.EpgName, x.Kurum);
        }
        Sure("envanter zenginleştirme");
        // MSY / ÇSY: UpdateService DisErisimService'e bağımlı (internete açıklık), bu yüzden kurucuya değil çağrı anında alınır
        string? vmHata = null;
        try
        {
            var vm = await sp.GetRequiredService<UpdateService>().VmIpAsync(ct);
            foreach (var x in servis)
                (x.VmKaynak, x.VmAd, x.VmOs, x.VmGuc, x.VmVip) = VmBul(vm, x.Ip, (x.VipTur ?? "").StartsWith("vip") ? x.VipUyeDetay?.Select(u => u.Ip) : null);
            foreach (var x in engel) (x.VmKaynak, x.VmAd, x.VmOs, x.VmGuc, x.VmVip) = VmBul(vm, x.Ip, null);
        }
        catch (Exception ex) when (ex is not OperationCanceledException) { vmHata = ex.Message; log.LogWarning(ex, "Dış erişim: MSY / ÇSY okunamadı"); }
        Sure("MSY / ÇSY");
        var disl = await DislamalarSessizAsync(ct);
        foreach (var x in servis) x.Dislama = DislamaNedeni(disl, x.Ip, x.Segment);
        foreach (var x in engel) x.Dislama = DislamaNedeni(disl, x.Ip, x.Segment);
        Sure("dışlamalar");
        var (dmzA, dmzHata) = await DmzAsync(ct);
        if (dmzA != null)
        {
            var repo = DmzRepolar;
            bool Ic(string ip) => dmzA.Icerir(ip, null, repo);
            foreach (var x in servis)
            {
                x.Dmz = Ic(x.Ip);
                // VIP ise havuz üyeleri de bakılır (üye DMZ'deyse not düşülür); IP DMZ'de değilse yine "DMZ dışı" sayılır
                var uyeDmz = x.VipUyeler?.Select(u => u.Split(':')[0]).Where(Ic).Distinct().ToList();
                if (x.Dmz == false && uyeDmz is { Count: > 0 }) x.DmzNot = $"VIP üyelerinden {uyeDmz.Count} tanesi DMZ'de ({string.Join(", ", uyeDmz.Take(3))})";
            }
            foreach (var x in engel) x.Dmz = Ic(x.Ip);
        }
        string? dmzBilgi = dmzA == null ? null : $"{dmzA.Asset.Ad} · {dmzA.Araliklar.Count:N0} aralık";
        Sure("Nessus DMZ");
        int yeniGun = D.GetValue("YeniGun", 7);
        if (sw.ElapsedMilliseconds > 3000) log.LogInformation("Dış erişim listesi {T} ms: {S}", sw.ElapsedMilliseconds, string.Join(" · ", sureler));
        return new DeListe(sonGun, ilkGun.FirstOrDefault(), gunler, yeniGun, envHata, dmzBilgi, dmzHata, calismalar,
            servis.OrderByDescending(x => x.Son).ThenByDescending(x => x.SonOturum).ToList(), engel, vmHata) { Sureler = sureler };
    }

    // Kullanıcı: "risk değerlendirmesi domain bazlı olmalı: host / acc geçen domainler DMZ'dir (Nessus başka repolarda takip ediliyor olabilir);
    // core ve test olanlara dışarıdan erişim varsa risklidir". DisErisim:DmzDomainIfadeleri (host, acc), DisErisim:RiskliDomainIfadeleri (core, test).
    string[] Ifadeler(string ad, string[] v) { var l = D.GetSection(ad).GetChildren().Select(c => c.Value?.Trim().ToLowerInvariant()).OfType<string>().Where(x => x != "").ToArray(); return l.Length > 0 ? l : v; }
    // Sonra (kullanıcı): "EPGName'de BANK_DMZ_TEST_34 gibi olanlar da DMZ'de; 172.16 ve 172.22 ile başlayan IP'ler DMZ'de olmalı ama EPGName daha net gösterge".
    // Sıra: (1) EPG adında DisErisim:DmzEpgIfadeleri (dmz) → DMZ (adında TEST geçse de); (2) domain'de DmzDomainIfadeleri (host, acc) → DMZ;
    // (3) domain'de RiskliDomainIfadeleri (core, test) → CORE / TEST; (4) IP DisErisim:DmzIpOnekleri (172.16., 172.22.) ile başlıyorsa → DMZ (en zayıf gösterge,
    // core / test domainini ezmez).
    internal (string? Sinif, string? Kaynak) Sinifla(string ip, string? epg, string? domain)
    {
        string e = (epg ?? "").ToLowerInvariant(), d = (domain ?? "").ToLowerInvariant();
        if (e != "" && Ifadeler("DmzEpgIfadeleri", ["dmz"]).Any(e.Contains)) return ("DMZ", "EPG");
        if (d != "" && Ifadeler("DmzDomainIfadeleri", ["host", "acc"]).Any(d.Contains)) return ("DMZ", "domain");
        if (d != "" && Ifadeler("RiskliDomainIfadeleri", ["core", "test"]).FirstOrDefault(d.Contains) is { } r) return (r.ToUpperInvariant(), "domain");
        if (Ifadeler("DmzIpOnekleri", ["172.16.", "172.22."]).Any(ip.StartsWith)) return ("DMZ", "IP aralığı");
        return (null, null);
    }
    internal static string SinifMetin(string? sinif, string? kaynak) => sinif == "DMZ" ? kaynak switch
    {
        "EPG" => "DMZ (EPG adında DMZ geçiyor — en net gösterge)", "domain" => "DMZ (domain'inde host / acc)", _ => "DMZ (IP aralığı 172.16 / 172.22 — zayıf gösterge)"
    } : sinif is { } s ? $"{s} domaini — iç ağ; internetten erişim CİDDİ RİSKTİR" : "belirsiz (EPG / domain / IP aralığından DMZ ya da core / test çıkmadı)";
    // core / test domaini riskli — iç firewall engelliyorsa (IcEngel) internetten ulaşmıyor, core riski sayılmaz
    internal bool RiskliDomain(DeServis x) => x.DomainSinif is { } s && s != "DMZ" && x.IcEngel == null;

    DeGun Gun(SqlDataReader r) => new(r.GetDateTime(0), r.GetString(1), r.GetInt32(2), r.GetInt64(3), r.GetInt32(4), r.GetInt64(5), r.GetInt32(6), r.GetBoolean(7),
        r.GetBoolean(8), Dt(r, 9), Dt(r, 10));

    // ERT uygulaması (IP + port, yoksa IP'nin uygulamaları "(IP)"), sunucu adı, segment / kurum / VLAN, VIP (havuz ya da üyelik), etiketler
    static void Zengin(EnvanterSnapshot env, string ip, int port, Action<string?> uyg, Action<string?> sunucu, Action<string?, string?, string?> seg,
        Action<string?, List<string>?, string?, List<DeVipUye>?> vip, Action<List<string>?> etiket)
    {
        string p = port.ToString();
        var apps = env.AppsOnIp(ip);
        var portAd = apps.Where(h => h.Port == p).Select(h => h.AppName).OfType<string>().Distinct().ToList();
        // VIP UYGULAMASI (kullanıcı: "VIP'lerde uygulama ilişkisi var, onları getirmiyoruz, yalnız sunuculara geliyor"): eskiden AppsOnIp (ERT IPADDRESS) içinde VIP_IP aranıyordu —
        // VIP adresi IPADDRESS'te olmadığından hep boştu. Sıra: IP + port > ERT VIP_IP + VIP_PORT > havuz üyelerinin (üye IP + üye port) ERT uygulaması > IP'nin uygulamaları > ERT VIP_IP (her port)
        var mt = env.Match(ip, p);
        var vipAd = mt.Kind == "vip" ? mt.Apps.Select(h => h.AppName).OfType<string>().Where(a => a.Length > 0 && !env.IsSystemApp(a)).Distinct().ToList() : [];
        var ipAd = env.AppNamesOnIp(ip);
        var uyeler = env.VipMembers(ip, p);
        var uyeAd = vipAd.Count > 0 || portAd.Count > 0 ? [] : uyeler.Select(u => env.Match(u.Ip, u.Port) is { Kind: "ip-port" or "vip" } um ? um.Apps.Select(h => h.AppName).FirstOrDefault(a => !string.IsNullOrEmpty(a) && !env.IsSystemApp(a)) : null)
            .OfType<string>().Distinct().ToList();
        var vipIpAd = mt.Kind == "vip-ip" ? mt.Apps.Select(h => h.AppName).OfType<string>().Where(a => a.Length > 0).Distinct().ToList() : [];
        uyg(portAd.Count > 0 ? string.Join(" | ", portAd) : vipAd.Count > 0 ? string.Join(" | ", vipAd) + " (VIP)"
            : uyeAd.Count > 0 ? string.Join(" | ", uyeAd.Take(4)) + " (havuz üyelerinden)"
            : ipAd.Count > 0 ? string.Join(" | ", ipAd.Take(4)) + " (IP)" : vipIpAd.Count > 0 ? string.Join(" | ", vipIpAd.Take(4)) + " (VIP, başka port)" : null);
        sunucu(apps.Select(h => h.UnixName).FirstOrDefault(x => !string.IsNullOrWhiteSpace(x)));
        var s = env.FindSegment(ip);
        seg(s?.Label, s?.Domain, s?.Vlan);
        // Kullanıcı: "bir IP VIP mi değil mi, VIP envanterinde var zaten — VIP olanları belirtelim". VipMembers port envanterde yoksa IP'nin TÜM üyelerine düşer:
        // o durumda "vip-port" (IP bir VIP, ama bu port envanterde tanımlı değil).
        if (uyeler.Count > 0)
        {
            var havuz = uyeler.Select(u => u.Pool).FirstOrDefault(x => !string.IsNullOrEmpty(x))?.Replace("/Common/", "");
            bool tamPort = uyeler.Any(u => u.LbPort == p);
            string portNot = tamPort ? "" : $" (bu port envanterde yok; envanterdeki portlar: {string.Join(", ", env.VipMembers(ip).Select(u => u.LbPort).OfType<string>().Distinct().Take(6))})";
            vip($"VIP{(havuz != null ? " · havuz " + havuz : "")}{portNot}", uyeler.Select(u =>
            {
                var a = env.AppsOnIp(u.Ip).Where(h => h.Port == u.Port).Select(h => h.AppName).OfType<string>().FirstOrDefault();
                return $"{u.Ip}:{u.Port}{(u.Hostname is { Length: > 0 } hn ? " " + hn : "")}{(a != null ? " · " + a : "")}";
            }).Distinct().Take(30).ToList(), tamPort ? "vip" : "vip-port",
                uyeler.GroupBy(u => (u.Ip, u.Port)).Select(g => g.First()).Take(200).Select(u => UyeSatiri(env, u.Ip, u.Port, u.Hostname, u.Pool)).ToList());
        }
        else
        {
            var uye = env.MemberOf(ip).Where(m => m.Port == p).ToList();
            if (uye.Count > 0) vip("havuz üyesi · " + string.Join(", ", uye.Select(m => $"{m.LbIp}:{m.LbPort}{(m.Pool is { Length: > 0 } pl ? " (" + pl.Replace("/Common/", "") + ")" : "")}").Distinct().Take(4)), null, "uye",
                uye.GroupBy(m => (m.LbIp, m.LbPort)).Select(g => g.First()).Select(m => UyeSatiri(env, m.LbIp, m.LbPort, null, m.Pool)).ToList());   // VIP satırı: Hostname üyenin adı, VIP'in değil
        }
        var e = env.TagsOf(ip);
        etiket(e.Count > 0 ? e : null);
    }
    static DeVipUye UyeSatiri(EnvanterSnapshot env, string ip, string? port, string? host, string? havuz)
    {
        // ERT: IP + port, yoksa (VIP adresinde) VIP_IP + VIP_PORT, yoksa IP'nin ilk uygulaması
        var apps = env.AppsOnIp(ip);
        var m = env.Match(ip, port);
        string? uyg = m.Kind is "ip-port" or "vip" ? m.Apps.Select(h => h.AppName).OfType<string>().FirstOrDefault() : null;
        uyg ??= env.AppNamesOnIp(ip).FirstOrDefault();
        var seg = env.FindSegment(ip);
        return new DeVipUye(ip, port, host, apps.Select(h => h.UnixName).FirstOrDefault(x => !string.IsNullOrWhiteSpace(x)), uyg, seg?.Label, seg?.Vlan, havuz?.Replace("/Common/", ""));
    }

    // Bir servisin dış kaynakları (kümülatif) + günlük eğilim + istenirse bir günün ayrıntısı
    public async Task<object> ServisAsync(string ip, int port, DateTime? gun, CancellationToken ct)
    {
        int max = D.GetValue("RaporMaxKaynak", 5000);
        var kaynak = await OkuAsync($"""
            SELECT TOP (@n) IP, PORT, DIS_IP, ILK_GORULME, SON_GORULME, TOPLAM_OTURUM, GUN_SAYISI, SON_TARIH FROM {TKaynak}
            WHERE IP = @ip AND PORT = @p ORDER BY SON_GORULME DESC, TOPLAM_OTURUM DESC
            """, r => new DeKaynak(r.GetString(0), r.GetInt32(1), r.GetString(2), Dt(r, 3), Dt(r, 4), r.GetInt64(5), r.GetInt32(6), Dt(r, 7)), ct,
            ("@n", max), ("@ip", ip), ("@p", port));
        var toplamKaynak = (await OkuAsync($"SELECT COUNT(*) FROM {TKaynak} WHERE IP = @ip AND PORT = @p", r => r.GetInt32(0), ct, ("@ip", ip), ("@p", port)))[0];
        await ZonEkleAsync(kaynak, k => k.DisIp, (k, z) => k.Zon = z, $"SELECT DIS_IP, ZON FROM {TKaynak} WHERE IP = @ip AND PORT = @p AND ZON IS NOT NULL", ct, ("@ip", ip), ("@p", port));
        var gunler = await OkuAsync($"""
            SELECT TARIH, IP, PORT, IZIN_OTURUM, IZIN_DIS_IP, ENGEL_OTURUM, ENGEL_DIS_IP, FW, CB, ILK, SON FROM {TGun}
            WHERE IP = @ip AND PORT = @p AND TARIH >= @t ORDER BY TARIH
            """, Gun, ct, ("@ip", ip), ("@p", port), ("@t", DateTime.Today.AddDays(-D.GetValue("RaporEgilimGun", 90))));
        List<DeDetay>? detay = null;
        if (gun is { } g)
            detay = await OkuAsync($"""
                SELECT TOP (@n) TARIH, DIS_IP, KAYNAK, OTURUM, ILK, SON FROM {TDetay} WHERE IP = @ip AND PORT = @p AND TARIH = @t ORDER BY OTURUM DESC
                """, r => new DeDetay(r.GetDateTime(0), r.GetString(1), r.GetString(2), r.GetInt64(3), Dt(r, 4), Dt(r, 5)), ct,
                ("@n", max), ("@ip", ip), ("@p", port), ("@t", g.Date));
        if (detay != null && gun is { } g2)
            await ZonEkleAsync(detay, d => d.DisIp, (d, z) => d.Zon = z, $"SELECT DIS_IP, ZON FROM {TDetay} WHERE IP = @ip AND PORT = @p AND TARIH = @t AND ZON IS NOT NULL", ct,
                ("@ip", ip), ("@p", port), ("@t", g2.Date));
        return new { ip, port, kaynak, toplamKaynak, kesik = toplamKaynak > kaynak.Count, gunler, detay, gun };
    }

    // dış IP → zon (kolon yoksa sessiz)
    async Task ZonEkleAsync<T>(List<T> l, Func<T, string> ip, Action<T, string> ata, string sql, CancellationToken ct, params (string, object)[] p)
    {
        if (l.Count == 0) return;
        try
        {
            var z = (await OkuAsync(sql, r => (r.GetString(0), r.GetString(1)), ct, p)).GroupBy(x => x.Item1).ToDictionary(g => g.Key, g => g.First().Item2);
            foreach (var x in l) if (z.TryGetValue(ip(x), out var v)) ata(x, v);
        }
        catch (SqlException ex) when (ex.Number == 207) { }
    }

    // Verilen dış IP'lerin (USOM zararlı adres listesi vb.) eriştiği iç servisler; son görülme >= sinir. 500'erli parametre grupları.
    public async Task<List<DeKaynak>> DisIplerAsync(IReadOnlyCollection<string> ipler, DateTime sinir, CancellationToken ct)
    {
        var sonuc = new List<DeKaynak>();
        foreach (var grup in ipler.Distinct().Chunk(500))
        {
            var p = grup.Select((ip, i) => ($"@p{i}", (object)ip)).Append(("@s", sinir)).ToArray();
            sonuc.AddRange(await OkuAsync($"""
                SELECT IP, PORT, DIS_IP, ILK_GORULME, SON_GORULME, TOPLAM_OTURUM, GUN_SAYISI, SON_TARIH FROM {TKaynak}
                WHERE DIS_IP IN ({string.Join(", ", grup.Select((_, i) => $"@p{i}"))}) AND SON_GORULME >= @s
                """, r => new DeKaynak(r.GetString(0), r.GetInt32(1), r.GetString(2), Dt(r, 3), Dt(r, 4), r.GetInt64(5), r.GetInt32(6), Dt(r, 7)), ct, p));
        }
        return sonuc;
    }

    // Dış IP (ya da "a.b.c." öneki) → hangi iç servislere erişmiş
    public async Task<object> DisIpAsync(string q, CancellationToken ct)
    {
        // ÖNEK (kullanıcı: "illa tüm IP istiyor; ilk 3 oktetle de arayabileyim, like olsun"): IPAddress.TryParse "31.10.0"ı geçerli IP (31.10.0.0) sayıyordu → önek araması hiç
        // çalışmıyordu. Artık: tam 4 oktet = tam eşleşme; 1–3 oktet = önek (oktet sınırında: "31.10.0" → "31.10.0.%"; sonda nokta da olur); * joker (31.10.*.5) LIKE'a çevrilir.
        q = q.Trim().TrimEnd('%');
        if (!Regex.IsMatch(q, @"^[0-9.*]{1,15}$") || q.Trim('.', '*').Length == 0) throw new InvalidOperationException("IP ya da IP öneki girin (ör. 31.10.0.1, 31.10.0 ya da 31.10.*.5).");
        var parca = q.TrimEnd('.').Split('.');
        bool onek = q.Contains('*') || q.EndsWith('.') || parca.Length < 4;
        string desen = q.Replace('*', '%');
        if (onek && !q.Contains('*') && !q.EndsWith('.')) desen += ".";
        if (onek && !desen.EndsWith('%')) desen += "%";
        var l = await OkuAsync($"""
            SELECT TOP 5000 IP, PORT, DIS_IP, ILK_GORULME, SON_GORULME, TOPLAM_OTURUM, GUN_SAYISI, SON_TARIH FROM {TKaynak}
            WHERE {(onek ? "DIS_IP LIKE @q" : "DIS_IP = @q")} ORDER BY SON_GORULME DESC
            """, r => new DeKaynak(r.GetString(0), r.GetInt32(1), r.GetString(2), Dt(r, 3), Dt(r, 4), r.GetInt64(5), r.GetInt32(6), Dt(r, 7)), ct,
            ("@q", onek ? desen : q));
        EnvanterSnapshot? env = null;
        try { env = await envanter.GetAsync(false, ct); } catch (Exception ex) when (ex is not OperationCanceledException) { }
        return new
        {
            q, satirlar = l.Select(k =>
            {
                string? uyg = null, sun = null, seg = null;
                if (env != null) Zengin(env, k.Ip, k.Port, a => uyg = a, s => sun = s, (s, _, _) => seg = s, (_, _, _, _) => { }, _ => { });
                return new { k.Ip, k.Port, k.DisIp, k.Ilk, k.Son, k.Toplam, k.Gun, uygulama = uyg, ertSunucu = sun, segment = seg };
            })
        };
    }

    static (string? Kaynak, string? Ad, string? Os, string? Guc, bool Vip) VmBul(Dictionary<string, (string Ad, string Kaynak, string? Os, string? Guc)> vm, string ip, IEnumerable<string>? uyeIp)
    {
        if (vm.TryGetValue(ip, out var v)) return (v.Kaynak, v.Ad, v.Os, v.Guc, false);
        var l = (uyeIp ?? []).Distinct().Where(vm.ContainsKey).Select(i => vm[i]).ToList();
        if (l.Count == 0) return (null, null, null, null, false);
        return (string.Join(" + ", l.Select(x => x.Kaynak).Distinct().OrderBy(x => x == "MSY" ? 0 : 1)), string.Join(", ", l.Select(x => x.Ad).Distinct()),
            string.Join(" | ", l.Select(x => x.Os).OfType<string>().Distinct()) is { Length: > 0 } o ? o : null, null, true);
    }
    static string? VmMetin(string? k, bool vip) => k == null ? "yok" : vip ? k + " (VIP üyesi)" : k;

    // Excel: servisler, yalnız engellenen (son gün), son günün dış kaynakları, çalışmalar
    // GRİDDEKİ GİBİ (kullanıcı: "Excel filtrelediğim şekilde insin, gridde ne varsa o gelsin; hazır filtreyse sayfa adı o olsun"): istek varsa yalnız sayfanın gönderdiği
    // servisler (IP:PORT, griddeki sırayla) tek sayfada, adı istekteki (kart adı / "Süzülmüş liste"); servis sekmesinde yanına bu servislerin son gün dış kaynakları.
    // İstek yoksa (GET) eski tam Excel: tüm servisler, yalnız engellenen, son günün dış kaynakları, çalışmalar.
    public async Task<byte[]> ExcelAsync(CancellationToken ct, DeExcelIstek? f = null)
    {
        var l = await ListeAsync(14, ct);
        var (servis, engel, cal, sonGun, yeniGun) = (l.Servisler, l.Engel, l.Calismalar, l.SonGun, l.YeniGun);
        Dictionary<string, int>? sira = f?.Anahtarlar is { } an ? an.Select((k, i) => (k, i)).GroupBy(x => x.k).ToDictionary(g => g.Key, g => g.First().i) : null;
        if (sira != null)
        {
            servis = servis.Where(x => sira.ContainsKey($"{x.Ip}:{x.Port}")).OrderBy(x => sira[$"{x.Ip}:{x.Port}"]).ToList();
            engel = engel.Where(x => sira.ContainsKey($"{x.Ip}:{x.Port}")).OrderBy(x => sira[$"{x.Ip}:{x.Port}"]).ToList();
        }
        static object? T(DateTime? d) => d?.ToString("dd.MM.yyyy HH:mm:ss");
        static string DmzMetin(bool? d) => d switch { true => "DMZ'de", false => "DMZ DIŞI", _ => "bilinmiyor" };
        var s1 = new List<object?[]> { new object?[] { "IP", "PORT", "NESSUS DMZ", "DMZ NOTU", "ERT UYGULAMA", "ERT SUNUCU", "MSY / ÇSY", "VM ADI", "VM İŞLETİM SİSTEMİ", "VM GÜÇ", "SEGMENT", "DOMAIN", "DMZ SINIFI", "DMZ DAYANAĞI", "EPG", "VLAN", "VIP", "VIP ÜYELERİ", "ETİKETLER",
            "İLK GÖRÜLME", "SON GÖRÜLME", "YENİ", "SON GÜN OTURUM", "SON GÜN DIŞ IP", "SON GÜN ENGELLENEN", "TOPLAM OTURUM", "GÖRÜLDÜĞÜ GÜN", "KAYNAK", "DOĞRULAMA", "ERİŞİM TÜRÜ", "KARŞI KURUM ZONU", "FIREWALL (CİHAZ)", "İÇ FIREWALL ENGELİ (ULAŞMIYOR OLABİLİR)",
            "FIREWALL İLK", "FIREWALL SON", "CARBON BLACK İLK", "CARBON BLACK SON", "PUBLIC HEDEF (NAT ÖNCESİ)", "FIREWALL KURALI", "APP-ID", "EXE (CARBON BLACK)", "SUNUCU (CARBON BLACK)", "EXE YORUMU (AI)" } };
        s1.AddRange(servis.Select(x => new object?[] { x.Ip, x.Port, DmzMetin(x.Dmz), x.DmzNot, x.Uygulama, x.ErtSunucu, VmMetin(x.VmKaynak, x.VmVip), x.VmAd, x.VmOs, x.VmGuc, x.Segment, x.Kurum, x.DomainSinif, x.DmzKaynak, x.Epg, x.Vlan, x.Vip, x.VipUyeler == null ? null : string.Join(" | ", x.VipUyeler),
            x.Etiketler == null ? null : string.Join(", ", x.Etiketler), T(x.Ilk), T(x.Son),
            x.Ilk != null && sonGun != null && x.Ilk.Value.Date > sonGun.Value.Date.AddDays(-yeniGun) ? "evet" : "", x.SonOturum, x.SonDisIp, x.SonEngel, x.Toplam, x.Gun, x.Kaynak, YalnizCb(x) ? "doğrulanmamış (yalnız Carbon Black)" : "firewall kanıtlı", ErisimMetin(x), x.KkZon, x.FwCihaz,
            x.IcEngel is { } ie ? $"{ie} engelliyor — dış firewall izin veriyor, hedefe ulaşmıyor olabilir" : null,
            T(x.FwIlk), T(x.FwSon), T(x.CbIlk), T(x.CbSon), x.DisHedef, x.Kural, x.FwUygulama, x.Exe, x.Sunucu, ExeAiMetin(x.Exe) }));
        var s2 = new List<object?[]> { new object?[] { "TARİH", "IP", "PORT", "NESSUS DMZ", "ERT UYGULAMA", "ERT SUNUCU", "MSY / ÇSY", "VM ADI", "VM İŞLETİM SİSTEMİ", "VM GÜÇ", "SEGMENT", "DOMAIN", "VIP", "ENGELLENEN OTURUM", "ENGELLENEN DIŞ IP" } };
        s2.AddRange(engel.Select(x => new object?[] { x.Tarih.ToString("dd.MM.yyyy"), x.Ip, x.Port, DmzMetin(x.Dmz), x.Uygulama, x.ErtSunucu, VmMetin(x.VmKaynak, x.VmVip), x.VmAd, x.VmOs, x.VmGuc, x.Segment, x.Kurum, x.Vip, x.Engel, x.EngelDisIp }));
        var s3 = new List<object?[]> { new object?[] { "TARİH", "IP", "PORT", "DIŞ IP", "KAYNAK", "OTURUM", "İLK", "SON" } };
        if (sonGun != null)
            s3.AddRange((await OkuAsync($"""
                SELECT TOP (@n) TARIH, IP, PORT, DIS_IP, KAYNAK, OTURUM, ILK, SON FROM {TDetay} WHERE TARIH = @t ORDER BY IP, PORT, OTURUM DESC
                """, r => new object?[] { r.GetDateTime(0).ToString("dd.MM.yyyy"), r.GetString(1), r.GetInt32(2), r.GetString(3), r.GetString(4), r.GetInt64(5), T(Dt(r, 6)), T(Dt(r, 7)) },
                ct, ("@n", D.GetValue("ExcelMaxDetay", 500000)), ("@t", sonGun.Value.Date))));
        var s4 = new List<object?[]> { new object?[] { "ID", "BAŞLANGIÇ", "BİTİŞ", "TARANAN GÜN", "DURUM", "SERVİS", "YENİ", "KAYNAK SATIRI", "KAYNAK SINIRINA TAKILAN", "MAKİNE", "MESAJ" } };
        s4.AddRange(cal.Select(c => new object?[] { c.Id, T(c.Baslangic), T(c.Bitis), c.AralikBas.ToString("dd.MM.yyyy"), c.Durum, c.Servis, c.Yeni, c.Detay, c.Kesik, c.Makine, c.Mesaj }));
        if (sira == null) return Xlsx.Yaz([("İnternetten erişilen", s1), ("Yalnız engellenen", s2), ($"Dış kaynaklar {sonGun:dd.MM}", s3), ("Çalışmalar", s4)]);
        // sayfa adı: Excel en çok 31 karakter, : \ / ? * [ ] yasak
        string ad = Regex.Replace(f!.Ad ?? "", @"[:\\/?*\[\]]", " ").Trim();
        if (ad.Length == 0) ad = f.Sekme == "engel" ? "Yalnız engellenen" : "Süzülmüş liste";
        if (ad.Length > 31) ad = ad[..31].TrimEnd();
        if (f.Sekme == "engel") return Xlsx.Yaz([(ad, s2)]);
        var s3s = s3.Take(1).Concat(s3.Skip(1).Where(r => sira.ContainsKey($"{r[1]}:{r[2]}"))).ToList();
        return Xlsx.Yaz([(ad, s1), ($"Dış kaynaklar {sonGun:dd.MM}", s3s)]);
    }
}

record DeExcelIstek(List<string>? Anahtarlar, string? Ad, string? Sekme);
