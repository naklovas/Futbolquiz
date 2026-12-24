using Microsoft.Data.SqlClient;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.RegularExpressions;

// ---------------------------------------------------------------------------
// Güvenlik ilanları · USOM ZARARLI ADRES LİSTESİ (kullanıcı: "USOM'dan da veri getirelim, swagger'ı var"; "tüm veritabanını almak ne kadar mantıklı, bugünden başlayarak alalım").
// Kaynak: T.C. Siber Güvenlik Başkanlığı API'si (siberguvenlik.gov.tr/api/openapi.yaml) GET /api/address/index — anahtarsız; alanlar id, url (adres), type (domain | url | ip |
// ip6 | ip6net), desc (kategori: PH oltalama, BP bankacılık oltalama, MC komuta-kontrol, MD / MI / MU zararlı yazılım yayan, CA siber saldırı), source, date, criticality_level
// (1–10), connectiontype. Sayfa isteği 1 tabanlı (page=1 ilk sayfa), en yeni önce; per-page en çok 9999; date_gte ile süzülür.
// TOPLAMA: tüm geçmiş (~500 bin) ALINMAZ — ilk çalıştırma Guvenlik:Usom:Baslangic (boşsa o gün) tarihinden, sonra tablodaki en yeni kaydın gününden; yeni kayıtlar DF_GUVENLIK_IOC.
// Liste DIŞ VERİDİR: AI'a gitmez; yalnız biçimi doğrulanan IPv4 (özel / ayrılmış adresler hariç) ve alan adları aranır; URL / IPv6 saklanır ama aranmaz.
// EŞLEŞTİRME: son Usom:AktifGun (14) günde listeye giren IP / alan adları Splunk'ta (Carbon Black: remote_ip / domain; Palo Alto: kaynak / hedef IP, URL / host) son Usom:Saat (24)
// saatte, ayrıca dış erişim tablosunda (DF_DIS_ERISIM_KAYNAK: bu IP'den kurum servislerine erişim) aranır — değerler sorguya TERM / tırnaklı olarak Usom:Parca'lık gruplarla girer.
// SONUÇ: adres başına olay (ANAHTAR "usom-<id>", DF_GUVENLIK_OLAY) — mevcut alarm bandı, kapatma, geçmiş, olay paneli, Excel aynen kullanılır. Alarm: kritiklik ≥ Usom:AlarmKritiklik (7)
// ve son görülme bant içinde (AlarmBantSaat); altı "kontrol". Yayin alanı = SON GÖRÜLME (bant ona göre). Önceki taramadaki sunucular korunur (birikir).
// ---------------------------------------------------------------------------
record UsomAdres(long Id, string Adres, string Tur, string? Kategori, string? Kaynak, int Kritiklik, string? Baglanti, DateTime Tarih);
record UsomEslesme(string Anahtar, long Id, string Adres, string Tur, string? Kategori, int Kritiklik, string Durum, string? Neden, int Sunucu, DateTime Tarih, DateTime? Son,
    bool Kapali, int DisAcik, string Seviye);
record UsomDurum(bool Acik, bool Calisiyor, string? Asama, List<string> Adimlar, DateTime? SonToplama, DateTime? SonTarama, string? Hata, string? TabloUyari,
    int Toplam, int Aktif, int Aranan, Dictionary<string, int> Kategoriler, Dictionary<string, int> Turler, DateTime? IlkTarih, DateTime? SonTarih, string Baslangic,
    List<UsomEslesme> Eslesmeler, List<UsomAdres> KurumTaklidi, List<string> KurumKelimeleri, Dictionary<string, string> KategoriAdlari, int AktifGun, double Saat,
    int AlarmKritiklik, int OtomatikDakika);
record UsomIstek(bool? Topla, bool? Tara);

sealed partial class GuvenlikTaramaService
{
    IConfigurationSection U => S.GetSection("Usom");
    string UTablo => U["Tablo"] is { Length: > 0 } t ? t : "dbo.DF_GUVENLIK_IOC";
    string UUrl => U["Url"] is { Length: > 0 } u ? u : "https://siberguvenlik.gov.tr/api/address/index";
    public bool UsomAcik => U.GetValue("Acik", true);
    public int UsomOtomatikDakika => U.GetValue("OtomatikDakika", 360);
    int UAktifGun => Math.Clamp(U.GetValue("AktifGun", 14), 1, 365);
    double USaat => Math.Clamp(U.GetValue("Saat", 24.0), 1, 24 * 14);
    int UAlarmKritiklik => Math.Clamp(U.GetValue("AlarmKritiklik", 7), 1, 10);
    List<string> UKurumKelimeleri => U.GetSection("KurumKelimeleri").GetChildren().Select(c => c.Value?.Trim().ToLowerInvariant()).OfType<string>().Where(x => x.Length >= 3).ToList()
        is { Count: > 0 } l ? l : ["ziraat"];

    public static readonly Dictionary<string, string> UsomKategoriler = new()
    {
        ["PH"] = "Oltalama", ["BP"] = "Bankacılık - oltalama", ["MC"] = "Zararlı yazılım komuta-kontrol", ["MD"] = "Zararlı yazılım yayan alan adı",
        ["MI"] = "Zararlı yazılım yayan IP", ["MU"] = "Zararlı yazılım yayan URL", ["CA"] = "Siber saldırı (port tarama, kaba kuvvet…)",
    };
    static readonly Dictionary<string, string> UsomKaynaklar = new() { ["US"] = "USOM", ["SO"] = "SOME", ["RS"] = "RSA", ["IH"] = "İhbar", ["SB"] = "SGB" };
    static readonly Dictionary<string, string> UsomBaglantilar = new()
    {
        ["AC"] = "APT C&C", ["BC"] = "Botnet C&C", ["EK"] = "Exploit Kit", ["MC"] = "Mobil C&C", ["MF"] = "Zararlı dosya indirme", ["MM"] = "Mining zararlısı", ["OT"] = "Diğer", ["PH"] = "Oltalama",
    };
    static string KatAdi(string? k) => k != null && UsomKategoriler.TryGetValue(k, out var a) ? a : k ?? "?";

    List<UsomAdres>? _usom;
    string? _uTabloUyari, _uAsama, _uHata, _uBaslatan;
    bool _uCalisiyor;
    DateTime? _uSonToplama, _uSonTarama;
    int _uAranan;
    readonly List<string> _uAdimlar = [];
    readonly SemaphoreSlim _uYukle = new(1, 1);
    readonly object _uk = new();

    void UAdim(string s) { lock (_uk) { _uAsama = s; _uAdimlar.Add($"{DateTime.Now:HH:mm:ss} {s}"); if (_uAdimlar.Count > 40) _uAdimlar.RemoveAt(0); } }

    // ---------------- kayıt ----------------
    async Task<List<UsomAdres>> UsomListeAsync(CancellationToken ct)
    {
        if (_usom != null) return _usom;
        await _uYukle.WaitAsync(ct);
        try
        {
            if (_usom != null) return _usom;
            var l = new List<UsomAdres>();
            try
            {
                if (string.IsNullOrEmpty(Baglanti)) throw new InvalidOperationException("ConnectionStrings:Envanter tanımlı değil");
                await using var c = new SqlConnection(Baglanti);
                await c.OpenAsync(ct);
                await using var cmd = new SqlCommand($"SELECT ID, ADRES, TUR, KATEGORI, KAYNAK, KRITIKLIK, BAGLANTI, TARIH FROM {UTablo} WHERE TARIH >= DATEADD(day, -@g, GETDATE())", c)
                    { CommandTimeout = 120 };
                cmd.Parameters.AddWithValue("@g", Math.Clamp(U.GetValue("SaklaGun", 365), 7, 3650));
                await using var r = await cmd.ExecuteReaderAsync(ct);
                string? N(int i) => r.IsDBNull(i) ? null : r.GetString(i);
                while (await r.ReadAsync(ct))
                    l.Add(new UsomAdres(r.GetInt64(0), r.GetString(1), r.GetString(2), N(3), N(4), r.GetInt32(5), N(6), r.GetDateTime(7)));
                _uTabloUyari = null;
            }
            catch (Exception ex) when (ex is SqlException or InvalidOperationException)
            {
                _uTabloUyari = ex is SqlException { Number: 208 }
                    ? $"{UTablo} tablosu yok — sql/guvenlik.sql betiğini doku DB'de çalıştırın. USOM listesi şimdilik yalnız bellekte (uygulama yeniden başlayınca baştan toplanır)."
                    : $"USOM tablosu okunamadı ({ex.Message}). Liste şimdilik yalnız bellekte.";
            }
            return _usom = l;
        }
        finally { _uYukle.Release(); }
    }

    async Task UsomYazAsync(List<UsomAdres> yeni, CancellationToken ct)
    {
        if (_uTabloUyari != null || yeni.Count == 0) return;
        try
        {
            await using var c = new SqlConnection(Baglanti);
            await c.OpenAsync(ct);
            await using var tx = (SqlTransaction)await c.BeginTransactionAsync(ct);
            foreach (var a in yeni)
            {
                await using var cmd = new SqlCommand($"""
                    IF NOT EXISTS (SELECT 1 FROM {UTablo} WHERE ID = @id)
                    INSERT INTO {UTablo} (ID, ADRES, TUR, KATEGORI, KAYNAK, KRITIKLIK, BAGLANTI, TARIH) VALUES (@id, @a, @t, @k, @s, @kr, @b, @d)
                    """, c, tx) { CommandTimeout = 60 };
                cmd.Parameters.AddWithValue("@id", a.Id);
                cmd.Parameters.AddWithValue("@a", a.Adres);
                cmd.Parameters.AddWithValue("@t", a.Tur);
                cmd.Parameters.AddWithValue("@k", (object?)a.Kategori ?? DBNull.Value);
                cmd.Parameters.AddWithValue("@s", (object?)a.Kaynak ?? DBNull.Value);
                cmd.Parameters.AddWithValue("@kr", a.Kritiklik);
                cmd.Parameters.AddWithValue("@b", (object?)a.Baglanti ?? DBNull.Value);
                cmd.Parameters.AddWithValue("@d", a.Tarih);
                await cmd.ExecuteNonQueryAsync(ct);
            }
            await tx.CommitAsync(ct);
        }
        catch (SqlException ex)
        {
            _uTabloUyari = ex.Number == 208 ? $"{UTablo} tablosu yok — sql/guvenlik.sql betiğini çalıştırın. USOM listesi yalnız bellekte." : $"USOM tablosuna yazılamadı: {ex.Message}";
            log.LogWarning(ex, "USOM listesi yazılamadı");
        }
    }

    // ---------------- doğrulama ----------------
    static readonly Regex RxAlan = new(@"^(?=.{4,253}$)([a-z0-9_]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$", RegexOptions.Compiled | RegexOptions.CultureInvariant);
    static bool GenelIp(IPAddress ip)
    {
        var b = ip.GetAddressBytes();
        return !(b[0] is 0 or 10 or 127 || b[0] >= 224 || b[0] == 172 && b[1] is >= 16 and <= 31 || b[0] == 192 && b[1] == 168 || b[0] == 169 && b[1] == 254
            || b[0] == 100 && b[1] is >= 64 and <= 127);
    }
    // aranabilir değer: ip (genel IPv4) | domain; url / ip6 saklanır (aranmaz); null = atılır
    internal static (string Tur, string Adres)? UsomDogrula(string? tur, string? adres)
    {
        adres = adres?.Trim();
        if (string.IsNullOrEmpty(adres) || adres.Length > 1000) return null;
        switch (tur?.Trim().ToLowerInvariant())
        {
            case "ip":
                return IPAddress.TryParse(adres, out var ip) && ip.AddressFamily == AddressFamily.InterNetwork && GenelIp(ip) ? ("ip", ip.ToString()) : null;
            case "domain":
                var d = adres.ToLowerInvariant().TrimEnd('.');
                return RxAlan.IsMatch(d) && !IPAddress.TryParse(d, out _) ? ("domain", d) : null;
            case "url": return ("url", adres);
            case "ip6": case "ip6net": return ("ip6", adres);
            default: return null;
        }
    }

    // ---------------- toplama ----------------
    async Task<(int Okunan, int Yeni, int Gecersiz)> UsomToplaAsync(CancellationToken ct)
    {
        var l = await UsomListeAsync(ct);
        DateTime bas;
        HashSet<long> mevcut;
        lock (_uk)
        {
            mevcut = l.Select(x => x.Id).ToHashSet();
            bas = l.Count > 0 ? l.Max(x => x.Tarih).Date
                : DateTime.TryParse(U["Baslangic"], CultureInfo.InvariantCulture, DateTimeStyles.None, out var b0) ? b0.Date : DateTime.Today;
        }
        var http = factory.CreateClient("guvenlik");
        int per = Math.Clamp(U.GetValue("SayfaBoyutu", 2000), 100, 9999), maxSayfa = Math.Clamp(U.GetValue("MaxSayfa", 50), 1, 1000);
        var yeni = new List<UsomAdres>();
        int okunan = 0, gecersiz = 0;
        for (int sayfa = 1; sayfa <= maxSayfa; sayfa++)
        {
            UAdim($"USOM listesi okunuyor ({bas:dd.MM.yyyy}'den bu yana, sayfa {sayfa})");
            using var r = await http.GetAsync($"{UUrl}?date_gte={bas:yyyy-MM-dd}&per-page={per}&page={sayfa}", ct);
            if (!r.IsSuccessStatusCode) throw new InvalidOperationException($"USOM API HTTP {(int)r.StatusCode}");
            await using var st = await r.Content.ReadAsStreamAsync(ct);
            using var doc = await JsonDocument.ParseAsync(st, cancellationToken: ct);
            var kok = doc.RootElement;
            if (!kok.TryGetProperty("models", out var m) || m.ValueKind != JsonValueKind.Array) throw new InvalidOperationException("USOM API yanıtında 'models' yok");
            int n = 0;
            foreach (var x in m.EnumerateArray())
            {
                n++; okunan++;
                string? S0(string k) => x.TryGetProperty(k, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
                long id = x.TryGetProperty("id", out var iv) && iv.TryGetInt64(out var i0) ? i0 : 0;
                var dg = UsomDogrula(S0("type"), S0("url"));
                if (id <= 0 || dg == null) { gecersiz++; continue; }
                if (mevcut.Contains(id)) continue;
                int kr = x.TryGetProperty("criticality_level", out var kv) && kv.TryGetInt32(out var k0) ? Math.Clamp(k0, 0, 10) : 0;
                DateTime t = DateTime.TryParse(S0("date"), CultureInfo.InvariantCulture, DateTimeStyles.None, out var t0) ? t0 : DateTime.Now;
                string? Kod(string k) => S0(k) is { Length: > 0 and <= 10 } v && Regex.IsMatch(v, "^[A-Za-z0-9]+$") ? v.ToUpperInvariant() : null;
                yeni.Add(new UsomAdres(id, dg.Value.Adres, dg.Value.Tur, Kod("desc"), Kod("source"), kr, Kod("connectiontype"), t));
                mevcut.Add(id);
            }
            int sayfaSayisi = kok.TryGetProperty("pageCount", out var pc) && pc.TryGetInt32(out var p0) ? p0 : 1;
            if (n == 0 || sayfa >= sayfaSayisi) break;
        }
        await UsomYazAsync(yeni, ct);
        lock (_uk) { l.AddRange(yeni); _uSonToplama = DateTime.Now; }
        UAdim($"USOM: {okunan} kayıt okundu, {yeni.Count} yeni{(gecersiz > 0 ? $", {gecersiz} biçimi geçersiz atıldı" : "")}");
        return (okunan, yeni.Count, gecersiz);
    }

    // ---------------- iş ----------------
    public bool UsomBaslat(bool topla, bool tara, string? kim)
    {
        lock (_uk)
        {
            if (_uCalisiyor) return false;
            _uCalisiyor = true; _uHata = null; _uBaslatan = kim; _uAdimlar.Clear(); _uAsama = "başlatılıyor";
        }
        _ = Task.Run(async () =>
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromMinutes(Math.Clamp(U.GetValue("Dakika", 60), 5, 600)));
            try
            {
                if (topla) await UsomToplaAsync(cts.Token);
                if (tara) await UsomTaraAsync(cts.Token);
            }
            catch (Exception ex) { log.LogWarning(ex, "USOM işi"); lock (_uk) _uHata = ex is OperationCanceledException ? "süre doldu (Guvenlik:Usom:Dakika)" : GuvenlikService.Hata(ex); }   // SSL vb. iç nedenle
            finally { lock (_uk) { _uCalisiyor = false; _uAsama = null; } }
        });
        return true;
    }

    async Task UsomTaraAsync(CancellationToken ct)
    {
        var l = await UsomListeAsync(ct);
        List<UsomAdres> aktif;
        lock (_uk) aktif = l.Where(x => x.Tarih >= DateTime.Now.AddDays(-UAktifGun) && x.Tur is "ip" or "domain").ToList();
        lock (_uk) _uAranan = aktif.Count;
        if (aktif.Count == 0) { UAdim($"son {UAktifGun} günde aranacak USOM adresi yok"); lock (_uk) _uSonTarama = DateTime.Now; return; }
        UAdim($"{aktif.Count} USOM adresi aranıyor (son {USaat:0} saat)");
        var ipIoc = aktif.Where(x => x.Tur == "ip").GroupBy(x => x.Adres).ToDictionary(g => g.Key, g => g.OrderByDescending(x => x.Kritiklik).First());
        var alanIoc = aktif.Where(x => x.Tur == "domain").GroupBy(x => x.Adres).ToDictionary(g => g.Key, g => g.OrderByDescending(x => x.Kritiklik).First());
        UsomAdres? AlanBul(string? h)
        {
            if (string.IsNullOrEmpty(h)) return null;
            h = h.Trim().ToLowerInvariant();
            int i = h.IndexOf("://", StringComparison.Ordinal); if (i >= 0) h = h[(i + 3)..];
            h = h.Split('/', '?', '#')[0].Split(':')[0].TrimEnd('.');
            while (h.Contains('.'))
            {
                if (alanIoc.TryGetValue(h, out var a)) return a;
                h = h[(h.IndexOf('.') + 1)..];
            }
            return null;
        }
        var ham = new List<(UsomAdres A, string? Host, string? Ip, GvBulgu B)>();
        var notlar = new List<string>();
        var hatalar = new List<string>();
        int parca = Math.Clamp(U.GetValue("Parca", 200), 20, 1000);
        var aramalar = ipIoc.Values.Concat(alanIoc.Values).Select(x => new GvArama(x.Tur, x.Adres, null, null)).ToList();
        async Task Kaynak(string ad, Func<Task> f)
        {
            UAdim(ad + "…");
            var sw = System.Diagnostics.Stopwatch.StartNew();
            try { await f(); UAdim($"{ad}: tamam ({sw.Elapsed.TotalSeconds:0} sn)"); }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                UAdim($"{ad}: HATA {ex.Message}"); log.LogWarning(ex, "USOM taraması: {A}", ad);
                hatalar.Add($"{ad}: {(ex.Message.Length > 200 ? ex.Message[..200] + "…" : ex.Message)}");
            }
        }
        await Kaynak("Carbon Black (remote_ip / domain)", async () =>
        {
            int n = 0;
            foreach (var grup in aramalar.Chunk(parca))
                foreach (var r in await CbIocAsync([.. grup], ct, USaat))
                {
                    var a = (r.RemoteIp != null ? ipIoc.GetValueOrDefault(r.RemoteIp) : null) ?? AlanBul(r.Domain);
                    if (a == null) continue;
                    n++;
                    ham.Add((a, r.Pc, r.LocalIp is { Length: > 0 } li ? li : null, new GvBulgu(a.Tur, a.Adres, "Carbon Black", r.Yol, null,
                        $"sunucu → {(a.Tur == "ip" ? a.Adres : r.Domain)}{(r.RemoteIp is { } rip && a.Tur != "ip" ? $" ({rip})" : "")} · {r.Sayi} bağlantı olayı", null, r.Son)));
                }
            notlar.Add($"Carbon Black: son {USaat:0} saat, {n} eşleşme");
        });
        if (FirewallService.Enabled(cfg))
            await Kaynak("Firewall (Palo Alto)", async () =>
            {
                int n = 0;
                foreach (var grup in aramalar.Chunk(parca))
                    foreach (var r in await FwIocAsync([.. grup], ct, USaat))
                    {
                        UsomAdres? a; string ic, yon;
                        if (ipIoc.TryGetValue(r.Dst, out a)) { ic = r.Src; yon = $"iç → dış: {r.Src} → {r.Dst}:{r.Port}"; }
                        else if (ipIoc.TryGetValue(r.Src, out a)) { ic = r.Dst; yon = $"dış → iç: {r.Src} → {r.Dst}:{r.Port}"; }
                        else if ((a = AlanBul(r.Host)) != null) { ic = r.Src; yon = $"iç → dış: {r.Src} → {r.Host} ({r.Dst}:{r.Port})"; }
                        else continue;
                        n++;
                        ham.Add((a, null, ic, new GvBulgu(a.Tur, a.Adres, "Firewall (Palo Alto)", null, null, $"{yon} · {r.Aksiyon} · {r.Sayi} oturum", null, r.Son)));
                    }
                notlar.Add($"Firewall: son {USaat:0} saat, {n} oturum grubu");
            });
        else notlar.Add("Firewall tanımlı değil — aranmadı");
        if (ipIoc.Count > 0)
            await Kaynak("Dış erişim (internetten erişilen servisler)", async () =>
            {
                var sinir = DateTime.Today.AddDays(-Math.Max(2, (int)Math.Ceiling(USaat / 24) + 1));
                var l2 = await disErisim.DisIplerAsync(ipIoc.Keys, sinir, ct);
                foreach (var k in l2)
                    if (ipIoc.TryGetValue(k.DisIp, out var a))
                        ham.Add((a, null, k.Ip, new GvBulgu("ip", a.Adres, "Dış erişim (gece servisi)", null, null,
                            $"dış → iç: {a.Adres} → {k.Ip}:{k.Port} · {k.Toplam} oturum · {k.Gun} gün", null, k.Son)));
                notlar.Add($"Dış erişim: {sinir:dd.MM.yyyy}'den bu yana, {l2.Count} servis kaydı");
            });

        // ---- olaylar
        UAdim("sunucu bilgisi ekleniyor");
        var uyari = new List<string>();
        UpdateService.Ortak? o = null;
        Dictionary<string, (string Ad, string Kaynak, string? Os, string? Guc)> vm = [];
        try { o = await update.OrtakAsync(uyari, ct); vm = await update.VmIpAsync(ct); }
        catch (Exception ex) when (ex is not OperationCanceledException) { uyari.Add("Sunucu bilgisi (ERT / MSY / ÇSY) okunamadı: " + ex.Message); }
        WafHarita? wafH = null;
        if (ham.Count > 0 && S.GetValue("WafKontrol", true))
            try { wafH = await WafHaritaAsync(o?.Env, ct); } catch (Exception ex) when (ex is not OperationCanceledException) { uyari.Add("WAF okunamadı: " + ex.Message); }
        var ipAd = new Dictionary<string, string>();
        if (o != null) foreach (var (ad, ipl) in o.AdIp) foreach (var ip in ipl) ipAd.TryAdd(ip, ad);
        var olaylar = await OlaylarAsync(ct);
        var bant = DateTime.Now.AddHours(-AlarmBantSaat);
        int yaz = 0, alarm = 0;
        foreach (var g in ham.GroupBy(x => x.A.Id))
        {
            var a = g.First().A;
            var sunucu = new Dictionary<string, (string Ad, HashSet<string> Ip, List<GvBulgu> B)>();
            foreach (var x in g)
            {
                string ad = x.Host is { Length: > 0 } hs ? hs : x.Ip is { } ip0 ? (vm.TryGetValue(ip0, out var v) ? Regex.Replace(v.Ad, @"\s*\(VM adı:.*\)$", "") : ipAd.GetValueOrDefault(ip0) ?? ip0) : "?";
                string key = UpdateService.KisaAd(ad);
                if (key.Length == 0) continue;
                if (!sunucu.TryGetValue(key, out var e)) sunucu[key] = e = (LookupQuery.TryParseIpv4(ad.Trim(), out _) ? ad.Trim() : ad.Split('.')[0], [], []);
                if (x.Ip != null) e.Ip.Add(x.Ip);
                if (!e.B.Contains(x.B)) e.B.Add(x.B);
            }
            var liste = new List<GvSunucu>();
            foreach (var (key, (ad, nIp, b)) in sunucu)
            {
                var ipler = o != null && o.AdIp.TryGetValue(key, out var al) ? al.ToList() : [];
                foreach (var x in nIp) if (!ipler.Contains(x)) ipler.Add(x);
                if (ipler.Count == 0 && LookupQuery.TryParseIpv4(ad, out _)) ipler.Add(ad);
                string? w = wafH?.Bul(ad, ipler);
                if (o == null) { liste.Add(new GvSunucu(ad, ipler, null, null, null, [], null, null, null, null, "ioc", b, w)); continue; }
                var apps = ipler.SelectMany(o.Env.AppsOnIp).ToList();
                var seg = ipler.Select(o.Env.FindSegment).FirstOrDefault(s => s != null);
                var osB = o.OsAd.TryGetValue(key, out var oa) ? oa : ipler.Select(ip => o.OsIp.TryGetValue(ip, out var oi) ? oi : ((string Os, string Kaynak)?)null).FirstOrDefault(x => x != null);
                liste.Add(new GvSunucu(ad, ipler, osB?.Os, seg?.Label, seg?.Domain,
                    apps.Select(x => x.AppName).OfType<string>().Where(x => x.Length > 0 && !o.Env.IsSystemApp(x)).Distinct().Take(6).ToList(),
                    Birlesik(apps.Select(x => x.VarlikMuhafizi)), Birlesik(apps.Select(x => x.UygulamaVarlikSahibi)),
                    ipler.Select(ip => o.Dis.GetValueOrDefault(ip)).FirstOrDefault(x => x != null), null, "ioc", b, w));
            }
            string anahtar = $"usom-{a.Id}";
            GvOlay? eski;
            lock (_k) eski = olaylar.GetValueOrDefault(anahtar);
            // önceki taramada görülüp bu pencerede görülmeyen sunucular korunur (olay birikir)
            if (eski != null)
                foreach (var s in eski.Sunucular)
                    if (!liste.Any(x => UpdateService.KisaAd(x.Host) == UpdateService.KisaAd(s.Host))) liste.Add(s);
            liste = [.. liste.OrderBy(s => s.DisAcik == null ? 1 : 0).ThenBy(s => s.Host, StringComparer.OrdinalIgnoreCase)];
            DateTime? son = liste.SelectMany(s => s.Bulgular).Max(x => x.Son);
            if (eski?.Yayin is { } ey && (son == null || ey > son)) son = ey;
            int dis = liste.Count(s => s.DisAcik != null);
            bool esik = a.Kritiklik >= UAlarmKritiklik, yeni = (son ?? DateTime.Now) >= bant;
            string kat = KatAdi(a.Kategori);
            string durum = esik && yeni ? "alarm" : "kontrol";
            string neden = $"USOM {kat} · kritiklik {a.Kritiklik}/10 · {liste.Count} sunucuda görüldü"
                + (!esik ? $" · alarm eşiği {UAlarmKritiklik} altında, kontrol edin" : !yeni ? $" · son görülme {son:dd.MM.yyyy HH:mm} ({AlarmBantSaat:0} saatten eski), alarm üretilmedi" : "");
            string seviye = a.Kritiklik >= 8 ? "kritik" : a.Kritiklik >= 6 ? "yuksek" : "izle";
            var olay = new GvOlay(anahtar, $"USOM zararlı adres: {a.Adres} ({kat})", seviye, "https://siberguvenlik.gov.tr/zararli-baglantilar", DateTime.Now, durum, neden,
                0, 0, liste.Count, 0, dis, liste, [.. notlar, .. uyari, .. hatalar.Select(x => "KAYNAK HATASI — " + x)],
                [$"{(a.Tur == "ip" ? "IP" : "alan adı")}: {a.Adres}",
                 $"USOM kaydı #{a.Id}: {kat} ({a.Kategori}) · kaynak {(a.Kaynak != null ? UsomKaynaklar.GetValueOrDefault(a.Kaynak, a.Kaynak) : "?")} · bağlantı türü {(a.Baglanti != null ? UsomBaglantilar.GetValueOrDefault(a.Baglanti, a.Baglanti) : "?")} · kritiklik {a.Kritiklik}/10 · listeye giriş {a.Tarih:dd.MM.yyyy HH:mm}",
                 "Yayın tarihi sütunu USOM adresleri için SON GÖRÜLME zamanıdır."])
            {
                Yayin = son,
                Waf = liste.Count(s => s.Waf != null),
                AlarmIlk = durum == "alarm" ? (eski is { Durum: "alarm", AlarmIlk: { } ilk } ? ilk : DateTime.Now) : eski?.AlarmIlk,
                Islemler = eski?.Islemler,
            };
            if (eski is { Kapali: true })
            {
                var yeniSunucu = AlarmSunuculari(olay).Except(eski.KapatmaSunucular ?? []).ToList();
                olay = durum == "alarm" && yeniSunucu.Count > 0
                    ? olay with { AlarmIlk = DateTime.Now, Islemler = [.. eski.Islemler ?? [], new GvIslem(DateTime.Now, "tarama", "kendiliğinden yeniden açıldı", null,
                        "kapatıldıktan sonra yeni sunucu bulundu: " + string.Join(", ", yeniSunucu.Take(10)))] }
                    : olay with { Kapali = true, Kapatan = eski.Kapatan, KapatmaTarih = eski.KapatmaTarih, KapatmaTur = eski.KapatmaTur, KapatmaNot = eski.KapatmaNot,
                        KapatmaSunucular = eski.KapatmaSunucular };
            }
            await KaydetAsync(olay, ct);
            yaz++; if (olay.Durum == "alarm" && !olay.Kapali) alarm++;
        }
        lock (_uk) _uSonTarama = DateTime.Now;
        UAdim($"bitti · {aktif.Count} adres arandı, {yaz} adres envanterde görüldü{(alarm > 0 ? $", {alarm} açık alarm" : "")}{(hatalar.Count > 0 ? $" · {hatalar.Count} kaynak hata verdi" : "")}");
    }

    // ---------------- durum ----------------
    public async Task<UsomDurum> UsomDurumAsync(CancellationToken ct)
    {
        var l = await UsomListeAsync(ct);
        var d = await OlaylarAsync(ct);
        List<UsomAdres> kopya;
        lock (_uk) kopya = [.. l];
        var byId = kopya.GroupBy(x => x.Id).ToDictionary(g => g.Key, g => g.First());
        List<GvOlay> ol;
        lock (_k) ol = d.Values.Where(x => x.Anahtar.StartsWith("usom-", StringComparison.Ordinal)).ToList();
        var es = ol.Select(x =>
        {
            long id = long.TryParse(x.Anahtar[5..], out var i) ? i : 0;
            var a = byId.GetValueOrDefault(id);
            return new UsomEslesme(x.Anahtar, id, a?.Adres ?? x.Baslik, a?.Tur ?? "?", a?.Kategori, a?.Kritiklik ?? 0, x.Durum, x.Neden, x.Sunucular.Count, x.Tarih, x.Yayin,
                x.Kapali, x.DisAcik, x.Seviye);
        }).OrderByDescending(x => x.Durum == "alarm" && !x.Kapali).ThenByDescending(x => x.Son ?? x.Tarih).ToList();
        var kel = UKurumKelimeleri;
        var taklit = kopya.Where(x => x.Tur is "domain" or "url" && kel.Any(k => x.Adres.Contains(k, StringComparison.OrdinalIgnoreCase)))
            .OrderByDescending(x => x.Tarih).Take(300).ToList();
        var sinir = DateTime.Now.AddDays(-UAktifGun);
        lock (_uk)
            return new UsomDurum(UsomAcik, _uCalisiyor, _uAsama, [.. _uAdimlar], _uSonToplama, _uSonTarama, _uHata, _uTabloUyari, kopya.Count,
                kopya.Count(x => x.Tarih >= sinir), _uAranan,
                kopya.GroupBy(x => x.Kategori ?? "?").ToDictionary(g => g.Key, g => g.Count()), kopya.GroupBy(x => x.Tur).ToDictionary(g => g.Key, g => g.Count()),
                kopya.Count > 0 ? kopya.Min(x => x.Tarih) : null, kopya.Count > 0 ? kopya.Max(x => x.Tarih) : null,
                U["Baslangic"] is { Length: > 0 } b ? b : "ilk toplama günü", es, taklit, kel, UsomKategoriler, UAktifGun, USaat, UAlarmKritiklik, UsomOtomatikDakika);
    }
}

// USOM listesi otomatik: Guvenlik:Usom:OtomatikDakika (varsayılan 360; 0 = kapalı) aralıkla topla + tara; uygulama açıldıktan 3 dk sonra ilk çalıştırma
sealed class UsomZamanlayici(GuvenlikTaramaService t, ILogger<UsomZamanlayici> log) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        DateTime son = DateTime.Now.AddDays(-1);
        try { await Task.Delay(TimeSpan.FromMinutes(3), ct); } catch (TaskCanceledException) { return; }
        while (!ct.IsCancellationRequested)
        {
            int dk = t.UsomOtomatikDakika;
            if (t.UsomAcik && dk > 0 && DateTime.Now - son >= TimeSpan.FromMinutes(Math.Max(dk, 30)))
            {
                son = DateTime.Now;
                try { t.UsomBaslat(true, true, "zamanlayıcı"); }
                catch (Exception ex) { log.LogWarning(ex, "USOM otomatik"); }
            }
            try { await Task.Delay(TimeSpan.FromMinutes(1), ct); } catch (TaskCanceledException) { return; }
        }
    }
}
