using Oracle.ManagedDataAccess.Client;
using System.Text;
using System.Text.RegularExpressions;

// UCMDB yama tanısı (kullanıcı: Yama kontrol'de ~4.000 sunucuda Windows Update logu Splunk'a gelmiyor — "CMDB olabilir", "şu sayıyı düşürmemiz lazım"):
// UCMDB'nin keşfi kurulu güncellemeleri (hotfix / installed software) ve son açılış zamanını topluyor mu? YALNIZ OKUR, düz metin döner:
// adı HOTFIX / PATCH / QFE / UPDATE / SOFTWARE / INSTALLED geçen CDM tabloları (satır sayısı, kolonlar), adı HOTFIX / KB / PATCH / BOOT / INSTALL geçen kolonlar,
// eşleşen dolu tablolardan örnek satırlar (gizli adlı kolonlar ***), yazılım tablolarında adı "KB…" / "Update for" olan satır sayısı.
sealed partial class UcmdbService
{
    static readonly Regex _yamaTablo = new("HOTFIX|PATCH|QFE|UPDATE|SOFTWARE|INSTALLED", RegexOptions.IgnoreCase);
    static readonly Regex _yamaKolon = new("HOTFIX|_KB|KB_|PATCH|BOOT|INSTALL(ED)?_?(DATE|TIME)|LAST_UPDATE|SERVICE_?PACK|OS_?(BUILD|RELEASE|VERSION)", RegexOptions.IgnoreCase);

    public async Task<string> YamaTaniAsync(int ornek, CancellationToken ct)
    {
        var sb = new StringBuilder();
        void S(string x) => sb.AppendLine(x);
        if (!Acik) return "Ucmdb:Baglanti boş — UCMDB bağlantısı tanımlı değil.";
        using var c = await AcAsync(ct);
        var s = await SemaAsync(c, ct);
        ornek = Math.Clamp(ornek, 1, 10);

        // satır sayıları (istatistik; kesin değil)
        var sayi = new Dictionary<string, long?>(StringComparer.OrdinalIgnoreCase);
        try
        {
            using var cmd = c.CreateCommand();
            cmd.CommandText = "SELECT TABLE_NAME, NUM_ROWS FROM ALL_TABLES WHERE OWNER = :o AND TABLE_NAME LIKE 'CDM%'";
            cmd.Parameters.Add(new Oracle.ManagedDataAccess.Client.OracleParameter("o", Sema));
            cmd.CommandTimeout = SorguSn;
            using var r = await cmd.ExecuteReaderAsync(ct);
            while (await r.ReadAsync(ct)) sayi[r.GetString(0)] = r.IsDBNull(1) ? null : Convert.ToInt64(r.GetValue(1));
        }
        catch (Exception ex) when (ex is not OperationCanceledException) { S("(ALL_TABLES okunamadı: " + ex.Message + ")"); }
        string N(string t) => sayi.TryGetValue(t, out var n) ? n is { } x ? $"{x:N0} satır" : "satır sayısı bilinmiyor" : "?";

        S($"UCMDB yama tanısı · şema {Sema} · {s.Kolon.Count} CDM tablosu · {DateTime.Now:dd.MM.yyyy HH:mm}");
        S("");
        var adla = s.Kolon.Keys.Where(t => _yamaTablo.IsMatch(t)).OrderBy(t => t).ToList();
        S($"1) Adında HOTFIX / PATCH / QFE / UPDATE / SOFTWARE / INSTALLED geçen tablolar ({adla.Count}):");
        foreach (var t in adla)
            S($"  {t,-45} {N(t),-22} kolonlar: {string.Join(", ", s.Kolon[t].Keys.Where(k => k.StartsWith("A_", StringComparison.OrdinalIgnoreCase)).Take(25))}");
        if (adla.Count == 0) S("  (yok)");

        S("");
        S("2) Adında HOTFIX / KB / PATCH / BOOT / INSTALL tarihi / SERVICE PACK / OS sürümü geçen kolonlar (dolu tablolarda):");
        int kn = 0;
        foreach (var (t, kol) in s.Kolon.OrderBy(x => x.Key))
        {
            if (s.Bos.Contains(t)) continue;
            var es = kol.Keys.Where(k => _yamaKolon.IsMatch(k)).ToList();
            if (es.Count == 0) continue;
            S($"  {t,-45} {N(t),-22} {string.Join(", ", es)}"); kn++;
            if (kn >= 80) { S("  … (ilk 80 tablo)"); break; }
        }
        if (kn == 0) S("  (yok)");

        S("");
        S($"3) Örnek satırlar (dolu olan ilk 6 tablo, tablo başına {ornek}; boş değerler yazılmaz):");
        foreach (var t in adla.Where(t => !s.Bos.Contains(t)).OrderBy(t => Regex.IsMatch(t, "HOTFIX|QFE|PATCH", RegexOptions.IgnoreCase) ? 0 : 1).Take(6))
        {
            S($"--- {t} ({N(t)})");
            try
            {
                var rows = await SatirlarAsync(c, s, t, null, ornek, ct);
                if (rows.Count == 0) S("  (satır yok)");
                for (int i = 0; i < rows.Count; i++) { S($"  [{i + 1}]"); foreach (var (k, v) in rows[i]) S($"    {k} = {v}"); }
            }
            catch (Exception ex) when (ex is not OperationCanceledException) { S("  okunamadı: " + ex.Message); }
        }

        S("");
        S("4) Yazılım tablolarında güncelleme gibi görünen kayıtlar (A_NAME 'KB…' ya da '…Update for…'; ilk 200.000 satırda sayım):");
        foreach (var t in adla.Where(t => !s.Bos.Contains(t) && s.Kolon[t].ContainsKey(s.AdK)))
        {
            try
            {
                using var cmd = c.CreateCommand();
                cmd.CommandText = $"SELECT COUNT(*) FROM {Sema}.{t} WHERE ROWNUM <= 200000 AND (UPPER({s.AdK}) LIKE 'KB%' OR UPPER({s.AdK}) LIKE '%UPDATE FOR%' OR UPPER({s.AdK}) LIKE '%(KB%')";
                cmd.CommandTimeout = SorguSn;
                var n = Convert.ToInt64(await cmd.ExecuteScalarAsync(ct));
                S($"  {t,-45} {n:N0}");
                if (n > 0)
                {
                    var rows = await SatirlarAsync(c, s, t, $"(UPPER({s.AdK}) LIKE 'KB%' OR UPPER({s.AdK}) LIKE '%UPDATE FOR%' OR UPPER({s.AdK}) LIKE '%(KB%')", 3, ct);
                    foreach (var r in rows) S($"      örnek: {string.Join(" · ", r.Where(kv => Regex.IsMatch(kv.Key, "NAME|DATE|TIME|VERSION|ROOT|CONTAINER", RegexOptions.IgnoreCase)).Select(kv => $"{kv.Key}={kv.Value}").Take(8))}");
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException) { S($"  {t}: okunamadı ({ex.Message})"); }
        }
        S("");
        S("Not: DeltaFlow UCMDB'ye yalnız SELECT atar, hiçbir şey yazmaz. Bu çıktıyı (gerekirse sunucu adlarını silerek) iletin; hotfix verisi varsa Yama kontrol'e ikinci kaynak olarak bağlanır.");
        return sb.ToString();
    }
}

// UCMDB kurulu güncellemeler (canlı tanı: MFUCMDB.CDM_INSTALLED_SOFTWARE_1 ~3,25 milyon satır; A_NAME "KB5134639" / "Update for (KB2504637)", A_INSTALLATION_DATE epoch ms,
// A_SOFTWARE_DATA "12/10/2026", A_ROOT_CONTAINER = sunucu CI'ının CMDB_ID'si (küçük harf onaltılık)). Yama kontrol'de Splunk'a Windows Update logu gelmeyen sunucular için
// ikinci kaynak. Sunucu adı düğüm tablolarından (Ucmdb:DugumTablolari; A_NAME / A_PRIMARY_DNS_NAME → kısa ad). YALNIZ OKUR, arka planda, Ucmdb:HotfixOnbellekSaat=6 önbellek.
record UcmdbHotfix(Dictionary<string, List<(string Kb, DateTime? Tarih)>> Sunucu, DateTime Zaman, int Satir, int SunucuSayisi, string? Not);

sealed partial class UcmdbService
{
    UcmdbHotfix? _hotfix; Task<UcmdbHotfix>? _hotfixIs; readonly object _hotfixKilit = new();
    // hazırsa döner; değilse arka planda başlatır ve bekle süresi kadar bekler (dolarsa null — sayfa "hazırlanıyor" der)
    public async Task<(UcmdbHotfix? Veri, string? Durum)> HotfixAsync(TimeSpan bekle, CancellationToken ct)
    {
        if (!Acik) return (null, null);
        Task<UcmdbHotfix> t;
        lock (_hotfixKilit)
        {
            var saat = Math.Max(1, C.GetValue("HotfixOnbellekSaat", 6));
            if (_hotfix != null && DateTime.Now - _hotfix.Zaman < TimeSpan.FromHours(saat)) return (_hotfix, null);
            if (_hotfixIs == null || _hotfixIs.IsCompleted)
                _hotfixIs = Task.Run(async () =>
                {
                    try { var r = await HotfixOkuAsync(CancellationToken.None); _hotfix = r; return r; }
                    catch (Exception ex) { log.LogWarning(ex, "UCMDB hotfix okunamadı"); throw; }
                });
            t = _hotfixIs;
        }
        try
        {
            var bit = await Task.WhenAny(t, Task.Delay(bekle, ct));
            if (bit == t) return t.IsFaulted ? (_hotfix, "UCMDB kurulu güncellemeleri okunamadı: " + t.Exception?.GetBaseException().Message) : (t.Result, null);
        }
        catch (OperationCanceledException) { }
        return (_hotfix, _hotfix == null ? "UCMDB kurulu güncellemeleri hazırlanıyor (ilk okuma birkaç dakika sürebilir) — biraz sonra sayfayı yenileyin." : null);
    }

    static readonly Regex _kbRx = new(@"KB\d{6,8}", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    async Task<UcmdbHotfix> HotfixOkuAsync(CancellationToken ct)
    {
        using var c = await AcAsync(ct);
        var s = await SemaAsync(c, ct);
        string yt = Ad(C["YazilimTablosu"] ?? "CDM_INSTALLED_SOFTWARE_1");
        if (!s.Kolon.TryGetValue(yt, out var yk)) throw new InvalidOperationException($"{Sema}.{yt} bulunamadı.");
        string? ust = new[] { "A_ROOT_CONTAINER", "INLINE_COMPOSITION_END1" }.FirstOrDefault(yk.ContainsKey);
        if (ust == null || !yk.ContainsKey(s.AdK)) throw new InvalidOperationException($"{yt}: A_ROOT_CONTAINER / A_NAME kolonu yok.");
        bool tarihK = yk.ContainsKey("A_INSTALLATION_DATE"), veriK = yk.ContainsKey("A_SOFTWARE_DATA");
        long basMs = new DateTimeOffset(DateTime.Today.AddMonths(-Math.Clamp(C.GetValue("HotfixAy", 13), 1, 60))).ToUnixTimeMilliseconds();
        string ustSec = yk[ust] == "RAW" ? $"RAWTOHEX({ust})" : $"UPPER({ust})";

        // 1) KB kayıtları (kurulum tarihi son N ay ya da tarihsiz)
        var kayit = new Dictionary<string, List<(string, DateTime?)>>(StringComparer.OrdinalIgnoreCase);   // kök kimlik → KB'ler
        int satir = 0;
        using (var cmd = c.CreateCommand())
        {
            cmd.CommandText = $"SELECT {ustSec}, {s.AdK}{(tarihK ? ", A_INSTALLATION_DATE" : ", NULL")}{(veriK ? ", A_SOFTWARE_DATA" : ", NULL")} FROM {Sema}.{yt} " +
                $"WHERE (UPPER({s.AdK}) LIKE 'KB%' OR UPPER({s.AdK}) LIKE '%(KB%')" + (tarihK ? $" AND (A_INSTALLATION_DATE IS NULL OR A_INSTALLATION_DATE >= {basMs})" : "");
            cmd.CommandTimeout = Math.Max(SorguSn, C.GetValue("HotfixSorguSaniye", 600));
            cmd.FetchSize = 4 * 1024 * 1024;
            using var r = await cmd.ExecuteReaderAsync(ct);
            while (await r.ReadAsync(ct))
            {
                if (r.IsDBNull(0) || r.IsDBNull(1)) continue;
                if (_kbRx.Match(r.GetString(1)) is not { Success: true } m) continue;
                DateTime? t = null;
                if (!r.IsDBNull(2) && double.TryParse(Deger(r.GetValue(2)), System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out var ms) && ms > 0)
                    t = DateTimeOffset.FromUnixTimeMilliseconds((long)ms).LocalDateTime;
                else if (!r.IsDBNull(3) && DateTime.TryParse(Deger(r.GetValue(3)), System.Globalization.CultureInfo.GetCultureInfo("en-US"), System.Globalization.DateTimeStyles.None, out var d)) t = d;
                var k = Deger(r.GetValue(0)).ToUpperInvariant();
                if (!kayit.TryGetValue(k, out var l)) kayit[k] = l = [];
                l.Add((m.Value.ToUpperInvariant(), t)); satir++;
            }
        }

        // 2) kök kimlik → sunucu kısa adı (düğüm tabloları)
        var notlar = new List<string>();
        var ad = await KokAdlariAsync(c, s, kayit.Keys, notlar, ct);
        var sonuc = new Dictionary<string, List<(string Kb, DateTime? Tarih)>>(StringComparer.OrdinalIgnoreCase);
        foreach (var (id, l) in kayit)
            if (ad.TryGetValue(id, out var h)) { if (!sonuc.TryGetValue(h, out var x)) sonuc[h] = x = []; x.AddRange(l); }
        log.LogInformation("UCMDB hotfix: {Satir} KB satırı, {Kok} kök, {Sunucu} sunucu adı", satir, kayit.Count, sonuc.Count);
        return new UcmdbHotfix(sonuc, DateTime.Now, satir, sonuc.Count,
            $"{satir:N0} KB kaydı · {kayit.Count:N0} sunucu kimliği · adı bulunan {sonuc.Count:N0} ({string.Join(", ", notlar)})");
    }

    // kök kimlik (A_ROOT_CONTAINER, büyük harf onaltılık) → sunucu kısa adı (küçük harf): düğüm tabloları (Ucmdb:DugumTablolari; A_NAME / A_PRIMARY_DNS_NAME, IP biçimli ad atılır)
    async Task<Dictionary<string, string>> KokAdlariAsync(OracleConnection c, Sema0 s, ICollection<string> kokler, List<string> notlar, CancellationToken ct)
    {
        var aranan = kokler as ISet<string> ?? new HashSet<string>(kokler, StringComparer.OrdinalIgnoreCase);
        var dugumAd = C.GetSection("DugumTablolari").Get<string[]>() is { Length: > 0 } dt ? dt.Select(Ad).ToList() :
            ["CDM_NT_1", "CDM_NODE_1", "CDM_HOST_NODE_1", "CDM_COMPUTER_1", "CDM_HOST_1", "CDM_UNIX_1"];
        var ad = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var t in dugumAd.Where(s.Kolon.ContainsKey))
        {
            if (ad.Count >= aranan.Count && aranan.All(ad.ContainsKey)) break;
            var kol = s.Kolon[t];
            var adKol = new[] { "A_NAME", "A_PRIMARY_DNS_NAME" }.Where(kol.ContainsKey).ToList();
            if (adKol.Count == 0 || !kol.ContainsKey(s.Id)) continue;
            string idSec = kol[s.Id] == "RAW" ? $"RAWTOHEX({s.Id})" : $"UPPER({s.Id})";
            try
            {
                using var cmd = c.CreateCommand();
                cmd.CommandText = $"SELECT {idSec}, {string.Join(", ", adKol)} FROM {Sema}.{t}";
                cmd.CommandTimeout = Math.Max(SorguSn, 300);
                using var r = await cmd.ExecuteReaderAsync(ct);
                int n = 0;
                while (await r.ReadAsync(ct))
                {
                    if (r.IsDBNull(0)) continue;
                    var id = Deger(r.GetValue(0)).ToUpperInvariant();
                    if (!aranan.Contains(id) || ad.ContainsKey(id)) continue;
                    for (int i = 1; i <= adKol.Count; i++)
                        if (!r.IsDBNull(i) && Deger(r.GetValue(i)).Trim() is { Length: > 0 } v && !_ipRx.IsMatch(v))
                        { ad[id] = v.Split('.')[0].ToLowerInvariant(); n++; break; }
                }
                notlar.Add($"{t}: {n:N0}");
            }
            catch (Exception ex) when (ex is not OperationCanceledException) { notlar.Add($"{t}: okunamadı ({ex.Message})"); }
        }
        return ad;
    }

    // SÜRÜM KONTROL (Surum.cs; kullanıcı: "ucmdb kaynak olmaz mı"): CDM_INSTALLED_SOFTWARE_1'de adında kelimelerden biri geçen kurulumlar — Windows programlar listesi ve
    // Linux rpm / deb paketleri (canlı dökümde A_VERSION "12.5.6.25941300" / "1.59-5.el9.noarch", A_FILE_SYSTEM_PATH, A_DISCOVERED_VENDOR, A_INSTALLATION_DATE epoch ms).
    // LIKE baştaki joker yüzünden tam tarama (~3,25 milyon satır) — ürün başına çağrılır, Ucmdb:YazilimSorguSaniye=300. YALNIZ OKUR.
    public record UcmdbYazilim(string Host, string Ad, string? Surum, string? Yol, string? Uretici, DateTime? Tarih);
    public async Task<(List<UcmdbYazilim> L, string Not)> YazilimAsync(IReadOnlyCollection<string> kelimeler, CancellationToken ct)
    {
        if (!Acik) throw new InvalidOperationException("UCMDB tanımlı değil (Ucmdb:Baglanti).");
        var kel = kelimeler.Select(k => Regex.Replace(k.ToLowerInvariant(), @"[^a-z0-9.+ \-]", "").Trim()).Where(k => k.Length >= 2).Distinct().ToList();
        if (kel.Count == 0) return ([], "aranacak kelime yok");
        using var c = await AcAsync(ct);
        var s = await SemaAsync(c, ct);
        string yt = Ad(C["YazilimTablosu"] ?? "CDM_INSTALLED_SOFTWARE_1");
        if (!s.Kolon.TryGetValue(yt, out var yk)) throw new InvalidOperationException($"{Sema}.{yt} bulunamadı.");
        string? ust = new[] { "A_ROOT_CONTAINER", "INLINE_COMPOSITION_END1" }.FirstOrDefault(yk.ContainsKey);
        if (ust == null || !yk.ContainsKey(s.AdK)) throw new InvalidOperationException($"{yt}: A_ROOT_CONTAINER / A_NAME kolonu yok.");
        string ustSec = yk[ust] == "RAW" ? $"RAWTOHEX({ust})" : $"UPPER({ust})";
        string K(string a) => yk.ContainsKey(a) ? a : "NULL";
        var kayit = new List<(string Kok, string Ad, string? Surum, string? Yol, string? Uretici, DateTime? Tarih)>();
        using (var cmd = c.CreateCommand())
        {
            cmd.CommandText = $"SELECT {ustSec}, {s.AdK}, {K("A_VERSION")}, {K("A_FILE_SYSTEM_PATH")}, {K("A_DISCOVERED_VENDOR")}, {K("A_INSTALLATION_DATE")} FROM {Sema}.{yt} WHERE "
                + string.Join(" OR ", kel.Select(k => $"LOWER({s.AdK}) LIKE '%{k}%'"));
            cmd.CommandTimeout = Math.Max(SorguSn, C.GetValue("YazilimSorguSaniye", 300));
            cmd.FetchSize = 4 * 1024 * 1024;
            using var r = await cmd.ExecuteReaderAsync(ct);
            string? D(int i) => r.IsDBNull(i) ? null : Deger(r.GetValue(i)).Trim() is { Length: > 0 } v ? v : null;
            while (await r.ReadAsync(ct))
            {
                if (D(0) is not { } kok || D(1) is not { } adv) continue;
                DateTime? t = double.TryParse(D(5), System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out var ms) && ms > 0
                    ? DateTimeOffset.FromUnixTimeMilliseconds((long)ms).LocalDateTime : null;
                kayit.Add((kok.ToUpperInvariant(), adv, D(2), D(3), D(4), t));
            }
        }
        var notlar = new List<string>();
        var ad = await KokAdlariAsync(c, s, kayit.Select(x => x.Kok).ToHashSet(StringComparer.OrdinalIgnoreCase), notlar, ct);
        var l = kayit.Where(x => ad.ContainsKey(x.Kok)).Select(x => new UcmdbYazilim(ad[x.Kok], x.Ad, x.Surum, x.Yol, x.Uretici, x.Tarih)).ToList();
        return (l, $"{kayit.Count:N0} kayıt · adı bulunan sunucu kaydı {l.Count:N0} ({string.Join(", ", notlar)})");
    }
}
