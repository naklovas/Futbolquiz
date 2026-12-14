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
