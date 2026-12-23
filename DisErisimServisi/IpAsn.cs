using System.Data;
using System.IO.Compression;
using System.Net;
using Microsoft.Data.SqlClient;

namespace DisErisimServisi;

// IP → ASN TOPLU VERİ (kullanıcı: "dosyayı alalım, çok iyi fikir"; 30 günde ~4 milyon dış IP, RDAP tek tek bitmez): IpKurum:AsnUrl (varsayılan iptoasn.com ip2asn-v4.tsv.gz,
// günlük güncellenen, herkese açık; satır: başlangıç IP, bitiş IP, AS no, ülke, AS adı — sekmeyle) proxy üzerinden (IpKurum:Proxy, RDAP ile aynı Handler) indirilir, AS 0
// ("Not routed") atılır, DF_IP_ASN'a (IpAkisTopoloji/sql/ip_asn.sql) tek transaction'da TRUNCATE + SqlBulkCopy. Servis açılışında tablo boşsa ya da IpKurum:AsnGun=1 günden eskiyse,
// sonra her gün (AsnZamanlayici). IpKurum:AsnAcik=false kapatır. Elle: --asn. DeltaFlow yalnız okur (dış erişim panelinde her dış IP için AS adı · ülke).
sealed partial class Tarayici
{
    public bool AsnAcik => K.GetValue("AsnAcik", true);
    string AsnTablo => K["AsnTablo"] is { Length: > 0 } x && System.Text.RegularExpressions.Regex.IsMatch(x, @"^[A-Za-z0-9_.\[\]]+$") ? x : "dbo.DF_IP_ASN";

    // Tablo boş ya da eskiyse (zorla=true: her durumda) indirip yükler
    public async Task AsnYukleAsync(bool zorla, CancellationToken ct)
    {
        await using (var c = new SqlConnection(Baglanti))
        {
            await c.OpenAsync(ct);
            try
            {
                await using var cmd = new SqlCommand($"SELECT COUNT_BIG(*), MAX(YUKLEME) FROM {AsnTablo}", c) { CommandTimeout = 120 };
                await using var r = await cmd.ExecuteReaderAsync(ct);
                await r.ReadAsync(ct);
                long n = r.GetInt64(0); DateTime? son = r.IsDBNull(1) ? null : r.GetDateTime(1);
                if (!zorla && n > 0 && son > DateTime.Now.AddDays(-Math.Max(0.5, K.GetValue("AsnGun", 1.0))))
                { log.LogInformation("IP ASN: tablo güncel ({N} aralık, {S:dd.MM HH:mm}), indirilmedi", n, son); return; }
            }
            catch (SqlException ex) when (ex.Number == 208) { log.LogWarning("IP ASN: {T} yok — IpAkisTopoloji/sql/ip_asn.sql betiğini çalıştırın; atlandı", AsnTablo); return; }
        }
        string url = K["AsnUrl"] is { Length: > 0 } u ? u : "https://iptoasn.com/data/ip2asn-v4.tsv.gz";
        var sw = System.Diagnostics.Stopwatch.StartNew();
        // DOSYA YOLU (kullanıcı: "prod'dan çıkamıyorum"): AsnUrl http(s) değilse yerel / paylaşım yolu (C:\Veri\ip2asn-v4.tsv.gz, \\sunucu\pay\…) — dosyayı
        // internete çıkan bir makinede indirip oraya koymak yeterli; tablo güncelliği (AsnGun) yine kontrol edilir, dosya tarihi logda
        bool dosya = !url.StartsWith("http://", StringComparison.OrdinalIgnoreCase) && !url.StartsWith("https://", StringComparison.OrdinalIgnoreCase);
        using var http = dosya ? null : new HttpClient(Handler()) { Timeout = TimeSpan.FromMinutes(10) };
        http?.DefaultRequestHeaders.UserAgent.ParseAdd("DeltaFlow-ASN/1.0");
        using var yanit = dosya ? null : await http!.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct);
        if (dosya)
        {
            if (!File.Exists(url)) throw new FileNotFoundException($"IP ASN dosyası bulunamadı: {url}");
            log.LogInformation("IP ASN: dosyadan okunuyor {U} (dosya tarihi {T:dd.MM.yyyy HH:mm})", url, File.GetLastWriteTime(url));
        }
        else
        {
            log.LogInformation("IP ASN: indiriliyor {U}{P}", url, K["Proxy"] is { Length: > 0 } px ? $" · proxy {px}" : "");
            yanit!.EnsureSuccessStatusCode();
        }
        await using var ham = dosya ? File.OpenRead(url) : await yanit!.Content.ReadAsStreamAsync(ct);
        Stream akis = url.EndsWith(".gz", StringComparison.OrdinalIgnoreCase) ? new GZipStream(ham, CompressionMode.Decompress) : ham;
        using var okuyucu = new StreamReader(akis, System.Text.Encoding.UTF8);

        var dt = new DataTable();
        dt.Columns.Add("BAS", typeof(long)); dt.Columns.Add("BIT", typeof(long)); dt.Columns.Add("ASN", typeof(int));
        dt.Columns.Add("ULKE", typeof(string)); dt.Columns.Add("AD", typeof(string)); dt.Columns.Add("YUKLEME", typeof(DateTime));
        var simdi = DateTime.Now;
        long toplam = 0, atlanan = 0;
        await using var c2 = new SqlConnection(Baglanti);
        await c2.OpenAsync(ct);
        await using var tx = (SqlTransaction)await c2.BeginTransactionAsync(ct);
        await using (var cmd = new SqlCommand($"TRUNCATE TABLE {AsnTablo}", c2, tx)) await cmd.ExecuteNonQueryAsync(ct);
        using var bc = new SqlBulkCopy(c2, SqlBulkCopyOptions.TableLock, tx) { DestinationTableName = AsnTablo, BulkCopyTimeout = 600, BatchSize = 50000 };
        foreach (DataColumn col in dt.Columns) bc.ColumnMappings.Add(col.ColumnName, col.ColumnName);
        string? satir;
        while ((satir = await okuyucu.ReadLineAsync(ct)) != null)
        {
            var p = satir.Split('\t');
            if (p.Length < 5 || !int.TryParse(p[2], out int asn) || asn == 0 || Sayi(p[0]) is not { } b || Sayi(p[1]) is not { } e || e < b) { atlanan++; continue; }
            static string? Kes(string s, int m) { s = s.Trim(); return s.Length == 0 || s == "None" ? null : s.Length > m ? s[..m] : s; }
            dt.Rows.Add(b, e, asn, Kes(p[3], 10), Kes(p[4], 300), simdi);
            if (dt.Rows.Count >= 50000) { await bc.WriteToServerAsync(dt, ct); toplam += dt.Rows.Count; dt.Clear(); }
        }
        if (dt.Rows.Count > 0) { await bc.WriteToServerAsync(dt, ct); toplam += dt.Rows.Count; }
        if (toplam < 1000) throw new InvalidOperationException($"IP ASN: dosyada yalnız {toplam} geçerli satır var (biçim beklenen değil?) — yükleme geri alındı");
        await tx.CommitAsync(ct);
        log.LogInformation("IP ASN: {N} aralık yüklendi ({A} satır atlandı: AS 0 / biçimsiz), {Sn:0} sn", toplam, atlanan, sw.Elapsed.TotalSeconds);
    }
}

// Servis açılıştan IpKurum:AsnIlkDakika=1 dk sonra (tablo boş / eskiyse indirir), sonra her IpKurum:AsnSaat=24 saatte bir
sealed class AsnZamanlayici(Tarayici t, IConfiguration cfg, ILogger<AsnZamanlayici> log) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        try { await Task.Delay(TimeSpan.FromMinutes(cfg.GetValue("IpKurum:AsnIlkDakika", 1.0)), ct); } catch (OperationCanceledException) { return; }
        while (!ct.IsCancellationRequested)
        {
            if (t.AsnAcik)
                try { await t.AsnYukleAsync(false, ct); }
                catch (OperationCanceledException) when (ct.IsCancellationRequested) { return; }
                catch (Exception ex) { log.LogError(ex, "IP ASN yüklenemedi (sonraki turda yeniden denenir; elle: --asn)"); }
            try { await Task.Delay(TimeSpan.FromHours(Math.Max(1, cfg.GetValue("IpKurum:AsnSaat", 24.0))), ct); } catch (OperationCanceledException) { return; }
        }
    }
}
