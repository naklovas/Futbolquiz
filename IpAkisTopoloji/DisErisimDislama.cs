using Microsoft.Data.SqlClient;

// ---------------------------------------------------------------------------
// Dış erişim · DIŞLAMALAR ve İŞLEM GEÇMİŞİ (partial DisErisimService)
//  - Dışlama (kullanıcı: "segment girebileyim, IP girebileyim, onlar da dışlansın"; wwwroot/disdislama.html): DF_DIS_ERISIM_DISLAMA, tür segment | ip (IP ya da CIDR).
//    ListeAsync servis / engel satırına `Dislama` (neden) yazar; sayfa varsayılan gizler, alarm bandı / AI risk / görüşme / exe yorumu almaz. Veri silinmez.
//  - İşlem geçmişi (kullanıcı: "uygulamayı bir servis kullanacak; kimin ne yaptığı yazılı olmalı — şu kişi incelemeye gönderdi, bu kişi sorun yok işaretledi,
//    şu kişi tekrar taradı, tarama zamanı"): DF_DIS_ERISIM_ISLEM. Yazma hatası işi bozmaz (tablo yoksa log uyarısı).
// ---------------------------------------------------------------------------
sealed partial class DisErisimService
{
    string TIslem => Tablo("Islem", "dbo.DF_DIS_ERISIM_ISLEM");

    // ---------------- dışlama ----------------
    public Task<List<DeDislama>> DislamalarAsync(CancellationToken ct) => EkOkuAsync($"""
        SELECT ID, TUR, ANAHTAR, NOT_METNI, KULLANICI, TARIH FROM {TDislama} WHERE AKTIF = 1 ORDER BY TARIH DESC
        """, r => new DeDislama(r.GetInt32(0), r.GetString(1), r.GetString(2), St(r, 3), St(r, 4), r.GetDateTime(5)), ct);

    public async Task<int> DislamaEkleAsync(DeDislamaIstek istek, string kim, CancellationToken ct)
    {
        string tur = istek.Tur is "segment" or "ip" ? istek.Tur : throw new InvalidOperationException("Tür segment ya da ip olmalı.");
        string anahtar = (istek.Anahtar ?? "").Trim();
        if (anahtar.Length == 0 || anahtar.Length > 200) throw new InvalidOperationException("Segment adı / IP boş.");
        if (tur == "ip" && Cidr(anahtar) == null) throw new InvalidOperationException("Geçersiz IP ya da CIDR: " + anahtar + " (ör. 10.1.2.3 ya da 10.1.2.0/24)");
        var varOlan = (await EkOkuAsync($"SELECT ID FROM {TDislama} WHERE AKTIF = 1 AND TUR = @t AND ANAHTAR = @a", r => r.GetInt32(0), ct, ("@t", tur), ("@a", anahtar))).FirstOrDefault();
        if (varOlan > 0) return varOlan;
        string? not = istek.Not is { Length: > 0 } n ? (n.Length > 1000 ? n[..1000] : n) : null;
        int id = (await EkOkuAsync($"""
            INSERT INTO {TDislama} (TUR, ANAHTAR, NOT_METNI, KULLANICI) OUTPUT inserted.ID VALUES (@t, @a, @n, @k)
            """, r => r.GetInt32(0), ct, ("@t", tur), ("@a", anahtar), ("@n", not), ("@k", kim)))[0];
        await IslemYazAsync(kim, "dislama-ekle", $"{tur}:{anahtar}", not, ct);
        return id;
    }

    public async Task DislamaKaldirAsync(int id, string kim, CancellationToken ct)
    {
        var d = (await EkOkuAsync($"SELECT TUR, ANAHTAR FROM {TDislama} WHERE ID = @id AND AKTIF = 1", r => (r.GetString(0), r.GetString(1)), ct, ("@id", id))).FirstOrDefault();
        if (d == default) throw new InvalidOperationException("Kayıt bulunamadı ya da zaten geri alınmış.");
        await EkYazAsync($"UPDATE {TDislama} SET AKTIF = 0, KALDIRAN = @k, KALDIRMA = SYSDATETIME() WHERE ID = @id AND AKTIF = 1", ct, ("@k", kim), ("@id", id));
        await IslemYazAsync(kim, "dislama-kaldir", $"{d.Item1}:{d.Item2}", null, ct);
    }

    // ListeAsync çağırır: tablo yoksa (betik çalışmamış) dışlama yok sayılır
    async Task<List<DeDislama>> DislamalarSessizAsync(CancellationToken ct)
    {
        try { return await DislamalarAsync(ct); }
        catch (Exception ex) when (ex is InvalidOperationException or SqlException) { return []; }
    }

    // Servisin dışlanma nedeni (yoksa null): IP / CIDR, sonra segment adı (büyük / küçük harf fark etmez)
    internal static string? DislamaNedeni(List<DeDislama> l, string ip, string? segment)
    {
        if (l.Count == 0) return null;
        uint? u = NessusService.IpSayi(ip);
        foreach (var d in l.Where(d => d.Tur == "ip"))
            if (Cidr(d.Anahtar) is { } c && u is uint v && (v & c.Maske) == c.Ag) return $"IP {d.Anahtar}";
        foreach (var d in l.Where(d => d.Tur == "segment"))
            if (segment != null && string.Equals(segment.Trim(), d.Anahtar, StringComparison.OrdinalIgnoreCase)) return $"segment {d.Anahtar}";
        return null;
    }

    static (uint Ag, uint Maske)? Cidr(string s)
    {
        var p = s.Trim().Split('/');
        if (NessusService.IpSayi(p[0]) is not uint ip) return null;
        int n = 32;
        if (p.Length == 2 && (!int.TryParse(p[1], out n) || n < 0 || n > 32)) return null;
        if (p.Length > 2) return null;
        uint m = n == 0 ? 0 : uint.MaxValue << (32 - n);
        return (ip & m, m);
    }

    // ---------------- işlem geçmişi ----------------
    public async Task IslemYazAsync(string? kim, string islem, string? hedef, string? detay, CancellationToken ct = default)
    {
        try
        {
            await EkYazAsync($"INSERT INTO {TIslem} (KULLANICI, ISLEM, HEDEF, DETAY) VALUES (@k, @i, @h, @d)", ct,
                ("@k", kim), ("@i", islem), ("@h", hedef is { Length: > 200 } h ? h[..200] : hedef), ("@d", detay is { Length: > 2000 } dt ? dt[..2000] : detay));
        }
        catch (Exception ex) when (ex is not OperationCanceledException) { log.LogWarning("Dış erişim işlem geçmişi yazılamadı ({Islem} {Hedef}): {M}", islem, hedef, ex.Message); }
    }

    // hedef (ip:port) verilirse: o servis + sunucu IP'si + segmenti için yapılanlar ve tüm listeyi etkileyen işlemler (risk taraması)
    public Task<List<DeIslem>> IslemlerAsync(string? hedef, string? segment, int gun, int max, CancellationToken ct) => EkOkuAsync($"""
        SELECT TOP (@n) ID, TARIH, KULLANICI, ISLEM, HEDEF, DETAY FROM {TIslem}
        WHERE TARIH >= DATEADD(DAY, -@g, SYSDATETIME()) {(hedef is { Length: > 0 } ? "AND HEDEF IN (@h, @hip, @hsun, @hseg, 'tum')" : "")}
        ORDER BY TARIH DESC, ID DESC
        """, r => new DeIslem(Convert.ToInt64(r.GetValue(0)), r.GetDateTime(1), St(r, 2), r.GetString(3), St(r, 4), St(r, 5)), ct,
        ("@n", Math.Clamp(max, 1, 5000)), ("@g", Math.Clamp(gun, 1, 3650)), ("@h", hedef ?? ""), ("@hip", "ip:" + (hedef ?? "").Split(':')[0]),
        ("@hsun", "sunucu:" + (hedef ?? "").Split(':')[0]), ("@hseg", "segment:" + (segment ?? "")));
}

record DeDislama(int Id, string Tur, string Anahtar, string? Not, string? Kullanici, DateTime Tarih);
record DeDislamaIstek(string? Tur, string? Anahtar, string? Not);
record DeIslem(long Id, DateTime Tarih, string? Kullanici, string Islem, string? Hedef, string? Detay);
