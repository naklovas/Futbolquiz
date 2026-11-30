using System.Text;
using System.Text.Json;

// ---------------------------------------------------------------------------
// Dış erişim İNCELEME (wwwroot/disinceleme.html; kullanıcı: "dış erişim inceleme ekranı yap, incelemeye taşı dediklerim orada biriksin, AI yorumları vs gitsin").
// DF_DIS_ERISIM_INCELEME (IP + port başına tek kayıt) + DF_DIS_ERISIM_INCELEME_OLAY (biriken geçmiş: taşındı, not, durum, ai-risk, ai-exe, gorusme) —
// sql/dis_erisim_inceleme.sql. Taşırken servisin o anki bilgileri (SERVIS_OZET JSON), AI risk değerlendirmesi, exe yorumu ve o servisle yapılan AI görüşmesi
// olay olarak yazılır; tekrar taşınırsa aynı kayda eklenir (aynı AI yorumu ikinci kez yazılmaz).
// ---------------------------------------------------------------------------
record DeInceleme(int Id, string Ip, int Port, string Durum, string? Baslik, string? Ekleyen, DateTime Ekleme, string? Guncelleyen, DateTime? Guncelleme,
    int OlaySayisi, string? SonNot, DateTime? SonOlay);
record DeOlay(int Id, DateTime Tarih, string? Kullanici, string Tur, string? Metin);
record DeTasiIstek(string Ip, int Port, string? Not, List<DeSohbetMesaj>? Gorusme);
record DeOlayIstek(string? Not, string? Durum, List<DeSohbetMesaj>? Gorusme);

sealed partial class DisErisimService
{
    public static readonly string[] IncelemeDurumlari = ["Açık", "İnceleniyor", "Risk kabul", "Yanlış alarm", "Kapatıldı"];
    static readonly JsonSerializerOptions _js = new(JsonSerializerDefaults.Web) { Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    static string RiskMetin(DeRisk r) => $"{r.Seviye.ToUpperInvariant()}{(r.Puan is { } p ? $" · {p}/100" : "")} — {r.Gerekce}{(r.Oneri is { Length: > 0 } o ? " · Öneri: " + o : "")}";

    public async Task<int> TasiAsync(DeTasiIstek istek, string kim, CancellationToken ct)
    {
        var l = await ListeAsync(14, ct);
        var x = l.Servisler.FirstOrDefault(s => s.Ip == istek.Ip && s.Port == istek.Port) ?? throw new InvalidOperationException("Servis bulunamadı.");
        string baslik = string.Join(" · ", new[] { x.Uygulama ?? "ERT'de yok", x.ErtSunucu ?? x.Sunucu, x.Segment, x.Kurum }.Where(v => !string.IsNullOrWhiteSpace(v)));
        string ozet = JsonSerializer.Serialize(x, _js);
        var id = (await EkOkuAsync($"""
            MERGE {TInceleme} AS t USING (SELECT @ip AS IP, @p AS PORT) AS s ON t.IP = s.IP AND t.PORT = s.PORT
            WHEN MATCHED THEN UPDATE SET SERVIS_OZET = @oz, BASLIK = @b, GUNCELLEYEN = @k, GUNCELLEME = SYSDATETIME(),
                DURUM = CASE WHEN t.DURUM IN (N'Kapatıldı', N'Yanlış alarm') THEN N'Açık' ELSE t.DURUM END
            WHEN NOT MATCHED THEN INSERT (IP, PORT, DURUM, BASLIK, SERVIS_OZET, EKLEYEN) VALUES (@ip, @p, N'Açık', @b, @oz, @k)
            OUTPUT inserted.ID, $action;
            """, r => (r.GetInt32(0), r.GetString(1)), ct, ("@ip", x.Ip), ("@p", x.Port), ("@oz", ozet), ("@b", baslik), ("@k", kim)))[0];
        var son = (await EkOkuAsync($"""
            SELECT TUR, METIN FROM {TOlay} o WHERE INCELEME_ID = @id AND ID = (SELECT MAX(ID) FROM {TOlay} WHERE INCELEME_ID = @id AND TUR = o.TUR)
            """, r => (r.GetString(0), St(r, 1)), ct, ("@id", id.Item1))).ToDictionary(v => v.Item1, v => v.Item2);
        async Task Olay(string tur, string? metin)
        {
            if (string.IsNullOrWhiteSpace(metin)) return;
            if (tur is "ai-risk" or "ai-exe" && son.GetValueOrDefault(tur) == metin) return;   // aynı AI yorumu ikinci kez yazılmaz
            await EkYazAsync($"INSERT INTO {TOlay} (INCELEME_ID, KULLANICI, TUR, METIN) VALUES (@id, @k, @t, @m)", ct, ("@id", id.Item1), ("@k", kim), ("@t", tur), ("@m", metin));
        }
        await Olay("tasindi", (id.Item2 == "INSERT" ? "İncelemeye taşındı" : "Yeniden incelemeye taşındı") + (istek.Not is { Length: > 0 } n ? ": " + n.Trim() : ""));
        try { if ((await RisklerAsync(ct)).FirstOrDefault(r => r.Ip == x.Ip && r.Port == x.Port) is { } risk) await Olay("ai-risk", RiskMetin(risk)); }
        catch (InvalidOperationException) { }
        await Olay("ai-exe", ExeAiMetin(x.Exe));
        if (istek.Gorusme is { Count: > 0 } g) await Olay("gorusme", JsonSerializer.Serialize(g, _js));
        await IslemYazAsync(kim, "inceleme-tasi", $"{istek.Ip}:{istek.Port}", istek.Not is { Length: > 0 } tn ? "not: " + tn : null, ct);
        return id.Item1;
    }

    public Task<List<DeInceleme>> IncelemelerAsync(CancellationToken ct) => EkOkuAsync($"""
        SELECT i.ID, i.IP, i.PORT, i.DURUM, i.BASLIK, i.EKLEYEN, i.EKLEME, i.GUNCELLEYEN, i.GUNCELLEME,
               (SELECT COUNT(*) FROM {TOlay} WHERE INCELEME_ID = i.ID),
               (SELECT TOP 1 METIN FROM {TOlay} WHERE INCELEME_ID = i.ID AND TUR IN ('not', 'tasindi') ORDER BY ID DESC),
               (SELECT MAX(TARIH) FROM {TOlay} WHERE INCELEME_ID = i.ID)
        FROM {TInceleme} i ORDER BY COALESCE(i.GUNCELLEME, i.EKLEME) DESC
        """, r => new DeInceleme(r.GetInt32(0), r.GetString(1), r.GetInt32(2), r.GetString(3), St(r, 4), St(r, 5), r.GetDateTime(6), St(r, 7), Dt(r, 8),
        r.GetInt32(9), St(r, 10), Dt(r, 11)), ct);

    public async Task<object> IncelemeAsync(int id, CancellationToken ct)
    {
        var i = (await IncelemelerAsync(ct)).FirstOrDefault(v => v.Id == id) ?? throw new InvalidOperationException("İnceleme kaydı bulunamadı.");
        var olaylar = await EkOkuAsync($"SELECT ID, TARIH, KULLANICI, TUR, METIN FROM {TOlay} WHERE INCELEME_ID = @id ORDER BY ID",
            r => new DeOlay(r.GetInt32(0), r.GetDateTime(1), St(r, 2), r.GetString(3), St(r, 4)), ct, ("@id", id));
        string? ozet = (await EkOkuAsync($"SELECT SERVIS_OZET FROM {TInceleme} WHERE ID = @id", r => St(r, 0), ct, ("@id", id))).FirstOrDefault();
        DeServis? simdi = null; DeRisk? risk = null;
        try { simdi = (await ListeAsync(14, ct)).Servisler.FirstOrDefault(s => s.Ip == i.Ip && s.Port == i.Port); } catch (Exception ex) when (ex is not OperationCanceledException) { }
        try { risk = (await RisklerAsync(ct)).FirstOrDefault(r => r.Ip == i.Ip && r.Port == i.Port); } catch (InvalidOperationException) { }
        return new { inceleme = i, olaylar, tasindigindaki = ozet is null ? (JsonElement?)null : JsonDocument.Parse(ozet).RootElement, simdi, risk, durumlar = IncelemeDurumlari };
    }

    public async Task OlayEkleAsync(int id, DeOlayIstek istek, string kim, CancellationToken ct)
    {
        var i = (await EkOkuAsync($"SELECT DURUM FROM {TInceleme} WHERE ID = @id", r => r.GetString(0), ct, ("@id", id))).FirstOrDefault()
            ?? throw new InvalidOperationException("İnceleme kaydı bulunamadı.");
        var olaylar = new List<(string Tur, string Metin)>();
        if (istek.Durum is { Length: > 0 } d && d != i)
        {
            if (!IncelemeDurumlari.Contains(d)) throw new InvalidOperationException("Geçersiz durum: " + d);
            await EkYazAsync($"UPDATE {TInceleme} SET DURUM = @d WHERE ID = @id", ct, ("@d", d), ("@id", id));
            olaylar.Add(("durum", $"{i} → {d}"));
        }
        if (istek.Not is { Length: > 0 } n && n.Trim().Length > 0) olaylar.Add(("not", n.Trim().Length > 8000 ? n.Trim()[..8000] : n.Trim()));
        if (istek.Gorusme is { Count: > 0 } g) olaylar.Add(("gorusme", JsonSerializer.Serialize(g, _js)));
        if (olaylar.Count == 0) throw new InvalidOperationException("Eklenecek bir şey yok (not, durum ya da görüşme).");
        foreach (var (t, m) in olaylar)
            await EkYazAsync($"INSERT INTO {TOlay} (INCELEME_ID, KULLANICI, TUR, METIN) VALUES (@id, @k, @t, @m)", ct, ("@id", id), ("@k", kim), ("@t", t), ("@m", m));
        await EkYazAsync($"UPDATE {TInceleme} SET GUNCELLEYEN = @k, GUNCELLEME = SYSDATETIME() WHERE ID = @id", ct, ("@k", kim), ("@id", id));
        var ipp = (await EkOkuAsync($"SELECT IP, PORT FROM {TInceleme} WHERE ID = @id", r => $"{r.GetString(0)}:{r.GetInt32(1)}", ct, ("@id", id))).FirstOrDefault();
        foreach (var (t, m) in olaylar)
            await IslemYazAsync(kim, "inceleme-" + t, ipp, t == "gorusme" ? "AI görüşmesi kaydedildi" : m, ct);
    }

    // AI görüşmesinde inceleme bağlamı: taşındığındaki servis bilgisi (listede artık yoksa) + biriken geçmiş (son 30 olay; görüşmeler kısaltılır)
    async Task<string> IncelemeBaglamAsync(int id, bool servisListede, CancellationToken ct)
    {
        var sb = new StringBuilder();
        if (!servisListede)
            sb.AppendLine("TAŞINDIĞI ANDAKİ SERVİS BİLGİSİ (servis şu an listede değil): " +
                (await EkOkuAsync($"SELECT SERVIS_OZET FROM {TInceleme} WHERE ID = @id", r => St(r, 0), ct, ("@id", id))).FirstOrDefault());
        var olaylar = await EkOkuAsync($"SELECT TOP 30 TARIH, KULLANICI, TUR, METIN FROM {TOlay} WHERE INCELEME_ID = @id ORDER BY ID DESC",
            r => (r.GetDateTime(0), St(r, 1), r.GetString(2), St(r, 3)), ct, ("@id", id));
        if (olaylar.Count > 0)
        {
            sb.AppendLine("İNCELEME GEÇMİŞİ (eskiden yeniye; ekipteki kişilerin notları ve kararları):");
            foreach (var (t, k, tur, m) in olaylar.AsEnumerable().Reverse())
            {
                string metin = tur == "gorusme" ? "(AI görüşmesi) " + GorusmeOzet(m) : m ?? "";
                sb.AppendLine($"- {t:dd.MM.yyyy HH:mm} {k} [{tur}]: {(metin.Length > 600 ? metin[..600] + "…" : metin)}");
            }
        }
        return sb.ToString();
    }
    static string GorusmeOzet(string? json)
    {
        try
        {
            var l = JsonSerializer.Deserialize<List<DeSohbetMesaj>>(json ?? "[]", _js) ?? [];
            return string.Join(" / ", l.Select(m => (m.Rol == "user" ? "Soru: " : "Cevap: ") + (m.Metin.Length > 200 ? m.Metin[..200] + "…" : m.Metin)));
        }
        catch (JsonException) { return json ?? ""; }
    }

    // ---- "Sorun yok" (kullanıcı: "alarm listesi çok uzuyor, segmentlere ayır; segment ya da sunucu bazında sorun yok diyebileyim"; "sonra da o segment ya da sunucudan
    // alarm gelmesin"): DF_DIS_ERISIM_ONAY — aktif kayıt o segmentin / sunucunun TÜM servislerini (sonradan görülenler dahil) alarm bandından düşürür; geri alınana kadar.
    public Task<List<DeOnay>> OnaylarAsync(CancellationToken ct) => EkOkuAsync($"""
        SELECT ID, TUR, ANAHTAR, NOT_METNI, KULLANICI, TARIH FROM {TOnay} WHERE AKTIF = 1 ORDER BY TARIH DESC
        """, r => new DeOnay(r.GetInt32(0), r.GetString(1), r.GetString(2), St(r, 3), St(r, 4), r.GetDateTime(5)), ct);

    public async Task<int> OnayEkleAsync(DeOnayIstek istek, string kim, CancellationToken ct)
    {
        string tur = istek.Tur is "segment" or "sunucu" ? istek.Tur : throw new InvalidOperationException("Tür segment ya da sunucu olmalı.");
        string anahtar = (istek.Anahtar ?? "").Trim();
        if (anahtar.Length == 0 || anahtar.Length > 200) throw new InvalidOperationException("Segment adı / IP boş.");
        if (tur == "sunucu" && !LookupQuery.TryParseIpv4(anahtar, out _)) throw new InvalidOperationException("Geçersiz IP: " + anahtar);
        var varOlan = (await EkOkuAsync($"SELECT ID FROM {TOnay} WHERE AKTIF = 1 AND TUR = @t AND ANAHTAR = @a", r => r.GetInt32(0), ct, ("@t", tur), ("@a", anahtar))).FirstOrDefault();
        if (varOlan > 0) return varOlan;
        int yeni = (await EkOkuAsync($"""
            INSERT INTO {TOnay} (TUR, ANAHTAR, NOT_METNI, KULLANICI) OUTPUT inserted.ID VALUES (@t, @a, @n, @k)
            """, r => r.GetInt32(0), ct, ("@t", tur), ("@a", anahtar), ("@n", istek.Not is { Length: > 0 } n ? (n.Length > 1000 ? n[..1000] : n) : null), ("@k", kim)))[0];
        await IslemYazAsync(kim, "sorunyok-ekle", $"{tur}:{anahtar}", istek.Not, ct);
        return yeni;
    }

    public async Task OnayKaldirAsync(int id, string kim, CancellationToken ct)
    {
        var o = (await EkOkuAsync($"SELECT TUR, ANAHTAR FROM {TOnay} WHERE ID = @id", r => $"{r.GetString(0)}:{r.GetString(1)}", ct, ("@id", id))).FirstOrDefault();
        if (await EkYazAsync($"UPDATE {TOnay} SET AKTIF = 0, KALDIRAN = @k, KALDIRMA = SYSDATETIME() WHERE ID = @id AND AKTIF = 1", ct, ("@k", kim), ("@id", id)) == 0)
            throw new InvalidOperationException("Kayıt bulunamadı ya da zaten geri alınmış.");
        await IslemYazAsync(kim, "sorunyok-kaldir", o, null, ct);
    }
}

record DeOnay(int Id, string Tur, string Anahtar, string? Not, string? Kullanici, DateTime Tarih);
record DeOnayIstek(string? Tur, string? Anahtar, string? Not);
