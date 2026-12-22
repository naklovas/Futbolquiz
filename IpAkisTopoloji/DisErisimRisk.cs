using Microsoft.Data.SqlClient;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

// ---------------------------------------------------------------------------
// İnternetten erişilen servisler · AI RİSK TARAMASI (kullanıcı: "AI satır satır baksın, çok çok riskli olanlar için alarm üretsin, sayfanın en üstünde";
// "her gece servisle + sayfadan elle, ikisi de"). Mevcut AI bağlantısı (Ai:Url, IslevService.ChatAsync).
//  - Satırlar: son DisErisim:RiskGun (7) günde görülen servisler; DisErisim:RiskPaket (15)'lik paketlerle sorulur → JSON [{servis, seviye, puan, gerekce, oneri}].
//  - Sonuç DF_DIS_ERISIM_AI_RISK'e (sql/dis_erisim_inceleme.sql) yazılır. Satırın bilgileri (İMZA) değişmedikçe ve DisErisim:RiskYenileGun (30) geçmedikçe
//    yeniden sorulmaz; "hepsi" ile tümü yeniden.
//  - Otomatik: DisErisimRiskZamanlayici (aşağıda) DisErisimServisi yeni bir günü yazdığında taramayı başlatır (DisErisim:RiskOtomatik=true); servis de
//    işi bitince isteğe bağlı olarak /api/diserisim/ai/risk/baslat'ı çağırır (DisErisimServisi'nde DisErisim:DeltaFlowUrl).
// ---------------------------------------------------------------------------
record DeRisk(string Ip, int Port, string Seviye, int? Puan, string? Gerekce, string? Oneri, string? Model, DateTime Tarih);
record DeRiskDurum(bool Acik, bool Calisiyor, int Toplam, int Biten, string? Hata, DateTime? Baslangic, DateTime? Bitis, string? Baslatan, string? Mesaj,
    string? TabloHata, List<DeRisk> Riskler);

sealed partial class DisErisimService
{
    string TRisk => Tablo("Risk", "dbo.DF_DIS_ERISIM_AI_RISK");
    string TInceleme => Tablo("Inceleme", "dbo.DF_DIS_ERISIM_INCELEME");
    string TOlay => Tablo("IncelemeOlay", "dbo.DF_DIS_ERISIM_INCELEME_OLAY");
    string TOnay => Tablo("Onay", "dbo.DF_DIS_ERISIM_ONAY");
    string TDislama => Tablo("Dislama", "dbo.DF_DIS_ERISIM_DISLAMA");
    const string EkBetik = "sql/dis_erisim_inceleme.sql";

    // İnceleme / risk tabloları için okuma-yazma (tablo yoksa betik adıyla hata)
    async Task<List<T>> EkOkuAsync<T>(string sql, Func<SqlDataReader, T> f, CancellationToken ct, params (string, object?)[] p)
    {
        await using var c = new SqlConnection(Baglanti);
        await c.OpenAsync(ct);
        await using var cmd = new SqlCommand(sql, c) { CommandTimeout = 120 };
        foreach (var (a, v) in p) cmd.Parameters.AddWithValue(a, v ?? DBNull.Value);
        var l = new List<T>();
        try { await using var r = await cmd.ExecuteReaderAsync(ct); while (await r.ReadAsync(ct)) l.Add(f(r)); }
        catch (SqlException ex) when (ex.Number == 208) { throw new InvalidOperationException($"İnceleme / AI risk tabloları yok — {EkBetik} betiğini doku DB'de çalıştırın."); }
        return l;
    }
    async Task<int> EkYazAsync(string sql, CancellationToken ct, params (string, object?)[] p)
    {
        await using var c = new SqlConnection(Baglanti);
        await c.OpenAsync(ct);
        await using var cmd = new SqlCommand(sql, c) { CommandTimeout = 120 };
        foreach (var (a, v) in p) cmd.Parameters.AddWithValue(a, v ?? DBNull.Value);
        try { return await cmd.ExecuteNonQueryAsync(ct); }
        catch (SqlException ex) when (ex.Number == 208) { throw new InvalidOperationException($"İnceleme / AI risk tabloları yok — {EkBetik} betiğini doku DB'de çalıştırın."); }
    }

    static readonly object _riskKilit = new();
    sealed class RiskIs { public bool Calisiyor; public int Toplam, Biten; public string? Hata, Baslatan, Mesaj; public DateTime? Baslangic, Bitis; }
    static RiskIs _riskIs = new();

    public async Task<List<DeRisk>> RisklerAsync(CancellationToken ct) => await EkOkuAsync($"""
        SELECT IP, PORT, SEVIYE, PUAN, GEREKCE, ONERI, MODEL, TARIH FROM {TRisk}
        """, r => new DeRisk(r.GetString(0), r.GetInt32(1), r.GetString(2), In(r, 3), St(r, 4), St(r, 5), St(r, 6), r.GetDateTime(7)), ct);

    public async Task<DeRiskDurum> RiskDurumAsync(CancellationToken ct)
    {
        List<DeRisk> l = []; string? tabloHata = null;
        try { l = await RisklerAsync(ct); }
        catch (InvalidOperationException ex) { tabloHata = ex.Message; }
        catch (SqlException ex) { tabloHata = "Veritabanı: " + ex.Message; }
        lock (_riskKilit)
            return new DeRiskDurum(AiAcik, _riskIs.Calisiyor, _riskIs.Toplam, _riskIs.Biten, _riskIs.Hata, _riskIs.Baslangic, _riskIs.Bitis, _riskIs.Baslatan, _riskIs.Mesaj,
                tabloHata, l);
    }

    // hepsi: değişmemiş satırlar da yeniden sorulur
    public bool RiskBaslat(bool hepsi, string baslatan)
    {
        if (!AiAcik) throw new InvalidOperationException("AI bağlantısı tanımlı değil (Ai:Url).");
        lock (_riskKilit)
        {
            if (_riskIs.Calisiyor) return false;
            _riskIs = new RiskIs { Calisiyor = true, Baslangic = DateTime.Now, Baslatan = baslatan, Mesaj = "hazırlanıyor" };
        }
        _ = Task.Run(async () =>
        {
            await IslemYazAsync(baslatan, "risk-baslat", "tum", hepsi ? "tüm satırlar yeniden değerlendirilecek" : "yeni / değişen satırlar");
            try
            {
                string m = await RiskTaraAsync(hepsi, CancellationToken.None);
                lock (_riskKilit) { _riskIs.Calisiyor = false; _riskIs.Bitis = DateTime.Now; _riskIs.Mesaj = m; }
                await IslemYazAsync(baslatan, "risk-bitti", "tum", m);
                log.LogInformation("Dış erişim AI risk taraması bitti ({Kim}): {M}", baslatan, m);
            }
            catch (Exception ex)
            {
                log.LogWarning(ex, "Dış erişim AI risk taraması başarısız ({Kim})", baslatan);
                lock (_riskKilit) { _riskIs.Calisiyor = false; _riskIs.Bitis = DateTime.Now; _riskIs.Hata = ex.Message; }
                await IslemYazAsync(baslatan, "risk-bitti", "tum", "HATA: " + ex.Message);
            }
        });
        return true;
    }

    // Satırın AI'a giden özeti; imza bunun özeti (sayılar kaba basamaklarla: her gün küçük oynamada yeniden sorulmasın)
    static string Kaba(long? n) => n is null or 0 ? "0" : n < 10 ? "1-9" : n < 100 ? "10-99" : n < 1000 ? "100-999" : n < 10000 ? "1k-10k" : n < 100000 ? "10k-100k" : "100k+";
    string RiskSatiri(DeServis x, Func<string, DeExeAi?> exeAi, string? sm = null)
    {
        string ExeMetin(string a)
        {
            var e = exeAi(a);
            if (e == null) return a;
            string sinif = e.YanlisAlarm == "evet" ? "ajan/tünel olası" : e.YanlisAlarm == "hayır" ? "gerçek servis" : "belirsiz";
            return $"{a} ({e.Ne}; {sinif})";
        }
        var exeler = ExeAdlari(x.Exe).Select(ExeMetin).ToList();
        string kaynak = (x.Kaynak ?? "-").Replace("FW", "firewall").Replace("CB", "CarbonBlack");
        string nessus = x.Dmz == true ? "evet" : x.Dmz == false ? "hayır" : "bilinmiyor";
        string dmz = x.DomainSinif == "DMZ" ? $"EVET ({x.DmzKaynak}) · Nessus {nessus}" : x.DomainSinif is { } ds ? $"HAYIR — {ds} DOMAIN (iç ağ; dışarıdan erişim beklenmez) · Nessus {nessus}"
            : x.Dmz == true ? "EVET (Nessus)" : $"HAYIR (EPG / domain / IP aralığı DMZ değil, Nessus {nessus})";
        string kural = x.Kural == null ? "-" : x.Kural.Length > 60 ? x.Kural[..60] + "…" : x.Kural;
        if (x.IcEngel != null) dmz += $" | İÇ FIREWALL ENGELİ: {x.IcEngel} hepsini engelliyor — hedefe ULAŞMIYOR";
        return $"{x.Ip}:{x.Port} | kaynak {kaynak} | son gün izinli oturum {Kaba(x.SonOturum)}, dış IP {Kaba(x.SonDisIp)} | engellenen {Kaba(x.SonEngel)} | " +
            $"görüldüğü gün {x.Gun} | ERT: {x.Uygulama ?? "YOK"} | segment {x.Segment ?? "-"} (EPG {x.Epg ?? "-"}) · domain {x.Kurum ?? "-"} | VIP {x.Vip ?? "-"} | DMZ {dmz} | " +
            $"exe {(exeler.Count > 0 ? string.Join(", ", exeler) : "-")} | kural {kural} | App-ID {x.FwUygulama ?? "-"}" + (sm != null ? $" | {sm}" : "");
    }
    static string Imza(string satir) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(satir)))[..32];

    static string RiskYonerge => RiskYonergeHam.Replace("{KANIT}", KanitKurallariMetin);
    const string RiskYonergeHam = """
        Sen bir kurumsal ağ güvenliği uzmanısın (bankacılık). Aşağıdaki her satır, KAYNAĞI İNTERNET (public IP) olan bağlantılar almış bir iç servistir (IP:port).
        DMZ KARARI SATIRDAKİ "DMZ" ALANINA GÖREDİR: EPG adında DMZ geçen (en net), domain'inde "host" / "acc" geçen ya da 172.16 / 172.22 aralığındaki
        segmentler DMZ'dir; Nessus DMZ asset'i eksik olabilir, Nessus "hayır" dese de satır "DMZ EVET" ise DMZ kabul et. CORE ve TEST domainleri iç ağdır: buradaki bir servise internetten erişim CİDDİ RİSKTİR — en az "yuksek",
        firewall'da izinli oturum varsa "kritik"; yalnız Carbon Black'te ajan / tünel süreciyle görünse bile gerekçede bunu belirt ve doğrulama öner.
        Her satır için risk seviyesi ver. Ölçüt:
        - kritik: gerçekten dışarıdan erişilebilir görünen (firewall'da izinli oturum var) VE yönetim / uzak erişim / veritabanı / dosya paylaşımı servisi
          (ör. 3389 RDP, 22 SSH, 23 Telnet, 445/139 SMB, 5985/5986 WinRM, 1433/1521/3306/5432/27017 veritabanı, 389/636 LDAP, 161 SNMP, 135 RPC) — özellikle DMZ'de DEĞİLSE;
          CORE / TEST domaininde firewall'da izinli dış erişim;
          ya da DMZ dışında, ERT'de kaydı olmayan ve çok sayıda dış IP'den erişilen servis.
        - yuksek: firewall'da izinli, DMZ dışı ya da ERT'de kayıtsız web / uygulama servisi; yönetim portu ama az dış IP; CORE / TEST domaininde her dış erişim.
        - orta: DMZ'de, ERT'de kayıtlı, beklenen web servisi (80/443/8443 vb.) ama dikkat gerektiren bir durum var.
        - dusuk: DMZ'de, ERT'de kayıtlı, beklenen yayın; YA DA yalnız Carbon Black'te görülen ve süreci ajan / tünel / istemci olan (Zscaler, VPN, EDR) — bu
          genelde içeriden başlatılmış bağlantının dönüşüdür, gerçek dış erişim değildir.
        SM ERİŞİM TALEPLERİ (SM özeti / bölümü): ROL kolondan belirlenmiştir, ona güven. A) sunucu HEDEF ve talep portu bu servisin portu: bu servise erişim
        talebidir — kaynağı DIŞ / İNTERNET ise erişim bilinçli açılmıştır (risk düşer, gerekçede talep no yaz; yine de DMZ dışı / core / test ise belirt). Kaynağı iç
        ise internetten erişimi AÇIKLAMAZ. B) başka port için talep bu servisi açıklamaz. C) sunucu KAYNAK olan talepler bu sunucunun başka yere erişimidir; internetten
        GELEN erişimi ASLA açıklamaz, onaylı sayma. Firewall'da izinli dış erişim olup SM'de bu porta dış kaynaklı talep YOKSA bu belgesiz bir açıklıktır: risk artar (ama SM'de
        yalnız son 5 yıl var — erişim daha eski bir talepte açılmış olabilir; gerekçede "SM'de son 5 yılda talep bulunamadı" de, "hiç talep yok" deme).
        {KANIT}
        Bilmediğin bilgiyi uydurma; gerekçede satırdaki somut bilgiye dayan. Yalnız JSON dizisi döndür, başka metin yazma:
        [{"servis":"<ip:port aynen>","seviye":"kritik|yuksek|orta|dusuk","puan":<0-100>,"gerekce":"<en çok 2 cümle, Türkçe>","oneri":"<en çok 1 cümle: ne yapılmalı>"}]

        Satırlar (IP:port | kaynak | son gün sayıları | engellenen | gün | ERT uygulaması | segment · domain | VIP | DMZ (domain · Nessus) | exe (AI ön yorumu) | firewall kuralı | App-ID | SM özeti):
        """;

    async Task<string> RiskTaraAsync(bool hepsi, CancellationToken ct)
    {
        var l = await ListeAsync(14, ct);
        var eski = (await EkOkuAsync($"SELECT IP, PORT, IMZA, TARIH FROM {TRisk}", r => (r.GetString(0), r.GetInt32(1), r.GetString(2), r.GetDateTime(3)), ct))
            .ToDictionary(x => (x.Item1, x.Item2), x => (Imza: x.Item3, Tarih: x.Item4));
        Dictionary<string, DeExeAi> exe;
        lock (_aiKilit) exe = new(_exeAi, StringComparer.OrdinalIgnoreCase);
        DeExeAi? ExeAi(string a) => exe.GetValueOrDefault(a);
        DateTime sinir = (l.SonGun ?? DateTime.Today).Date.AddDays(-Math.Max(1, D.GetValue("RiskGun", 7)) + 1);
        int yenile = D.GetValue("RiskYenileGun", 30);
        // Kullanıcı (30.11.2026): yalnız Carbon Black'te görülen (firewall'da izinli karşılığı olmayan) servisler DOĞRULANMAMIŞ — Zscaler (zsatunnel) yakalaması,
        // UDP / DNS cevabı gibi yanlış "gelen" kayıtları; AI risk taramasına girmez (DisErisim:RiskYalnizCb=true ile girer).
        bool yalnizCb = D.GetValue("RiskYalnizCb", false);
        // karşı kurum (S2S VPN / özel hat) ve VPN ağ geçidi internet erişimi değildir → sorulmaz (DisErisim:RiskKarsiKurum=true ile sorulur)
        bool karsiKurum = D.GetValue("RiskKarsiKurum", false);
        var adayX = l.Servisler.Where(x => x.Son >= sinir && x.Dislama == null && (yalnizCb || YalnizCb(x) == false) && (karsiKurum || !KarsiKurum(x)) && x.IcEngel == null).ToList();   // dışlananlar (disdislama.html) ve iç firewall'da engellenenler (internetten ulaşmıyor) sorulmaz
        // SM talepleri (IP'nin rolüne göre özet) satıra ve imzaya girer: yeni talep açılınca satır yeniden değerlendirilir. DisErisim:SmKaniti=false ile kapanır.
        lock (_riskKilit) _riskIs.Mesaj = $"SM erişim talepleri okunuyor ({adayX.Select(x => x.Ip).Distinct().Count()} IP)";
        var sm = D.GetValue("SmKaniti", true) ? await SmTalepleriAsync(adayX.Select(x => x.Ip).ToList(), ct) : new();
        var aday = adayX.Select(x => (X: x, Satir: RiskSatiri(x, ExeAi, D.GetValue("SmKaniti", true) ? SmOzet(x.Port, sm.GetValueOrDefault(x.Ip)) : null))).ToList();
        var sor = aday.Where(a => hepsi || !eski.TryGetValue((a.X.Ip, a.X.Port), out var e) || e.Imza != Imza(a.Satir) || e.Tarih < DateTime.Now.AddDays(-yenile))
            .OrderBy(a => RiskliDomain(a.X) ? 0 : 1).ThenBy(a => a.X.DomainSinif != "DMZ" && a.X.Dmz != true ? 0 : 1).ThenBy(a => (a.X.Kaynak ?? "").Contains("FW") ? 0 : 1).ThenByDescending(a => a.X.SonDisIp ?? 0)
            .Take(D.GetValue("RiskMaxSatir", 2000)).ToList();
        lock (_riskKilit) { _riskIs.Toplam = sor.Count; _riskIs.Biten = 0; _riskIs.Mesaj = $"{aday.Count} satırdan {sor.Count} tanesi soruluyor (diğerleri değişmedi)"; }
        if (sor.Count == 0) return $"{aday.Count} satır değişmemiş; AI'a sorulacak satır yok.";
        int paket = Math.Clamp(D.GetValue("RiskPaket", 15), 1, 60), yazilan = 0, cevapsiz = 0, arastirilan = 0, asim = 0, bolunen = 0, ardisik = 0;
        int maxArdisik = Math.Max(1, D.GetValue("RiskMaxArdisikHata", 3));
        string? sonHata = null;
        // AI çağrısı: zaman aşımı / HTTP hatası taramayı DURDURMAZ (kullanıcı: "HttpClient.Timeout of 180 seconds" ile her gece tarama tümden HATA bitiyordu).
        // null = cevap yok. Tek satırlık istekler art arda maxArdisik kez cevapsız kalırsa AI servisi çalışmıyor sayılır, tarama durur (yazılanlar korunur).
        async Task<string?> Sor(string prompt, bool tek)
        {
            try { var c = await islev.ChatAsync(prompt, ct); if (tek) ardisik = 0; return c; }
            catch (Exception ex) when (!ct.IsCancellationRequested && ex is TaskCanceledException or HttpRequestException or TimeoutException)
            {
                asim++; sonHata = ex is TaskCanceledException ? "zaman aşımı (Ai:TimeoutMinutes)" : ex.Message;
                log.LogWarning("Dış erişim AI risk: AI cevap vermedi ({H})", sonHata);
                if (tek && ++ardisik >= maxArdisik)
                    throw new InvalidOperationException($"AI servisi art arda {ardisik} istekte cevap vermedi (son: {sonHata}); tarama durduruldu. " +
                        $"O ana kadar {yazilan} sonuç yazıldı, kalan satırlar sonraki taramada sorulur.");
                return null;
            }
        }
        // CORE / TEST domainindekiler toplu listede geçiştirilmez: tek tek, servisin tüm bilgisi + dış IP örnekleriyle ARAŞTIRILIR (kullanıcı: "AI bunları araştırmalıdır")
        foreach (var a in sor.Where(a => RiskliDomain(a.X)).ToList())
        {
            ct.ThrowIfCancellationRequested();
            string prompt = RiskYonerge.Replace("Yalnız JSON dizisi döndür", "Bu tek servisi AYRINTILI ARAŞTIR (kaynak, süreç, dış IP örnekleri, kural, ERT) ve yalnız JSON dizisi döndür")
                + "\n- " + a.Satir + "\n\nBU SERVİSİN AYRINTISI (CORE / TEST domaininde — araştır):\n" + await ServisBaglamAsync(a.X, ct);
            bool ayrinti = true;
            string? c = await Sor(prompt, false);
            // ayrıntılı istek zaman aşımına uğrarsa yalnız satırla (kısa) bir kez daha sorulur
            if (c == null) { ayrinti = false; c = await Sor(RiskYonerge + "\n- " + a.Satir, true); }
            var j = c == null ? null : IslevService.ExtractJson(c);
            JsonElement? e = j switch { { ValueKind: JsonValueKind.Array } d when d.GetArrayLength() > 0 => d[0], { ValueKind: JsonValueKind.Object } o => o, _ => null };
            if (e is { } ee) { await RiskYazAsync(a.X, a.Satir, ee, ayrinti, ct); yazilan++; if (ayrinti) arastirilan++; } else cevapsiz++;
            lock (_riskKilit) _riskIs.Biten++;
        }
        int sorulan = sor.Count;
        sor = sor.Where(a => !RiskliDomain(a.X)).ToList();
        // paket cevapsız kalırsa ikiye bölünüp yeniden sorulur (uzun istek / uzun cevap zaman aşımı); tek satıra kadar
        async Task PaketSor(IReadOnlyList<(DeServis X, string Satir)> grup)
        {
            ct.ThrowIfCancellationRequested();
            var sb = new StringBuilder(RiskYonerge).AppendLine();   // ham dize satır sonuyla bitmez: ilk satır yönergeye yapışmasın
            foreach (var a in grup) sb.AppendLine("- " + a.Satir);
            string? c = await Sor(sb.ToString(), grup.Count == 1);
            if (c == null && grup.Count > 1)
            {
                bolunen++;
                int y = grup.Count / 2;
                await PaketSor(grup.Take(y).ToList()); await PaketSor(grup.Skip(y).ToList());
                return;
            }
            var cevap = new Dictionary<string, JsonElement>();
            if (c != null && IslevService.ExtractJson(c) is { ValueKind: JsonValueKind.Array } d)
                foreach (var e in d.EnumerateArray())
                    if (IslevService.Str(e, "servis") is { } sv) cevap[sv.Trim()] = e;
            foreach (var a in grup)
            {
                if (!cevap.TryGetValue($"{a.X.Ip}:{a.X.Port}", out var e)) { cevapsiz++; continue; }
                await RiskYazAsync(a.X, a.Satir, e, false, ct);
                yazilan++;
            }
            lock (_riskKilit) _riskIs.Biten += grup.Count;
        }
        foreach (var grup in sor.Chunk(paket)) await PaketSor(grup);
        return $"{sorulan} satır soruldu ({arastirilan} core / test tek tek araştırıldı), {yazilan} sonuç yazıldı{(cevapsiz > 0 ? $", {cevapsiz} satıra AI cevap vermedi (sonraki taramada yeniden sorulur)" : "")}{(asim > 0 ? $" · AI {asim} istekte cevap vermedi ({sonHata}){(bolunen > 0 ? $", {bolunen} paket bölünerek yeniden soruldu" : "")}" : "")}; {aday.Count - sorulan} satır değişmediği için sorulmadı.";
    }

    // AI cevabını yazar; CORE / TEST domaininde seviye en az "yuksek" (kullanıcı: "core / test olanlara dışarıdan erişim varsa risklidir")
    async Task RiskYazAsync(DeServis x, string satir, JsonElement e, bool arastirma, CancellationToken ct)
    {
        string sev = (IslevService.Str(e, "seviye") ?? "").ToLowerInvariant() switch
        {
            var v when v.StartsWith("kri") => "kritik", var v when v.StartsWith("y") => "yuksek", var v when v.StartsWith("or") => "orta", _ => "dusuk"
        };
        int puan = Math.Clamp(IslevService.Int(e, "puan"), 0, 100);
        string? gerekce = IslevService.Str(e, "gerekce");
        if (RiskliDomain(x) && sev is "orta" or "dusuk")
        { sev = "yuksek"; puan = Math.Max(puan, 70); gerekce = $"[{x.DomainSinif} domaininde dış erişim: en az yüksek] " + gerekce; }
        if (arastirma) gerekce = "(ayrıntılı araştırıldı) " + gerekce;
        string? Kes(string? t, int n) => t is null ? null : t.Length > n ? t[..n] : t;
        await EkYazAsync($"""
            MERGE {TRisk} AS t USING (SELECT @ip AS IP, @p AS PORT) AS s ON t.IP = s.IP AND t.PORT = s.PORT
            WHEN MATCHED THEN UPDATE SET SEVIYE = @sev, PUAN = @puan, GEREKCE = @g, ONERI = @o, IMZA = @imza, MODEL = @m, TARIH = SYSDATETIME()
            WHEN NOT MATCHED THEN INSERT (IP, PORT, SEVIYE, PUAN, GEREKCE, ONERI, IMZA, MODEL) VALUES (@ip, @p, @sev, @puan, @g, @o, @imza, @m);
            """, ct, ("@ip", x.Ip), ("@p", x.Port), ("@sev", sev), ("@puan", puan), ("@g", Kes(gerekce, 1000)),
            ("@o", Kes(IslevService.Str(e, "oneri"), 500)), ("@imza", Imza(satir)), ("@m", AiModel));
    }

    // Zamanlayıcı için: DisErisimServisi'nin en son başarılı çalışmasının bitişi
    internal async Task<DateTime?> SonCalismaBitisAsync(CancellationToken ct) =>
        (await OkuAsync($"SELECT MAX(BITIS) FROM {TCalisma} WHERE DURUM = 'tamam'", r => Dt(r, 0), ct)).FirstOrDefault();
}

// DisErisimServisi yeni bir günü yazdığında (DF_DIS_ERISIM_CALISMA'da yeni "tamam") AI risk taramasını başlatır. DisErisim:RiskOtomatik (true),
// DisErisim:RiskKontrolDakika (15). IIS uygulama havuzu boştayken durursa ilk istekte uyanır ve yetişir (servisin tetiği de uyandırır).
sealed class DisErisimRiskZamanlayici(DisErisimService d, IConfiguration cfg, ILogger<DisErisimRiskZamanlayici> log) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        DateTime? son = null;
        try { await Task.Delay(TimeSpan.FromMinutes(1), ct); } catch (OperationCanceledException) { return; }
        while (!ct.IsCancellationRequested)
        {
            if (cfg.GetValue("DisErisim:RiskOtomatik", true) && !string.IsNullOrWhiteSpace(cfg["Ai:Url"]))
                try
                {
                    var bitis = await d.SonCalismaBitisAsync(ct);
                    if (bitis != null && bitis != son && d.RiskBaslat(false, "otomatik (yeni tarama " + bitis.Value.ToString("dd.MM.yyyy HH:mm") + ")")) son = bitis;
                }
                catch (Exception ex) when (ex is not OperationCanceledException) { log.LogDebug(ex, "Dış erişim risk zamanlayıcısı: kontrol yapılamadı"); }
            try { await Task.Delay(TimeSpan.FromMinutes(Math.Max(1, cfg.GetValue("DisErisim:RiskKontrolDakika", 15.0))), ct); } catch (OperationCanceledException) { return; }
        }
    }
}
