using System.Text;
using System.Text.Json;

// ---------------------------------------------------------------------------
// İnternetten erişilen servisler · AI yorumu (kullanıcı: "zsatunnel.exe çalışıyor bazılarında, bunları yorumlayabilecek bir dil modeli…
// zaten bağlanıyoruz ya, uygulama tahmin ediyor exeleri buluyor"). Kurumdaki model, DeltaFlow'un mevcut AI bağlantısıyla çağrılır
// (Ai:Url / Ai:Model / Ai:ApiKey — IslevService.ChatAsync); yeni ayar yok.
//  1) Exe'leri yorumla: listedeki FARKLI exe adları (Carbon Black'in karşılayan süreci) paketler halinde sorulur → her exe için ne olduğu,
//     kategori, "olası yanlış alarm" (ajan / tünel trafiği, gerçek dış erişim değil) ve kısa açıklama. Arka plan işi; sonuç bellekte (yeniden
//     başlatılınca yeniden sorulur). Model yalnız ETİKET verir: hiçbir satır gizlenmez / silinmez.
//  2) Servisi yorumla: tek servis için (sağ panel) tüm bilinenler + dış IP örnekleri → kısa Türkçe değerlendirme; bellekte ip:port + son tarama.
// ---------------------------------------------------------------------------
record DeExeAi(string Exe, string? Ne, string? Kategori, string? YanlisAlarm, string? Aciklama, DateTime Zaman);
record DeAiDurum(bool Acik, bool Calisiyor, int Toplam, int Biten, string? Hata, DateTime? Bitis, string? Model, List<DeExeAi> Exeler);

sealed partial class DisErisimService
{
    static readonly Dictionary<string, DeExeAi> _exeAi = new(StringComparer.OrdinalIgnoreCase);
    static readonly Dictionary<string, (DateTime? Tarama, string Metin, DateTime Zaman)> _servisAi = new();
    static readonly object _aiKilit = new();
    static (bool Calisiyor, int Toplam, int Biten, string? Hata, DateTime? Bitis) _aiIs;

    bool AiAcik => !string.IsNullOrWhiteSpace(cfg["Ai:Url"]);
    string AiModel => cfg["Ai:Model"] is { Length: > 0 } m ? m : "zt-ga-small-0";

    // "C:\Program Files\Zscaler\ZSATunnel\ZSATunnel.exe | D:\x\w3wp.exe" → ["zsatunnel.exe", "w3wp.exe"]
    internal static List<string> ExeAdlari(string? exe) => string.IsNullOrWhiteSpace(exe) ? [] : exe.Split(" | ")
        .Select(p => p.Trim().TrimEnd('…').Split('\\', '/').Last().Trim().ToLowerInvariant()).Where(p => p.Length > 1).Distinct().ToList();

    // Excel: "zsatunnel.exe: olası yanlış alarm · Zscaler Client Connector tüneli | …"
    internal static string? ExeAiMetin(string? exe)
    {
        lock (_aiKilit)
        {
            var l = ExeAdlari(exe).Select(a => _exeAi.GetValueOrDefault(a)).OfType<DeExeAi>()
                .Select(e => $"{e.Exe}: {(e.YanlisAlarm == "evet" ? "olası yanlış alarm" : e.YanlisAlarm == "hayır" ? "gerçek servis" : "emin değil")} · {e.Ne} · {e.Kategori} — {e.Aciklama}").ToList();
            return l.Count == 0 ? null : string.Join(" | ", l);
        }
    }

    public DeAiDurum AiDurum()
    {
        lock (_aiKilit)
            return new DeAiDurum(AiAcik, _aiIs.Calisiyor, _aiIs.Toplam, _aiIs.Biten, _aiIs.Hata, _aiIs.Bitis, AiAcik ? AiModel : null,
                _exeAi.Values.OrderBy(x => x.Exe).ToList());
    }

    // hepsi=false: yalnız henüz yorumlanmamış exe'ler; true: hepsi yeniden
    public DeAiDurum ExeYorumBaslat(bool hepsi)
    {
        if (!AiAcik) throw new InvalidOperationException("AI bağlantısı tanımlı değil (Ai:Url).");
        lock (_aiKilit)
        {
            if (_aiIs.Calisiyor) return AiDurum();
            _aiIs = (true, 0, 0, null, null);
        }
        _ = Task.Run(async () =>
        {
            try { await ExeYorumAsync(hepsi, CancellationToken.None); lock (_aiKilit) _aiIs = (false, _aiIs.Toplam, _aiIs.Biten, _aiIs.Hata, DateTime.Now); }
            catch (Exception ex)
            {
                log.LogWarning(ex, "Dış erişim exe yorumu başarısız");
                lock (_aiKilit) _aiIs = (false, _aiIs.Toplam, _aiIs.Biten, ex.Message, DateTime.Now);
            }
        });
        return AiDurum();
    }

    async Task ExeYorumAsync(bool hepsi, CancellationToken ct)
    {
        var l = await ListeAsync(14, ct);
        // exe → örnek yollar, portlar, servis sayısı, firewall'da da izinli görülen servis sayısı, örnek sunucu adları
        var bilgi = new Dictionary<string, (HashSet<string> Yol, Dictionary<int, int> Port, int Servis, int Fw, HashSet<string> Sunucu)>();
        foreach (var x in l.Servisler)
            foreach (var ad in ExeAdlari(x.Exe))
            {
                if (!bilgi.TryGetValue(ad, out var b)) bilgi[ad] = b = ([], [], 0, 0, []);
                foreach (var y in (x.Exe ?? "").Split(" | ").Where(y => y.Trim().TrimEnd('…').EndsWith(ad, StringComparison.OrdinalIgnoreCase)).Take(2)) if (b.Yol.Count < 3) b.Yol.Add(y.Trim());
                b.Port[x.Port] = b.Port.GetValueOrDefault(x.Port) + 1;
                if (x.Sunucu is { Length: > 0 } s && b.Sunucu.Count < 3) b.Sunucu.Add(s.Split(" | ")[0]);
                bilgi[ad] = (b.Yol, b.Port, b.Servis + 1, b.Fw + ((x.Kaynak ?? "").Contains("FW") ? 1 : 0), b.Sunucu);
            }
        List<string> sor;
        lock (_aiKilit) sor = bilgi.Keys.Where(k => hepsi || !_exeAi.ContainsKey(k)).OrderByDescending(k => bilgi[k].Servis).ToList();
        int paket = Math.Clamp(D.GetValue("AiExePaket", 25), 1, 100);
        lock (_aiKilit) _aiIs = (true, sor.Count, 0, null, null);
        foreach (var grup in sor.Chunk(paket))
        {
            var sb = new StringBuilder();
            sb.AppendLine("""
                Sen bir kurumsal ağ güvenliği uzmanısın. Aşağıdaki Windows süreçleri (exe), Carbon Black'e göre KAYNAĞI PUBLIC (internet) IP olan GELEN ağ bağlantılarını
                karşılamış. Amaç: gerçekten internetten erişilen bir servis mi, yoksa bir ajanın / tünelin / istemcinin kendi trafiği (ör. Zscaler, VPN istemcisi, EDR,
                yedekleme, güncelleme ajanı — bağlantıyı aslında içeriden başlatmış, dönüş trafiği "gelen" görünmüş) mi olduğunu ayırmak.
                Her exe için YALNIZ şu alanlarla bir JSON dizisi döndür, başka metin yazma:
                [{"exe":"<adı aynen>","ne":"<en çok 6 kelime, ürün / bileşen adı>","kategori":"<web sunucusu | uygulama sunucusu | veritabanı | uzak erişim / VPN / tünel ajanı | güvenlik ajanı | yedekleme ajanı | izleme / yönetim ajanı | işletim sistemi bileşeni | e-posta | dosya aktarımı | bilinmiyor>","yanlisAlarm":"<evet | hayır | belki>","aciklama":"<en çok 2 cümle, Türkçe>"}]
                yanlisAlarm: "evet" = büyük olasılıkla ajan / tünel / istemci trafiği, gerçek dış erişim değil; "hayır" = gerçek, internete açık servis; "belki" = emin değilsin.
                Exe'yi tanımıyorsan uydurma: kategori "bilinmiyor", yanlisAlarm "belki", aciklama "tanınmadı".
                "Firewall'da da izinli" sayısı > 0 ise gerçek dış erişim olasılığı artar (firewall oturumu dışarıdan başlatılmış demektir).

                Exe'ler:
                """);
            foreach (var ad in grup)
            {
                var b = bilgi[ad];
                sb.AppendLine($"- exe: {ad} · yollar: {string.Join(" ; ", b.Yol)} · portlar: {string.Join(", ", b.Port.OrderByDescending(p => p.Value).Take(6).Select(p => p.Key))} · " +
                    $"servis sayısı: {b.Servis} · firewall'da da izinli: {b.Fw}{(b.Sunucu.Count > 0 ? " · örnek sunucu: " + string.Join(", ", b.Sunucu) : "")}");
            }
            string cevap = await islev.ChatAsync(sb.ToString(), ct);
            var j = IslevService.ExtractJson(cevap);
            var simdi = DateTime.Now;
            lock (_aiKilit)
            {
                if (j is { ValueKind: JsonValueKind.Array } d)
                    foreach (var e in d.EnumerateArray())
                        if (IslevService.Str(e, "exe")?.ToLowerInvariant() is { } ad && grup.Contains(ad))
                            _exeAi[ad] = new DeExeAi(ad, IslevService.Str(e, "ne"), IslevService.Str(e, "kategori"), Yanlis(IslevService.Str(e, "yanlisAlarm")),
                                IslevService.Str(e, "aciklama"), simdi);
                foreach (var ad in grup.Where(a => !_exeAi.ContainsKey(a) || _exeAi[a].Zaman != simdi))
                    if (!_exeAi.ContainsKey(ad)) _exeAi[ad] = new DeExeAi(ad, null, null, null, "AI bu exe için cevap vermedi.", simdi);
                _aiIs = (true, _aiIs.Toplam, _aiIs.Biten + grup.Length, null, null);
            }
        }
    }
    static string? Yanlis(string? s) => s?.Trim().ToLowerInvariant() switch
    {
        null or "" => null,
        var v when v.StartsWith("evet") || v == "yes" || v == "true" => "evet",
        var v when v.StartsWith("hay") || v == "no" || v == "false" => "hayır",
        _ => "belki"
    };

    // Tek servis için AI değerlendirmesi (sağ panel). yeniden=true önbelleği atlar.
    public async Task<object> ServisYorumAsync(string ip, int port, bool yeniden, CancellationToken ct)
    {
        if (!AiAcik) throw new InvalidOperationException("AI bağlantısı tanımlı değil (Ai:Url).");
        var l = await ListeAsync(14, ct);
        var x = l.Servisler.FirstOrDefault(s => s.Ip == ip && s.Port == port) ?? throw new InvalidOperationException("Servis bulunamadı.");
        string anahtar = $"{ip}:{port}";
        lock (_aiKilit)
            if (!yeniden && _servisAi.TryGetValue(anahtar, out var c) && c.Tarama == x.SonTarama)
                return new { yorum = c.Metin, model = AiModel, zaman = c.Zaman, onbellek = true };
        var kaynak = await OkuAsync($"""
            SELECT TOP 25 DIS_IP, TOPLAM_OTURUM, GUN_SAYISI, SON_GORULME FROM {TKaynak} WHERE IP = @ip AND PORT = @p ORDER BY TOPLAM_OTURUM DESC
            """, r => $"{r.GetString(0)} ({r.GetInt64(1)} oturum, {r.GetInt32(2)} gün)", ct, ("@ip", ip), ("@p", port));
        int kaynakSay = (await OkuAsync($"SELECT COUNT(*) FROM {TKaynak} WHERE IP = @ip AND PORT = @p", r => r.GetInt32(0), ct, ("@ip", ip), ("@p", port)))[0];
        List<DeExeAi> exeAi;
        lock (_aiKilit) exeAi = ExeAdlari(x.Exe).Select(a => _exeAi.GetValueOrDefault(a)).OfType<DeExeAi>().ToList();
        string D2(DateTime? d) => d?.ToString("dd.MM.yyyy HH:mm") ?? "-";
        var sb = new StringBuilder();
        sb.AppendLine("""
            Sen bir kurumsal ağ güvenliği uzmanısın. Aşağıdaki iç servis (IP:port), firewall (Palo Alto) ve/veya Carbon Black kayıtlarına göre KAYNAĞI PUBLIC (internet) IP olan
            bağlantılar almış. Kısa ve net bir Türkçe değerlendirme yaz (en çok 10 satır, madde işaretli):
            1) Bu ne tür bir servis / süreç?
            2) Gerçekten internetten erişilen bir servis mi, yoksa ajan / tünel / istemci trafiği (ör. Zscaler, VPN, EDR — bağlantı içeriden başlatılmış, dönüş "gelen" görünmüş) mi? Gerekçesiyle.
            3) Nessus'ta DMZ olarak işaretli değilse ve gerçek dış erişimse bunun riski.
            4) Doğrulamak için bakılacak 2–3 somut şey.
            Emin olmadığın yerde "emin değilim" de; bilmediğin ürün adı uydurma. Yalnız verilen bilgiye dayan.

            Bilgiler:
            """);
        sb.AppendLine($"- Servis: {ip}:{port}");
        sb.AppendLine($"- Kaynak: {(x.Kaynak ?? "-").Replace("FW", "firewall").Replace("CB", "Carbon Black")} (firewall'da izinli oturum varsa bağlantı dışarıdan başlatılmıştır)");
        sb.AppendLine($"- İlk / son görülme: {D2(x.Ilk)} / {D2(x.Son)} · görüldüğü gün: {x.Gun} · toplam izinli oturum: {x.Toplam}");
        sb.AppendLine($"- Firewall ilk / son: {D2(x.FwIlk)} / {D2(x.FwSon)} · Carbon Black ilk / son: {D2(x.CbIlk)} / {D2(x.CbSon)}");
        sb.AppendLine($"- Son gün: {x.SonOturum ?? 0} izinli oturum, {x.SonDisIp ?? 0} dış IP · engellenen {x.SonEngel ?? 0} oturum, {x.SonEngelDisIp ?? 0} dış IP");
        if (x.DisHedef != null) sb.AppendLine($"- NAT öncesi public hedef: {x.DisHedef}");
        if (x.Kural != null) sb.AppendLine($"- Firewall kuralı: {x.Kural}");
        if (x.FwUygulama != null) sb.AppendLine($"- Palo Alto App-ID: {x.FwUygulama}");
        if (x.Exe != null) sb.AppendLine($"- Karşılayan süreç (Carbon Black): {x.Exe}");
        if (x.Sunucu != null || x.ErtSunucu != null) sb.AppendLine($"- Sunucu adı: {x.ErtSunucu ?? x.Sunucu}");
        sb.AppendLine($"- Envanterdeki uygulama (ERT): {x.Uygulama ?? "kayıt yok"}");
        sb.AppendLine($"- Segment: {x.Segment ?? "-"} · domain: {x.Kurum ?? "-"} · VLAN: {x.Vlan ?? "-"}");
        if (x.Vip != null) sb.AppendLine($"- Yük dengeleyici: {x.Vip}{(x.VipUyeler is { Count: > 0 } u ? " · üyeler: " + string.Join(", ", u.Take(6)) : "")}");
        if (x.Etiketler is { Count: > 0 } et) sb.AppendLine($"- Etiketler: {string.Join(", ", et)}");
        sb.AppendLine($"- Nessus DMZ asset'inde: {(x.Dmz == true ? "evet" : x.Dmz == false ? "HAYIR" : "bilinmiyor")}{(x.DmzNot != null ? " (" + x.DmzNot + ")" : "")}");
        foreach (var e in exeAi) sb.AppendLine($"- Exe ön yorumu ({e.Exe}): {e.Ne} · {e.Kategori} · olası yanlış alarm: {e.YanlisAlarm} · {e.Aciklama}");
        sb.AppendLine($"- Farklı dış IP sayısı (kümülatif): {kaynakSay}; en çok oturum açanlar: {(kaynak.Count > 0 ? string.Join(", ", kaynak) : "kayıt yok")}");
        string metin = await islev.ChatAsync(sb.ToString(), ct);
        var simdi = DateTime.Now;
        lock (_aiKilit) _servisAi[anahtar] = (x.SonTarama, metin, simdi);
        return new { yorum = metin, model = AiModel, zaman = simdi, onbellek = false };
    }
}
