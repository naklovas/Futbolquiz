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
record DeSohbetMesaj(string Rol, string Metin);
// Ip + Port verilirse o servis bağlamı; yoksa Servisler ("ip:port", sayfadaki süzülmüş liste) ya da tüm liste
// IncelemeId: inceleme sayfasından — bağlama biriken notlar / kararlar da girer; servis artık listede yoksa taşındığı andaki bilgisi kullanılır
record DeSohbetIstek(string? Ip, int? Port, List<string>? Servisler, List<DeSohbetMesaj> Mesajlar, int? IncelemeId = null);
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
        foreach (var x in l.Servisler.Where(x => x.Dislama == null))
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
        string metin = await islev.ChatAsync(ServisYonerge + "\n" + await ServisBaglamAsync(x, ct), ct);
        var simdi = DateTime.Now;
        lock (_aiKilit) _servisAi[anahtar] = (x.SonTarama, metin, simdi);
        return new { yorum = metin, model = AiModel, zaman = simdi, onbellek = false };
    }

    // Kullanıcıyla canlı veride netleşen kanıt kuralları (30.11.2026) — risk, servis değerlendirmesi ve görüşme yönergelerine girer; disdislama.html'de listelenir
    internal static readonly (string Ad, string Metin)[] KanitKurallari =
    [
        ("Carbon Black boş = süreç bilinmiyor",
         "Carbon Black verisi BOŞSA bu 'iç süreç / ajan yok' DEMEK DEĞİLDİR; yalnız hangi programın dinlediği BİLİNMİYOR demektir. Nedeni: hedef bir VIP (F5 sanal adresi, sunucu değil) olabilir, " +
         "sunucuda Carbon Black ajanı olmayabilir (Linux, appliance, ağ cihazı) ya da sunucu yük dengeleyicinin arkasında kaynak adresi değiştirilmiş (SNAT) olabilir."),
        ("Olası internet taraması",
         "Firewall'da farklı dış IP sayısı izinli oturum sayısına yakınsa (IP başına ~1 oturum) ve App-ID boş / 'incomplete' / 'not-applicable' ise bu büyük ihtimalle internet taramasıdır " +
         "(Shodan / Censys benzeri): kural açık ama arkada cevap veren servis olmayabilir. 'Olası tarama' diye belirt, bulguyu 'kural gereğinden geniş, kapatılmalı mı?' diye yorumla ve " +
         "oturumların tamamlanıp tamamlanmadığını (App-ID, oturum sonu nedeni, bayt) doğrulamayı öner."),
        ("SM'de talep bulunamadı ≠ talep yok",
         "SM'de yalnız son 5 yılın talepleri var. Bu porta dış kaynaklı talep bulunamaması erişimin 5 yıldan eski bir talepte açılmış olabileceği anlamına da gelir: " +
         "'SM'de son 5 yılda talep bulunamadı' de, 'hiç talep yok / izinsiz açılmış' deme; firewall kuralının oluşturulma tarihini ve kural açıklamasını kontrol etmeyi öner."),
        ("Yalnız Carbon Black = doğrulanmamış",
         "Kaynağı yalnız Carbon Black olan (firewall'da izinli oturumu olmayan) kayıt DOĞRULANMAMIŞTIR; 'gerçek dışı' deme, 'firewall kanıtı yok, doğrulanmalı' de."),
        ("Karşı kurum ≠ internet",
         "Erişim türü 'karşı kurum · S2S VPN' (kaynak zonu adında ipsec geçen) ya da 'karşı kurum · özel hat' (core-l3-sw, zone_… gibi zonlar) olan erişim İNTERNETTEN DEĞİLDİR: " +
         "tanımlı bir kurumun VPN tüneli ya da kiralık / özel hattıdır. 'İnternete açık' deme; erişimin o kuruma gerçekten gerekip gerekmediğini ve kapsamını (port, kaynak IP) sorgula. " +
         "'VPN ağ geçidi' (UDP 500 / 4500, IKE / IPsec) internete açık olması GEREKEN tünel ucudur; risk yalnız cihazın sürümü / yamasıdır."),
        ("İç firewall engeli = ulaşmıyor",
         "'İÇ FIREWALL ENGELİ' satırı varsa: dış firewall (ör. ACCESS) bu oturumlara izin veriyor ama içerideki bir firewall (ör. CORE) bu servise gelen oturumların hepsini engelliyor; " +
         "internetten ERİŞİLMEYE ÇALIŞILIYOR ama hedefe ULAŞMIYOR (Carbon Black'te de hedefte gelen bağlantı yok). Core / test domaininde olsa bile 'internetten erişilen core servisi' deme; " +
         "risk düşüktür. Bulgu: dış firewall kuralı gereğinden geniş — daraltılmalı ya da iç firewall'daki engel bilinçli mi doğrulanmalı."),
    ];
    internal static string KanitKurallariMetin => "KANIT KURALLARI:\n" + string.Join("\n", KanitKurallari.Select(k => $"- {k.Ad}: {k.Metin}"));

    static string ServisYonerge => ServisYonergeHam.Replace("{KANIT}", KanitKurallariMetin);
    const string ServisYonergeHam = """
            Sen bir kurumsal ağ güvenliği uzmanısın. Aşağıdaki iç servis (IP:port), firewall (Palo Alto) ve/veya Carbon Black kayıtlarına göre KAYNAĞI PUBLIC (internet) IP olan
            bağlantılar almış. Kısa ve net bir Türkçe değerlendirme yaz (en çok 10 satır, madde işaretli):
            1) Bu ne tür bir servis / süreç?
            2) Gerçekten internetten erişilen bir servis mi, yoksa ajan / tünel / istemci trafiği (ör. Zscaler, VPN, EDR — bağlantı içeriden başlatılmış, dönüş "gelen" görünmüş) mi? Gerekçesiyle.
            3) Nessus'ta DMZ olarak işaretli değilse ve gerçek dış erişimse bunun riski.
            4) Doğrulamak için bakılacak 2–3 somut şey.
            SM talepleri: A) bu porta gelen talep (kaynağı DIŞ / İNTERNET ise bilinçli açılmış), B) başka port, C) sunucu KAYNAK — internetten gelen erişimi ASLA açıklamaz;
            firewall'da izinli dış erişim olup bu porta dış kaynaklı talep yoksa belgesiz açıklıktır (SM'de yalnız son 5 yıl var: "son 5 yılda talep bulunamadı" de, "hiç talep yok" deme).
            {KANIT}
            Emin olmadığın yerde "emin değilim" de; bilmediğin ürün adı uydurma. Yalnız verilen bilgiye dayan.

            Bilgiler:
            """;

    // Tek servisin AI'a giden bağlamı (servis değerlendirmesi ve sohbet ortak): tüm alanlar + exe ön yorumu + dış IP örnekleri
    async Task<string> ServisBaglamAsync(DeServis x, CancellationToken ct)
    {
        string ip = x.Ip; int port = x.Port;
        var kaynak = await OkuAsync($"""
            SELECT TOP 25 DIS_IP, TOPLAM_OTURUM, GUN_SAYISI, SON_GORULME FROM {TKaynak} WHERE IP = @ip AND PORT = @p ORDER BY TOPLAM_OTURUM DESC
            """, r => $"{r.GetString(0)} ({r.GetInt64(1)} oturum, {r.GetInt32(2)} gün)", ct, ("@ip", ip), ("@p", port));
        int kaynakSay = (await OkuAsync($"SELECT COUNT(*) FROM {TKaynak} WHERE IP = @ip AND PORT = @p", r => r.GetInt32(0), ct, ("@ip", ip), ("@p", port)))[0];
        List<DeExeAi> exeAi;
        lock (_aiKilit) exeAi = ExeAdlari(x.Exe).Select(a => _exeAi.GetValueOrDefault(a)).OfType<DeExeAi>().ToList();
        string D2(DateTime? d) => d?.ToString("dd.MM.yyyy HH:mm") ?? "-";
        var sb = new StringBuilder();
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
        if (x.VipTur is "vip" or "vip-port")
            sb.AppendLine("- HEDEF BİR VIP (F5 sanal adresi, VIP envanterinden): bir sunucu DEĞİL. Carbon Black verisinin boş olması BEKLENİR (VIP'te ajan olmaz); "
                + "servisi çalıştıran sunucular yukarıdaki havuz üyeleridir, uygulama / sahip onların ERT kaydından ve havuz adından anlaşılır.");
        if (x.Etiketler is { Count: > 0 } et) sb.AppendLine($"- Etiketler: {string.Join(", ", et)}");
        if (x.Erisim != null) sb.AppendLine($"- Erişim türü (firewall kaynak zonu): {ErisimMetin(x)}");
        if (x.FwCihaz != null) sb.AppendLine($"- Görüldüğü firewall: {x.FwCihaz}");
        if (x.IcEngel != null) sb.AppendLine($"- İÇ FIREWALL ENGELİ: {x.IcEngel} bu servise gelen oturumların hepsini engelliyor (son gün engel {x.SonEngel}, izinli {x.SonOturum}) — dış firewall izin veriyor, hedefe ULAŞMIYOR (kural 'İç firewall engeli').");
        sb.AppendLine($"- DMZ sınıfı: {SinifMetin(x.DomainSinif, x.DmzKaynak)} · EPG: {x.Epg ?? "-"} (Nessus DMZ asset'i eksik olabilir; bu sınıf esastır)");
        sb.AppendLine($"- Nessus DMZ asset'inde: {(x.Dmz == true ? "evet" : x.Dmz == false ? "HAYIR" : "bilinmiyor")}{(x.DmzNot != null ? " (" + x.DmzNot + ")" : "")}");
        foreach (var e in exeAi) sb.AppendLine($"- Exe ön yorumu ({e.Exe}): {e.Ne} · {e.Kategori} · olası yanlış alarm: {e.YanlisAlarm} · {e.Aciklama}");
        sb.AppendLine($"- Farklı dış IP sayısı (kümülatif): {kaynakSay}; en çok oturum açanlar: {(kaynak.Count > 0 ? string.Join(", ", kaynak) : "kayıt yok")}");
        if (D.GetValue("SmKaniti", true))
            sb.Append(SmMetin(port, (await SmTalepleriAsync([ip], ct)).GetValueOrDefault(ip)));
        return sb.ToString();
    }

    // ---------------- Sohbet (kullanıcı: "aynı bağlam içinde AI'a soru sorabileyim, görüşme yapabileyim") ----------------
    // Model istekler arası hatırlamaz: her turda bağlam + tüm geçmiş gönderilir. Bağlam ilk kullanıcı mesajına yazılır (system rolü kullanılmaz;
    // kurumdaki model desteklemeyebilir), ardından "anladım" yanıtı ve görüşme gelir.
    static string SohbetYonerge => SohbetYonergeHam.Replace("{KANIT}", KanitKurallariMetin);
    const string SohbetYonergeHam = """
        Sen bir kurumsal ağ güvenliği uzmanısın ve DeltaFlow'un "İnternetten erişilen servisler" raporu üzerinde bir kullanıcıyla görüşüyorsun.
        Rapor: her gece bir önceki gün taranır; Palo Alto firewall (izinli / engellenen) ve Carbon Black (gelen bağlantı) kayıtlarına göre KAYNAĞI PUBLIC (internet) IP,
        hedefi iç ağ olan servisler (IP:port). Firewall'da izinli oturum = bağlantı dışarıdan başlatılmış; yalnız Carbon Black'te görülen ve süreci ajan / tünel olanlar
        (ör. Zscaler, VPN, EDR) çoğu zaman gerçek dış erişim değildir. "Nessus DMZ" = Tenable'daki DMZ asset'inde olup olmadığı; DMZ dışında internetten erişilen servis risklidir.
        Kurallar: Türkçe ve kısa cevap ver; YALNIZ aşağıdaki bağlamdaki veriye dayan, bağlamda olmayan bir şeyi biliyormuş gibi yazma ("bağlamda yok" de);
        DMZ kararı: EPG adında DMZ geçen (en net), domain'inde host / acc geçen ya da 172.16 / 172.22 aralığındaki segment DMZ'dir (Nessus asset'i eksik olabilir);
        CORE / TEST domaininde internetten erişilen servis ciddi risktir.
        SM talepleri bağlamda rolüne göre gruplu verilir: A) sunucu HEDEF + bu port (kaynağı dış / internet ise erişim bilinçli açılmış), B) başka port, C) sunucu KAYNAK —
        C grubu internetten GELEN erişimi ASLA açıklamaz; talep rollerini karıştırma.
        ürün / exe tanımıyorsan uydurma; sayı verirken bağlamdaki sayıları kullan; gerekirse madde işareti kullan.
        {KANIT}
        """;

    public async Task<object> SohbetAsync(DeSohbetIstek istek, CancellationToken ct)
    {
        if (!AiAcik) throw new InvalidOperationException("AI bağlantısı tanımlı değil (Ai:Url).");
        var mesajlar = (istek.Mesajlar ?? []).Where(m => !string.IsNullOrWhiteSpace(m.Metin))
            .Select(m => (Rol: m.Rol == "assistant" ? "assistant" : "user", Metin: m.Metin.Length > 4000 ? m.Metin[..4000] : m.Metin)).ToList();
        if (mesajlar.Count == 0 || mesajlar[^1].Rol != "user") throw new InvalidOperationException("Soru boş.");
        int maxTur = D.GetValue("AiSohbetMaxMesaj", 20);
        if (mesajlar.Count > maxTur) mesajlar = mesajlar[^maxTur..];
        if (mesajlar[0].Rol != "user") mesajlar = mesajlar.Skip(1).ToList();
        var l = await ListeAsync(14, ct);
        string baglam, baslik;
        if (istek.Ip is { Length: > 0 } ip && istek.Port is int port)
        {
            var x = l.Servisler.FirstOrDefault(s => s.Ip == ip && s.Port == port);
            if (x == null && istek.IncelemeId == null) throw new InvalidOperationException("Servis bulunamadı.");
            baglam = $"TEK SERVİS {ip}:{port} (kullanıcı bu servisi inceliyor):\n" + (x != null ? await ServisBaglamAsync(x, ct) : "");
            if (istek.IncelemeId is int iid) baglam += await IncelemeBaglamAsync(iid, x != null, ct);
            baslik = $"{ip}:{port}{(istek.IncelemeId != null ? " + inceleme geçmişi" : "")}";
        }
        else (baglam, baslik) = GenelBaglam(l, istek.Servisler);
        var gonder = new List<(string, string)>
        {
            ("user", SohbetYonerge + "\nBAĞLAM:\n" + baglam + "\nBu bağlamı aklında tut; şimdi kullanıcının sorularını cevaplayacaksın."),
            ("assistant", "Bağlamı aldım. Sorunuzu bekliyorum.")
        };
        gonder.AddRange(mesajlar);
        var sw = System.Diagnostics.Stopwatch.StartNew();
        string cevap = await islev.ChatAsync(gonder, ct);
        return new { cevap, model = AiModel, sure = sw.ElapsedMilliseconds, baglam, baglamBaslik = baslik, baglamKarakter = baglam.Length };
    }

    // Sayfadaki (süzülmüş) liste: özet sayılar + servis başına tek satır; DisErisim:AiSohbetMaxKarakter (24000) sınırında kesilir
    (string Metin, string Baslik) GenelBaglam(DeListe l, List<string>? anahtarlar)
    {
        var secim = anahtarlar is { Count: > 0 } ? anahtarlar.ToHashSet() : null;
        var sv = (secim == null ? l.Servisler : l.Servisler.Where(x => secim.Contains($"{x.Ip}:{x.Port}"))).Where(x => x.Dislama == null).ToList();   // dışlananlar bağlama girmez
        int max = D.GetValue("AiSohbetMaxKarakter", 24000);
        string D2(DateTime? d) => d?.ToString("dd.MM.yyyy") ?? "-";
        bool SonGun(DeServis x) => l.SonGun is { } sg && x.Son >= sg;
        var sb = new StringBuilder();
        sb.AppendLine($"Son taranan gün: {D2(l.SonGun)} · kayıt {D2(l.IlkGun)} gününden beri · Nessus DMZ asset'i: {l.DmzBilgi ?? "bilinmiyor (" + l.DmzHata + ")"}");
        sb.AppendLine($"{(secim == null ? "Tüm liste" : "Kullanıcının ekranda süzdüğü liste")}: {sv.Count} servis, {sv.Select(x => x.Ip).Distinct().Count()} IP · son günde erişilen {sv.Count(SonGun)} · " +
            $"DMZ dışı (EPG / domain / IP aralığı ve Nessus) {sv.Count(x => x.DomainSinif != "DMZ" && x.Dmz != true)} · CORE / TEST domaininde {sv.Count(RiskliDomain)} · ERT'de uygulaması yok {sv.Count(x => x.Uygulama == null)} · yalnız Carbon Black {sv.Count(x => x.Kaynak == "CB")} · " +
            $"firewall'da izinli {sv.Count(x => (x.Kaynak ?? "").Contains("FW"))} · karşı kurum (S2S VPN / özel hat, internet DEĞİL) {sv.Count(x => x.Erisim is "vpn" or "ozelhat")} · VPN ağ geçidi {sv.Count(x => x.Erisim == "vpngw")} · son gün yalnız engellenen (ayrı liste) {l.Engel.Count}");
        lock (_aiKilit)
            if (_exeAi.Count > 0)
                sb.AppendLine("Exe ön yorumları (AI): " + string.Join(" | ", _exeAi.Values.Select(e => $"{e.Exe} = {e.Ne} ({e.YanlisAlarm switch { "evet" => "olası yanlış alarm", "hayır" => "gerçek servis", _ => "emin değil" }})")));
        sb.AppendLine("Servisler (IP:port | kaynak · erişim türü | son gün izinli oturum / dış IP | son gün engellenen | toplam oturum, gün | ilk – son görülme | ERT uygulaması | segment · domain | VIP | DMZ / domain sınıfı | exe | firewall kuralı):");
        int yazilan = 0;
        foreach (var x in sv.OrderByDescending(x => SonGun(x)).ThenBy(x => x.Dmz == false ? 0 : 1).ThenByDescending(x => x.SonOturum ?? 0))
        {
            string satir = $"{x.Ip}:{x.Port} | {x.Kaynak}{(x.Erisim is { } er && er != "internet" ? " · " + ErisimMetin(x) : "")} | {(SonGun(x) ? $"{x.SonOturum ?? 0} / {x.SonDisIp ?? 0}" : "son günde yok")} | {x.SonEngel ?? 0} | {x.Toplam}, {x.Gun} gün | " +
                $"{D2(x.Ilk)} – {D2(x.Son)} | {x.Uygulama ?? "ERT'de yok"} | {x.Segment ?? "-"} · {x.Kurum ?? "-"} | {x.Vip ?? "-"} | " +
                $"{(x.DomainSinif == "DMZ" ? $"DMZ ({x.DmzKaynak})" : x.DomainSinif ?? (x.Dmz == true ? "DMZ (Nessus)" : "DMZ DIŞI"))} | {string.Join(", ", ExeAdlari(x.Exe)).IfBos("-")} | {(x.Kural is { Length: > 60 } k ? k[..60] + "…" : x.Kural ?? "-")}";
            // SM özeti yalnız önbellekte varsa (liste görüşmesinde her turda yüzlerce IP için SM sorgusu atılmaz; risk taraması önbelleği doldurur)
            List<DeSmTalep>? smL = null;
            lock (_smKilit) if (_sm.TryGetValue(x.Ip, out var smc)) smL = smc.L;
            if (smL != null) satir += " | " + SmOzet(x.Port, smL);
            if (sb.Length + satir.Length > max) { sb.AppendLine($"… (karakter sınırı: {sv.Count - yazilan} servis daha bağlama sığmadı; kullanıcıya süzgeçle listeyi daraltmasını önerebilirsin)"); break; }
            sb.AppendLine(satir); yazilan++;
        }
        return (sb.ToString(), secim == null ? $"tüm liste ({sv.Count} servis)" : $"ekrandaki liste ({sv.Count} servis)");
    }
}

static class DeMetinUzanti
{
    public static string IfBos(this string s, string v) => string.IsNullOrEmpty(s) ? v : s;
}
