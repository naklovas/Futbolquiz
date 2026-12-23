using Microsoft.Data.SqlClient;

// IP BİLGİ API'Sİ (kullanıcı, acil: "IP gelecek; VIP mi değil mi; VIP değilse o IP'nin portlarındaki uygulamalar, varlık muhafızı / sahibi, dışa açık mı,
// hangi IP'lerden gelinmiş, IP, hostname, port, segment, domain; VIP ise adı ve altındaki sunucular, sunucuların tüm portları, uygulamaları, muhafız / sahip,
// dıştan erişiliyor mu, erişiliyorsa hangi IP'ler"). GET /api/ipbilgi?ip=…&disIp=100
// Kaynaklar: VIP / havuz üyeleri = vip_envanteri (EnvanterSnapshot.VipMembers); uygulama + port = ERT (IPADDRESS / PORT, VIP_IP / VIP_PORT);
// muhafız / sahip = ERT_APPLICATIONDETAIL (yoksa ERT satırı); segment / domain = segment envanteri; dışa açık + dış IP'ler = gece servisinin DF_DIS_ERISIM /
// DF_DIS_ERISIM_KAYNAK tabloları. Dışa açık = gece taramasında izinli dış oturum görülmüş VE iç firewall (ör. CORE) hepsini engellemiyor (FW_ENGEL_CIHAZ).
sealed partial class DisErisimService
{
    public async Task<IpBilgi> IpBilgiAsync(string ip, int disIpMax, CancellationToken ct)
    {
        var env = await envanter.GetAsync(false, ct);
        var uyeler = env.VipMembers(ip);
        bool vip = uyeler.Count > 0;
        var sunucuIp = vip ? uyeler.Select(u => u.Ip).Distinct().ToList() : [ip];
        var sorulan = sunucuIp.Append(ip).Distinct().ToList();
        var de = await IbDisErisimAsync(sorulan, ct);
        var kay = await IbKaynakAsync(sorulan, Math.Clamp(disIpMax, 0, 5000), ct);

        IbErisim Erisim(string i, string port)
        {
            int.TryParse(port, out int p);
            if (!de.TryGetValue((i, p), out var d)) return new IbErisim(false, "görülmedi", null, null, null, null, 0, []);
            bool icEngel = d.Engelleyen is { Length: > 0 } && d.Kaynak == "FW" && (d.SonEngel ?? 0) > 0 && (d.SonEngel ?? 0) * 2 >= (d.SonOturum ?? 0);
            var k = kay.TryGetValue((i, p), out var kl) ? kl : (0, []);
            return new IbErisim(!icEngel, icEngel ? $"iç firewall engelliyor ({d.Engelleyen}) — dış firewall izin veriyor ama hedefe ulaşmıyor" : "dışarıdan erişiliyor",
                d.Ilk, d.Son, d.SonOturum, icEngel ? d.Engelleyen : null, k.Item1, k.Item2);
        }
        List<IbUygulama> Uyg(IEnumerable<HostApp> satirlar) => satirlar
            .Where(h => !string.IsNullOrWhiteSpace(h.AppName) && !env.IsSystemApp(h.AppName!))
            .GroupBy(h => h.AppName!.Trim(), StringComparer.OrdinalIgnoreCase)
            .Select(g =>
            {
                env.Detay.TryGetValue(g.Key, out var dt);
                return new IbUygulama(g.Key, dt?.Muhafiz ?? g.Select(h => h.VarlikMuhafizi).FirstOrDefault(x => !string.IsNullOrWhiteSpace(x)),
                    dt?.Sahip ?? g.Select(h => h.UygulamaVarlikSahibi).FirstOrDefault(x => !string.IsNullOrWhiteSpace(x)));
            }).ToList();

        IbSunucu Sunucu(string i)
        {
            var apps = env.AppsOnIp(i);
            var seg = env.FindSegment(i);
            string? host = apps.Select(h => h.UnixName).FirstOrDefault(x => !string.IsNullOrWhiteSpace(x))
                ?? uyeler.Where(u => u.Ip == i).Select(u => u.Hostname).FirstOrDefault(x => !string.IsNullOrWhiteSpace(x))
                ?? env.MemberOf(i).Select(u => u.Hostname).FirstOrDefault(x => !string.IsNullOrWhiteSpace(x));
            // portlar: ERT'deki portlar + VIP havuzundaki üye portları + gece taramasında dışarıdan görülen portlar
            var portlar = apps.Select(h => h.Port).Concat(uyeler.Where(u => u.Ip == i).Select(u => u.Port))
                .Concat(de.Keys.Where(k => k.Ip == i).Select(k => k.Port.ToString()))
                .Where(x => !string.IsNullOrWhiteSpace(x) && x != "0").Select(x => x!.Trim()).Distinct()
                .OrderBy(x => int.TryParse(x, out var n) ? n : int.MaxValue).ToList();
            return new IbSunucu(i, host, seg?.Label, seg?.Domain, seg?.Vlan,
                portlar.Select(p => new IbPort(p, Uyg(apps.Where(h => h.Port?.Trim() == p)), Erisim(i, p))).ToList(),
                Uyg(apps.Where(h => string.IsNullOrWhiteSpace(h.Port))));
        }

        if (!vip) return new IpBilgi(ip, false, null, null, [Sunucu(ip)]);
        // VIP ADI: F5 havuz adı (vip_envanteri) + ERT'de bu VIP'e kayıtlı uygulama / web sitesi (VIP_IP + VIP_PORT)
        var vipPort = uyeler.GroupBy(u => u.LbPort ?? "").OrderBy(g => int.TryParse(g.Key, out var n) ? n : int.MaxValue).Select(g =>
        {
            var m = env.Match(ip, g.Key);
            var ert = m.Kind == "vip" ? m.Apps : [];
            return new IbVipPort(g.Key, g.Select(u => u.Pool?.Replace("/Common/", "")).OfType<string>().Where(x => x.Length > 0).Distinct().ToList(),
                Uyg(ert), ert.Select(h => h.Website).OfType<string>().Where(x => !string.IsNullOrWhiteSpace(x)).Distinct().ToList(),
                g.Select(u => $"{u.Ip}:{u.Port}").Distinct().ToList(), Erisim(ip, g.Key));
        }).ToList();
        string vipAdi = string.Join(" | ", vipPort.SelectMany(v => v.Havuz).Distinct()) is { Length: > 0 } h ? h
            : string.Join(" | ", vipPort.SelectMany(v => v.Uygulamalar.Select(u => u.Ad)).Distinct()) is { Length: > 0 } a ? a : ip;
        return new IpBilgi(ip, true, vipAdi, vipPort, sunucuIp.Select(Sunucu).ToList());
    }

    sealed record IbDe(string? Kaynak, string? Engelleyen, long? SonOturum, long? SonEngel, DateTime? Ilk, DateTime? Son);

    async Task<Dictionary<(string Ip, int Port), IbDe>> IbDisErisimAsync(List<string> ipler, CancellationToken ct)
    {
        var p = ipler.Select((x, i) => ($"@p{i}", (object)x)).ToArray();
        string liste = string.Join(", ", p.Select(x => x.Item1));
        string Sql(bool engel) => $"""
            SELECT IP, PORT, KAYNAK, {(engel ? "FW_ENGEL_CIHAZ" : "CAST(NULL AS NVARCHAR(400))")}, SON_OTURUM, SON_ENGEL, ILK_GORULME, SON_GORULME
            FROM {TAna} WHERE IP IN ({liste})
            """;
        static long? L(SqlDataReader r, int i) => r.IsDBNull(i) ? null : Convert.ToInt64(r.GetValue(i));
        static string? S(SqlDataReader r, int i) => r.IsDBNull(i) ? null : Convert.ToString(r.GetValue(i));
        List<((string, int), IbDe)> l;
        try { l = await OkuAsync(Sql(true), r => ((S(r, 0)!, Convert.ToInt32(r.GetValue(1))), new IbDe(S(r, 2), S(r, 3), L(r, 4), L(r, 5), Dt(r, 6), Dt(r, 7))), ct, p); }
        catch (SqlException ex) when (ex.Number == 207)   // FW_ENGEL_CIHAZ kolonu yok (sql/dis_erisim.sql çalışmamış)
        { l = await OkuAsync(Sql(false), r => ((S(r, 0)!, Convert.ToInt32(r.GetValue(1))), new IbDe(S(r, 2), S(r, 3), L(r, 4), L(r, 5), Dt(r, 6), Dt(r, 7))), ct, p); }
        return l.GroupBy(x => x.Item1).ToDictionary(g => g.Key, g => g.First().Item2);
    }

    // servis başına en çok oturum açan ilk N dış IP + toplam dış IP sayısı
    async Task<Dictionary<(string Ip, int Port), (int, List<IbDisIp>)>> IbKaynakAsync(List<string> ipler, int max, CancellationToken ct)
    {
        var p = ipler.Select((x, i) => ($"@p{i}", (object)x)).Append(("@m", max)).ToArray();
        var l = await OkuAsync($"""
            SELECT IP, PORT, DIS_IP, ILK_GORULME, SON_GORULME, TOPLAM_OTURUM, N FROM (
              SELECT IP, PORT, DIS_IP, ILK_GORULME, SON_GORULME, TOPLAM_OTURUM, COUNT(*) OVER (PARTITION BY IP, PORT) AS N,
                     ROW_NUMBER() OVER (PARTITION BY IP, PORT ORDER BY TOPLAM_OTURUM DESC) AS R
              FROM {TKaynak} WHERE IP IN ({string.Join(", ", ipler.Select((_, i) => $"@p{i}"))})) x
            WHERE R <= @m OR (@m = 0 AND R = 1)
            """, r => (Ip: r.GetString(0), Port: r.GetInt32(1), D: new IbDisIp(r.GetString(2), Dt(r, 3), Dt(r, 4), r.GetInt64(5)), N: r.GetInt32(6)), ct, p);
        return l.GroupBy(x => (x.Ip, x.Port)).ToDictionary(g => g.Key, g => (g.First().N, max == 0 ? new List<IbDisIp>() : g.Select(x => x.D).ToList()));
    }
}

record IpBilgi(string Ip, bool Vip, string? VipAdi, List<IbVipPort>? VipPortlari, List<IbSunucu> Sunucular);
record IbVipPort(string Port, List<string> Havuz, List<IbUygulama> Uygulamalar, List<string> WebSitesi, List<string> Uyeler, IbErisim DisErisim);
record IbSunucu(string Ip, string? Hostname, string? Segment, string? Domain, string? Vlan, List<IbPort> Portlar, List<IbUygulama> PortsuzUygulamalar);
record IbPort(string Port, List<IbUygulama> Uygulamalar, IbErisim DisErisim);
record IbUygulama(string Ad, string? VarlikMuhafizi, string? VarlikSahibi);
record IbErisim(bool DisaAcik, string Durum, DateTime? IlkGorulme, DateTime? SonGorulme, long? SonGunOturum, string? EngelleyenIcFirewall, int DisIpSayisi, List<IbDisIp> DisIpler);
record IbDisIp(string Ip, DateTime? IlkGorulme, DateTime? SonGorulme, long Oturum);
