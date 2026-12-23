using DisErisimServisi;

// ---------------------------------------------------------------------------
// DeltaFlow Dış Erişim servisi: her gece bir önceki günü (00:00–24:00) tarar; internetten (public IP'lerden) erişilen iç servisleri
// (IP + port) Palo Alto firewall ve Carbon Black (Splunk) verisinden bulur, doku DB'deki DF_DIS_ERISIM* tablolarına yazar
// (sql/dis_erisim.sql). DeltaFlow'daki "Dış erişim" sayfası bu tabloları okur.
//
// Ayarlar: exe'nin yanındaki appsettings.json / appsettings.Production.json. "AyarDosyasi" verilirse (ör. DeltaFlow'un
// appsettings.Production.json'u) önce o okunur: Splunk, Firewall ve ConnectionStrings tek yerde kalır; servisin kendi dosyası üstüne yazar.
//
// Kullanım:
//   DisErisimServisi.exe                      → Windows servisi / konsol: her gün DisErisim:CalismaSaati'nde (varsayılan 02:30) çalışır
//   DisErisimServisi.exe --simdi              → bir kez çalışır (eksik kalan günler, en çok DisErisim:MaxGeriGun) ve çıkar
//   DisErisimServisi.exe --tarih=2026-11-27   → yalnız o günü (yeniden) tarar ve çıkar
//   DisErisimServisi.exe --deneme             → Splunk'a sorar, sonucu ekrana yazar, veritabanına YAZMAZ
//   DisErisimServisi.exe --asn                → IP → ASN toplu dosyasını (iptoasn) indirip DF_IP_ASN'a yükler (günde bir kendiliğinden de yapılır)
//   DisErisimServisi.exe --ipkurum            → dış IP'lerin netname / kurum / ülke bilgisini RDAP'tan DF_IP_KURUM'a doldurur (--deneme ile yalnız bekleyen sayısı)
//   DisErisimServisi.exe --engel-doldur=30    → geçmiş N günün firewall'unda "izin vermeyip engelleyen" cihazları bulur, FW_ENGEL_CIHAZ'ı BOŞ olan servislere yazar ve çıkar
// Servis kurulumu (yönetici PowerShell):
//   sc.exe create "DeltaFlowDisErisim" binPath= "D:\DeltaFlow\DisErisimServisi\DisErisimServisi.exe" start= delayed-auto obj= "DOMAIN\servis_hesabi" password= ...
// ---------------------------------------------------------------------------

string temel = AppContext.BaseDirectory;
var on = new ConfigurationBuilder().SetBasePath(temel)
    .AddJsonFile("appsettings.json", true).AddJsonFile("appsettings.Production.json", true).AddCommandLine(args).Build();

var builder = Host.CreateApplicationBuilder(new HostApplicationBuilderSettings { Args = args, ContentRootPath = temel });
builder.Configuration.Sources.Clear();
// AyarDosyasi: tek yol ya da dizi (ör. DeltaFlow'un appsettings.json'u ve appsettings.Production.json'u — sırayla, sonraki öncekinin üstüne yazar)
var ayarlar = on.GetSection("AyarDosyasi").GetChildren().Select(c => c.Value).Append(on["AyarDosyasi"])
    .Where(x => !string.IsNullOrWhiteSpace(x)).Select(x => Path.IsPathRooted(x!) ? x! : Path.GetFullPath(Path.Combine(temel, x!))).ToList();
var okunan = new List<string>();   // açılışta loga yazılır: hangi ayar dosyası okundu / bulunamadı
foreach (var yol in ayarlar)
{
    if (!File.Exists(yol)) { okunan.Add($"BULUNAMADI (AyarDosyasi): {yol}"); continue; }
    builder.Configuration.AddJsonFile(yol, optional: false, reloadOnChange: false);
    okunan.Add($"okundu (AyarDosyasi): {yol}");
}
foreach (var ad in new[] { "appsettings.json", "appsettings.Production.json" })
{
    string yol = Path.Combine(temel, ad);
    builder.Configuration.AddJsonFile(yol, true);
    okunan.Add($"{(File.Exists(yol) ? "okundu" : "yok")}: {yol}");
}
builder.Configuration.AddEnvironmentVariables("DISERISIM_").AddCommandLine(args);

builder.Services.AddWindowsService(o => o.ServiceName = "DeltaFlowDisErisim");
// günlük log dosyası: <exe klasörü>\logs\diserisim_yyyyMMdd.log (DisErisim:LogKlasoru ile değişir; son DisErisim:LogSaklamaGun=30 gün)
builder.Logging.AddProvider(new DosyaLog(builder.Configuration["DisErisim:LogKlasoru"] is { Length: > 0 } lk ? lk : Path.Combine(temel, "logs"),
    builder.Configuration.GetValue("DisErisim:LogSaklamaGun", 30)));
builder.Services.AddSingleton<Tarayici>();

bool tekSefer = args.Any(a => a is "--simdi" or "--deneme" || a.StartsWith("--tarih") || a.StartsWith("--engel-doldur") || a == "--ipkurum" || a == "--asn");
if (!tekSefer) builder.Services.AddHostedService<Zamanlayici>();
if (!tekSefer) builder.Services.AddHostedService<IpKurumZamanlayici>();
if (!tekSefer) builder.Services.AddHostedService<AsnZamanlayici>();

var host = builder.Build();
{
    var l0 = host.Services.GetRequiredService<ILoggerFactory>().CreateLogger("Ayarlar");
    foreach (var o in okunan) l0.LogInformation("Ayar dosyası {Durum}", o);
    var c0 = host.Services.GetRequiredService<IConfiguration>();
    l0.LogInformation("Splunk: {Splunk} · veritabanı: {Db} · firewall indeksi: {Fw}",
        string.IsNullOrWhiteSpace(c0["Splunk:BaseUrl"]) ? "TANIMSIZ (Splunk:BaseUrl)" : c0["Splunk:BaseUrl"],
        !string.IsNullOrWhiteSpace(c0["DisErisim:Baglanti"]) ? "DisErisim:Baglanti" : !string.IsNullOrWhiteSpace(c0.GetConnectionString("Envanter")) ? "ConnectionStrings:Envanter" : "TANIMSIZ (ConnectionStrings:Envanter)",
        c0["Firewall:Index"] ?? "fw_paloalto (varsayılan)");
}
if (!tekSefer) { await host.RunAsync(); return; }

var t = host.Services.GetRequiredService<Tarayici>();
var log = host.Services.GetRequiredService<ILogger<Program>>();
using var cts = new CancellationTokenSource();
Console.CancelKeyPress += (_, e) => { e.Cancel = true; cts.Cancel(); };
try
{
    bool deneme = args.Contains("--deneme");
    if (args.Contains("--asn")) await t.AsnYukleAsync(true, cts.Token);
    else if (args.Contains("--ipkurum")) await t.IpKurumDoldurAsync(deneme, cts.Token);
    else if (args.FirstOrDefault(a => a.StartsWith("--engel-doldur")) is { } ed)
    {
        int n = int.TryParse(ed.Split('=', 2).ElementAtOrDefault(1), out var n0) ? n0 : 30;
        await t.EngelDoldurAsync(Math.Clamp(n, 1, 90), deneme, cts.Token);
    }
    else if (args.FirstOrDefault(a => a.StartsWith("--tarih")) is { } ta)
    {
        if (!DateTime.TryParse(ta.Split('=', 2).ElementAtOrDefault(1), out var gun)) { log.LogError("--tarih=yyyy-aa-gg biçiminde olmalı."); Environment.ExitCode = 2; return; }
        await t.GunuTaraAsync(gun.Date, deneme, cts.Token);
    }
    else if (deneme) await t.GunuTaraAsync(DateTime.Today.AddDays(-1), true, cts.Token);
    else await t.EksikGunleriTaraAsync(cts.Token);
}
catch (Exception ex) { log.LogError(ex, "Tarama başarısız"); Environment.ExitCode = 1; }

// Her gün DisErisim:CalismaSaati'nde (yerel saat) eksik kalan günleri tarar; servis açılınca dünkü gün taranmamışsa 2 dk sonra hemen tarar
sealed class Zamanlayici(Tarayici t, IConfiguration cfg, ILogger<Zamanlayici> log) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        double bekle = cfg.GetValue("DisErisim:AcilisBeklemeDakika", 2.0);
        log.LogInformation("Zamanlayıcı modu: ilk tarama (eksik günler) {Dk} dk sonra başlayacak, sonra her gün {Saat}. Hemen denemek için --deneme ya da --simdi ile çalıştırın.",
            bekle, cfg["DisErisim:CalismaSaati"] ?? "02:30");
        try { await Task.Delay(TimeSpan.FromMinutes(bekle), ct); } catch (OperationCanceledException) { return; }
        while (!ct.IsCancellationRequested)
        {
            try { await t.EksikGunleriTaraAsync(ct); }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { return; }
            catch (Exception ex) { log.LogError(ex, "Gece taraması başarısız"); }
            // İÇ FIREWALL ENGELİ geçmişi (kullanıcı: "elle çalıştırma demeyelim, kendisi düzeltsin"): servis bu sürümle ilk açıldığında BİR KEZ son DisErisim:EngelDoldurGun (30)
            // günü doldurur (--engel-doldur ile aynı); başarılı olunca exe klasörüne işaret dosyası yazılır, bir daha çalışmaz. 0 = kapalı.
            string isaret = Path.Combine(AppContext.BaseDirectory, "engel_dolduruldu.txt");
            int egun = cfg.GetValue("DisErisim:EngelDoldurGun", 30);
            if (egun > 0 && !File.Exists(isaret))
                try
                {
                    log.LogInformation("İç firewall engeli: son {N} gün bir kez dolduruluyor (önceki taramalarda görülen servisler için)…", egun);
                    await t.EngelDoldurAsync(Math.Clamp(egun, 1, 90), false, ct);
                    File.WriteAllText(isaret, $"{DateTime.Now:yyyy-MM-dd HH:mm:ss} son {egun} gün dolduruldu");
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested) { return; }
                catch (Exception ex) { log.LogError(ex, "İç firewall engeli doldurulamadı (bir sonraki açılışta yeniden denenir; elle: --engel-doldur=30)"); }
            // DIŞ IP NETNAME / KURUM / ÜLKE (RDAP) artık ayrı zamanlayıcıda (IpKurumZamanlayici, IpKurum.cs): taramayı beklemez
            var saat = TimeSpan.TryParse(cfg["DisErisim:CalismaSaati"], out var s) ? s : new TimeSpan(2, 30, 0);
            var sonraki = DateTime.Today.Add(saat);
            if (sonraki <= DateTime.Now) sonraki = sonraki.AddDays(1);
            log.LogInformation("Sonraki tarama: {Zaman}", sonraki);
            try { await Task.Delay(sonraki - DateTime.Now, ct); } catch (OperationCanceledException) { return; }
        }
    }
}

// Basit günlük dosya logu (dış paket yok): her satır "yyyy-MM-dd HH:mm:ss SEVİYE [kategori] mesaj"
sealed class DosyaLog(string klasor, int saklamaGun) : ILoggerProvider
{
    readonly object _kilit = new();
    bool _temizlendi;
    public ILogger CreateLogger(string kategori) => new Yazici(this, kategori.Split('.').Last());
    public void Dispose() { }
    void Yaz(string satir)
    {
        try
        {
            lock (_kilit)
            {
                Directory.CreateDirectory(klasor);
                File.AppendAllText(Path.Combine(klasor, $"diserisim_{DateTime.Now:yyyyMMdd}.log"), satir + Environment.NewLine);
                if (!_temizlendi)
                {
                    _temizlendi = true;
                    foreach (var f in Directory.GetFiles(klasor, "diserisim_*.log").Where(f => File.GetLastWriteTime(f) < DateTime.Now.AddDays(-Math.Max(1, saklamaGun))))
                        try { File.Delete(f); } catch { }
                }
            }
        }
        catch { }   // log yazılamaması taramayı bozmasın
    }
    sealed class Yazici(DosyaLog d, string kategori) : ILogger
    {
        public IDisposable? BeginScope<T>(T state) where T : notnull => null;
        public bool IsEnabled(LogLevel l) => l >= LogLevel.Information && (l >= LogLevel.Warning || !kategori.StartsWith("Http"));
        public void Log<T>(LogLevel l, EventId e, T state, Exception? ex, Func<T, Exception?, string> f)
        {
            if (!IsEnabled(l)) return;
            d.Yaz($"{DateTime.Now:yyyy-MM-dd HH:mm:ss} {l.ToString().ToUpperInvariant(),-11} [{kategori}] {f(state, ex)}{(ex != null ? Environment.NewLine + ex : "")}");
        }
    }
}
