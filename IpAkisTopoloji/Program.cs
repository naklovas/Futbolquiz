using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using AppRel;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Negotiate;
using Microsoft.Extensions.Caching.Memory;

var builder = WebApplication.CreateBuilder(args);

// Tüm ayarlar (Splunk, AppResponse, envanter) appsettings.json'dan okunur.

builder.Services.AddHttpClient("splunk", c => c.Timeout = TimeSpan.FromMinutes(10))
    .ConfigurePrimaryHttpMessageHandler(() => CreateHandler(builder.Configuration.GetValue("Splunk:IgnoreSslErrors", false)));

builder.Services.AddHttpClient("appresponse", c => c.Timeout = TimeSpan.FromMinutes(3))
    .ConfigurePrimaryHttpMessageHandler(() => CreateHandler(builder.Configuration.GetValue("AppResponseIgnoreSslErrors", true)));

// Opinnate oturum çereziyle çalışıyor: çerezler kodda elle taşınır (havuzdaki handler'ın kendi çerez kabı karışmasın)
builder.Services.AddHttpClient("opinnate", c => c.Timeout = TimeSpan.FromMinutes(2))
    .ConfigurePrimaryHttpMessageHandler(() =>
    {
        var h = (HttpClientHandler)CreateHandler(builder.Configuration.GetValue("Opinnate:IgnoreSslErrors", false));
        h.UseCookies = false;
        return h;
    });

// Nessus / Tenable.sc (Nessus.cs): iç sertifika — IgnoreSslErrors yalnız bu bağlantıyı etkiler
builder.Services.AddHttpClient("nessus", c => c.Timeout = TimeSpan.FromMinutes(builder.Configuration.GetValue("Nessus:TimeoutMinutes", 2)))
    .ConfigurePrimaryHttpMessageHandler(() => CreateHandler(builder.Configuration.GetValue("Nessus:IgnoreSslErrors", false)));

builder.Services.AddHttpClient("ai", c => c.Timeout = TimeSpan.FromMinutes(builder.Configuration.GetValue("Ai:TimeoutMinutes", 3.0)))
    .ConfigurePrimaryHttpMessageHandler(() => CreateHandler(builder.Configuration.GetValue("Ai:IgnoreSslErrors", true)));

// Güvenlik ilanları (Guvenlik.cs): dış RSS / duyuru kaynakları — isteğe bağlı vekil sunucu Guvenlik:Proxy
builder.Services.AddHttpClient("guvenlik", c => c.Timeout = TimeSpan.FromMinutes(3))
    .ConfigurePrimaryHttpMessageHandler(() => GuvenlikService.Handler(builder.Configuration));

builder.Services.AddSingleton<EnvanterService>();
builder.Services.AddSingleton<IslevService>();
builder.Services.AddSingleton<EksikService>();
builder.Services.AddSingleton<HttpSysKayitService>();
builder.Services.AddSingleton<SegmentTaramaService>();
builder.Services.AddSingleton<ServisImzaService>();
builder.Services.AddSingleton<NessusService>();
builder.Services.AddSingleton<UcmdbService>();
builder.Services.AddSingleton<DisErisimService>();
builder.Services.AddSingleton<KriptoService>();
builder.Services.AddSingleton<WafService>();
builder.Services.AddSingleton<UpdateService>();
builder.Services.AddSingleton<SurumService>();
builder.Services.AddSingleton<GuvenlikService>();
builder.Services.AddSingleton<GuvenlikTaramaService>();
builder.Services.AddHostedService<GuvenlikZamanlayici>();
builder.Services.AddHostedService<UsomZamanlayici>();
// Dış IP → netname / kurum / ülke: DF_IP_KURUM'u gece servisi (DisErisimServisi) doldurur, DeltaFlow yalnız okur
builder.Services.AddSingleton<IpKurumService>();
builder.Services.AddSingleton<DmzService>();
builder.Services.AddHostedService<DisErisimRiskZamanlayici>();   // yeni gece taraması → AI risk taraması (DisErisim:RiskOtomatik)
builder.Services.AddSingleton<FizikselService>();
builder.Services.AddSingleton<ZafiyetService>();
builder.Services.AddSingleton<BirimService>();
builder.Services.AddMemoryCache();

// Windows Authentication: IIS'te IIS'in Windows Auth'u, Kestrel'de Negotiate kullanılır.
bool authEnabled = builder.Configuration.GetValue("Auth:Enabled", true);
if (authEnabled)
    builder.Services.AddAuthentication(NegotiateDefaults.AuthenticationScheme).AddNegotiate();

// CEVAP SIKIŞTIRMA (kullanıcı: "dış erişim çok yavaş, gün geçtikçe yavaşlıyor"): /api/diserisim 20 bin servisle ~18 MB JSON (tekrar eden alan adları, günlük seriler) — gzip / brotli
// ile ~10 kat küçülür. İç ağ uygulaması; HTTPS'te de açık (Compression:Kapali=true ile kapatılır). IIS'in kendi dinamik sıkıştırması açıksa çift sıkıştırma olmaz (zaten sıkışmış yanıtı geçer).
if (!builder.Configuration.GetValue("Compression:Kapali", false))
{
    builder.Services.AddResponseCompression(o =>
    {
        o.EnableForHttps = true;
        o.Providers.Add<Microsoft.AspNetCore.ResponseCompression.BrotliCompressionProvider>();
        o.Providers.Add<Microsoft.AspNetCore.ResponseCompression.GzipCompressionProvider>();
        o.MimeTypes = Microsoft.AspNetCore.ResponseCompression.ResponseCompressionDefaults.MimeTypes.Concat(["application/json", "text/csv"]);
    });
    builder.Services.Configure<Microsoft.AspNetCore.ResponseCompression.BrotliCompressionProviderOptions>(o => o.Level = System.IO.Compression.CompressionLevel.Fastest);
    builder.Services.Configure<Microsoft.AspNetCore.ResponseCompression.GzipCompressionProviderOptions>(o => o.Level = System.IO.Compression.CompressionLevel.Fastest);
}
var app = builder.Build();
if (!app.Configuration.GetValue("Compression:Kapali", false)) app.UseResponseCompression();
if (authEnabled && Yetki.Tanimsiz(app.Configuration) is { Count: > 0 } tanimsiz)
    app.Logger.LogWarning("DokuPanel yetkisi TANIMSIZ (Yetki:<Ad> boş → bu yetki kimsede yok): {Yetkiler}", string.Join(", ", tanimsiz));

app.Logger.LogInformation("AppResponse cihaz sayısı: {Count}", app.Configuration.GetSection("Servers").GetChildren().Count());
app.Logger.LogInformation("Splunk BaseUrl: {Url}", app.Configuration["Splunk:BaseUrl"]);

if (authEnabled)
{
    app.UseAuthentication();

    // Her istek (sayfa, statik dosyalar, API) DokuPanel yetki kontrolünden geçer.
    // Sonuç kullanıcı başına Auth:CacheMinutes (varsayılan 5 dk) önbellekte tutulur.
    app.Use(async (context, next) =>
    {
        // API ANAHTARI (ApiAnahtar.cs): X-Api-Key başlığı varsa Windows kimliği / DokuPanel yerine anahtar + kaynak IP + yol kontrolü
        if (context.Request.Headers.ContainsKey("X-Api-Key"))
        {
            var acfg = context.RequestServices.GetRequiredService<IConfiguration>();
            if (ApiAnahtar.Dogrula(context, acfg, app.Logger, out var sonuc)) { context.Items["ApiAnahtar"] = sonuc; await next(); }
            else { context.Response.StatusCode = StatusCodes.Status401Unauthorized; await context.Response.WriteAsJsonAsync(new { error = sonuc }); }
            return;
        }
        if (context.User?.Identity?.IsAuthenticated != true)
        {
            await context.ChallengeAsync(NegotiateDefaults.AuthenticationScheme);
            return;
        }

        var cache = context.RequestServices.GetRequiredService<IMemoryCache>();
        var cfg = context.RequestServices.GetRequiredService<IConfiguration>();
        string user = context.User.Identity.Name ?? "?";
        string key = "yetki:" + user.ToLowerInvariant();

        if (!cache.TryGetValue(key, out (bool ok, string? hata) yetki))
        {
            bool ok = await AuthHelper.YetkiKontrol(context, cfg);
            yetki = (ok, context.Items["AuthHata"] as string);
            // Başarılı sonuç daha uzun, hata kısa süre tutulur (DokuPanel düzelince hemen açılsın).
            cache.Set(key, yetki, ok ? TimeSpan.FromMinutes(cfg.GetValue("Auth:CacheMinutes", 5)) : TimeSpan.FromSeconds(30));
            if (!ok) app.Logger.LogWarning("Yetkisiz erişim: {User} {Path} - {Hata}", user, context.Request.Path, yetki.hata);
        }

        if (!yetki.ok)
        {
            context.Response.StatusCode = StatusCodes.Status403Forbidden;
            if (context.Request.Path.StartsWithSegments("/api"))
                await context.Response.WriteAsJsonAsync(new { error = $"Yetkiniz yok ({user})." });
            else
                await AuthHelper.YetkisizErisimSayfasi(user, yetki.hata ?? "").ExecuteAsync(context);
            return;
        }

        // İşlem yetkileri (yazma, topoloji, dışa aktarma, toplu tahmin) DokuPanel'deki ayrı site kayıtlarından (Yetki.cs);
        // yalnız API isteklerinde, kullanıcı + site başına önbellekli. Sonuç Yetki.Var(cfg, ctx, ...) içinde kullanılır.
        if (context.Request.Path.StartsWithSegments("/api"))
            await Yetki.YukleAsync(context, cfg, cache, app.Logger);

        if (context.Request.Path.StartsWithSegments("/api"))
            app.Logger.LogInformation("{User} {Method} {Path}{Query}", user, context.Request.Method, context.Request.Path, context.Request.QueryString);
        await next();
    });
}

// Sayfa yetkileri (Yetki.SayfaYetkisi): IP sorgula ve Uygulama sorgula dışındaki her alt sayfanın TÜM uçları, okuma dahil (kullanıcı: "IP sorgulama ve
// Uygulama sorgulama dışındaki tüm alt sayfalarda yetkilendirme olmalı"). Açıklık taraması, erişim, topoloji (işlev haritası), etiketleme, ERT eksikleri,
// servis imzası, segment tarama, TLS toplu, fiziksel. Yazma işleri uçlarda ayrıca Yazma ister.
app.Use(async (context, next) =>
{
    if (context.Request.Path.StartsWithSegments("/api") && Yetki.SayfaYetkisi(context.Request.Path, context.Request.Method) is { } sy
        && !sy.Turler.Any(t => Yetki.Var(app.Configuration, context, t)))
    {
        await Yetki.Red(context, sy.Ad).ExecuteAsync(context);
        return;
    }
    await next();
});

// API yanıtları önce bellekte yazılır: JSON yazılırken hata olursa (ör. veride beklenmeyen bir değer) yanıt yarım kalıp
// "HTTP 200 ama JSON değil" görünmesin; bunun yerine 500 + hata mesajı döner ve log'a yazılır.
app.Use(async (context, next) =>
{
    if (!context.Request.Path.StartsWithSegments("/api")) { await next(); return; }
    var original = context.Response.Body;
    using var buffer = new MemoryStream();
    context.Response.Body = buffer;
    try
    {
        await next();
        context.Response.Body = original;
        buffer.Position = 0;
        await buffer.CopyToAsync(original, context.RequestAborted);
    }
    catch (Exception ex) when (!context.RequestAborted.IsCancellationRequested)
    {
        context.Response.Body = original;
        app.Logger.LogError(ex, "API hatası: {Path}{Query}", context.Request.Path, context.Request.QueryString);
        context.Response.Clear();
        context.Response.StatusCode = StatusCodes.Status500InternalServerError;
        await context.Response.WriteAsJsonAsync(new { error = $"Sunucu hatası: {ex.GetType().Name}: {ex.Message}" });
    }
    finally { context.Response.Body = original; }
});

// Kök adres (/) doğrudan DeltaFlow sayfasını açar.
var defaultFiles = new DefaultFilesOptions();
defaultFiles.DefaultFileNames.Clear();
defaultFiles.DefaultFileNames.Add("topoloji.html");
app.UseDefaultFiles(defaultFiles);
// Sayfa ve betikler her açılışta sunucuya sorulur (ETag ile, değişmediyse 304): yeni sürüm kopyalanınca Ctrl+F5 gerekmesin,
// eski topoloji.html ile yeni uygulama.js karışmasın.
app.UseStaticFiles(new StaticFileOptions
{
    OnPrepareResponse = c =>
    {
        if (c.File.Name.EndsWith(".html") || c.File.Name.EndsWith(".js"))
            c.Context.Response.Headers.CacheControl = "no-cache";
    }
});

// Giriş yapan kullanıcı (başlıkta gösterilir)
app.MapGet("/api/me", (HttpContext ctx, IConfiguration cfg) => new { name = ctx.User?.Identity?.Name, yetki = Yetki.Hepsi(cfg, ctx) });
// Yayınlanan sürüm (DLL tarihi): kullanıcı dosyaları elle kopyalıyor, eski DLL'i ayırt etmek için sayfalarda gösterilir
app.MapGet("/api/surum", () => new { surum = File.GetLastWriteTime(typeof(Yetki).Assembly.Location).ToString("yyyy-MM-dd HH:mm"), segmentAi = true, nessus = true, eksikPortlar = true });

app.MapGet("/api/appliances", (IConfiguration cfg) =>
    cfg.GetSection("Servers").GetChildren()
        .Select((s, i) => new { index = i, name = s["Name"] ?? $"Cihaz {i + 1}" }));

app.MapGet("/api/splunk", async (string? ip, string? start, string? end,
    IConfiguration cfg, IHttpClientFactory factory, CancellationToken ct) =>
{
    if (!LookupQuery.TryParse(ip, start, end, cfg.GetValue("MaxRangeHours", 24), out var q, out var error))
        return Results.BadRequest(new { error });

    try
    {
        return Results.Ok(await SplunkService.QueryAsync(q!, cfg, factory.CreateClient("splunk"), ct));
    }
    catch (OperationCanceledException) when (ct.IsCancellationRequested)
    {
        return Results.StatusCode(499);
    }
    catch (Exception ex)
    {
        return Results.Json(new { error = ex.Message }, statusCode: 502);
    }
});

app.MapGet("/api/appresponse", async (string? ip, string? start, string? end, int? appliance,
    IConfiguration cfg, IHttpClientFactory factory, CancellationToken ct) =>
{
    if (!LookupQuery.TryParse(ip, start, end, cfg.GetValue("MaxRangeHours", 24), out var q, out var error))
        return Results.BadRequest(new { error });

    try
    {
        return Results.Ok(await AppResponseService.QueryAnyAsync(q!, appliance ?? 0, cfg, factory.CreateClient("appresponse"), ct));
    }
    catch (OperationCanceledException) when (ct.IsCancellationRequested)
    {
        return Results.StatusCode(499);
    }
    catch (Exception ex)
    {
        return Results.Json(new { error = ex.Message }, statusCode: 502);
    }
});

app.MapGet("/api/firewall", async (string? ip, string? start, string? end,
    IConfiguration cfg, IHttpClientFactory factory, CancellationToken ct) =>
{
    if (!LookupQuery.TryParse(ip, start, end, cfg.GetValue("MaxRangeHours", 24), out var q, out var error))
        return Results.BadRequest(new { error });
    try
    {
        return Results.Ok(await FirewallService.QueryAsync(q!, cfg, factory.CreateClient("splunk"), ct));
    }
    catch (OperationCanceledException) when (ct.IsCancellationRequested)
    {
        return Results.StatusCode(499);
    }
    catch (Exception ex)
    {
        return Results.Json(new { error = ex.Message }, statusCode: 502);
    }
});

// Sunucu içi akış: gelen bağlantıları hangi süreç karşılıyor, o süreç nereye gidiyor (Carbon Black).
// "Bu sunucuda hangi uygulama çalışıyor?": arayüzdeki Carbon Black süreç listesi AI'a (Surec.cs SurecAi)
app.MapPost("/api/surec/ai", async (SurecAiIstek req, EnvanterService envanter, IslevService islev, EksikService eksik, NessusService nessus, CancellationToken ct) =>
{
    if (!LookupQuery.TryParseIpv4(req.Ip, out _)) return Results.BadRequest(new { error = "Geçersiz IP." });
    // Nessus bilgisi (varsa) kanıta eklenir; ulaşılamazsa onsuz
    string? ek = null;
    try { if ((await nessus.SunucularAsync([req.Ip!], null, ct)).TryGetValue(req.Ip!, out var ns)) ek = NessusService.Metin(ns); }
    catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested) { }
    try { return Results.Ok(await SurecAi.RunAsync(req, await envanter.GetAsync(false, ct), islev, eksik, ct, ek)); }
    catch (Exception ex) when (ex is not OperationCanceledException) { return Results.Json(new { error = ex.Message }, statusCode: 502); }
});

// IP kartı "Gelen portlar" tablosundaki ntoskrnl satırları için (HttpSys.cs)
// HTTP.sys port → exe: önce kayıt (DF_HTTPSYS_KORELASYON; isteğe bağlı kesin kayıt DF_HTTPSYS_URL), yoksa / eskiyse Carbon Black'ten hesaplanıp yazılır.
// Sunucuya BAĞLANILMAZ. yenile=true → yeniden hesapla.
app.MapGet("/api/surec/httpsys", async (string? ip, string? start, string? end, bool? yenile, IConfiguration cfg, IHttpClientFactory factory,
    HttpSysKayitService kayit, CancellationToken ct) =>
{
    if (!LookupQuery.TryParse(ip, start, end, cfg.GetValue("MaxRangeHours", 24), out var q, out var error)) return Results.BadRequest(new { error });
    var urlTask = kayit.IpAsync(q!.Ip, ct);
    // IIS bilgisi artık yalnız /api/surec/iis'ten (tabloda kolon); burada ikinci kez Splunk'a gidilmez (kullanıcı: "yine çok uzun sürüyor")
    var iisTask = Task.FromResult((new List<HttpSysIis>(), (string?)null));
    var (kb, ks) = HttpSysEslesme.Aralik(cfg);   // süreç penceresi (3 saat) değil, son HttpSys:Saat saat
    var k = await kayit.KorelasyonAsync(q.Ip, kb, ks, factory.CreateClient("splunk"), ct, null, yenile == true);
    var kesin = await urlTask;
    var (iis, iisHata) = await iisTask;
    return Results.Ok(new { iis, iisHata, k.Sonuc.Ip, k.Sonuc.ToplamDakika, k.Sonuc.Portlar, korelasyonHata = k.Sonuc.Hata, korelasyonTarih = k.Tarih, korelasyonKaynak = k.Kaynak,
        korelasyonSaat = Math.Round((ks - kb).TotalHours), minDakika = cfg.GetValue("HttpSys:MinDakika", 5),
        giden = k.Sonuc.Giden, genelAtilan = k.Sonuc.GenelAtilan,
        kayit = kesin.Select(x => new { x.Port, x.Url, x.Kuyruk, x.Pid, x.ExeYol, x.Exe, x.Hostname, x.Tarih }), kayitDurum = kayit.Durum });
});
// IIS havuzları / süreç ayrıntısı (HttpSys.cs SureclerAsync): IP kartı süreç penceresiyle aynı aralık (PID'ler tabloyla eşleşsin)
app.MapGet("/api/surec/havuz", async (string? ip, string? start, string? end, IConfiguration cfg, IHttpClientFactory factory, CancellationToken ct) =>
{
    if (!LookupQuery.TryParse(ip, start, end, cfg.GetValue("MaxRangeHours", 24), out var q, out var error)) return Results.BadRequest(new { error });
    var hvTask = Task.Run(async () => { try { var (l, b, pcs) = await HttpSysEslesme.HavuzlarBilgiAsync(q!.Ip, cfg, factory.CreateClient("splunk"), ct); return (l, b, pcs.Select(x => x.Ad).ToList(), (string?)null); }
        catch (Exception ex) when (ex is not OperationCanceledException) { return (new List<HttpSysHavuz>(), "", new List<string>(), (string?)ex.Message); } }, ct);
    List<HttpSysSurec> sl; string? hata = null;
    try { sl = await HttpSysEslesme.SureclerAsync(q!.Ip, q.Start, q.End, cfg, factory.CreateClient("splunk"), ct); }
    catch (Exception ex) when (ex is not OperationCanceledException) { sl = []; hata = ex.Message; }
    var (hv, hvBilgi, pcs, hvHata) = await hvTask;
    return Results.Ok(new { surecler = sl, havuzlar = hv, havuzBilgi = hvBilgi, bilgisayarlar = pcs, hata = hata ?? hvHata });
});
// IIS erişim logu: IP'nin portları → site · uygulamalar (HttpSys.cs IisAsync; tek sorgu, 1 saat önbellek)
app.MapGet("/api/surec/iis", async (string? ip, IConfiguration cfg, IHttpClientFactory factory, EnvanterService envanter, CancellationToken ct) =>
{
    if (!LookupQuery.TryParse(ip, null, null, cfg.GetValue("MaxRangeHours", 24), out var q, out var error)) return Results.BadRequest(new { error });
    var (iis, hata) = await HttpSysEslesme.IisAsync(q!.Ip, cfg, factory.CreateClient("splunk"), ct);
    // çağırdığı servisler: hedef IP:port'un ERT uygulaması (yoksa IP'nin ilk uygulaması)
    EnvanterSnapshot? env = null;
    try { env = await envanter.GetAsync(false, ct); } catch (Exception ex) when (ex is not OperationCanceledException) { }   // envanter yoksa ERT adı boş kalır
    var cagri = HttpSysEslesme.IisCagri(q.Ip).Select(c => env == null ? c : c with { Ert = env.AppsOnIp(c.Ip).Where(a => !string.IsNullOrWhiteSpace(a.AppName))
        .OrderBy(a => a.Port == c.Port ? 0 : 1).Select(a => a.AppName).FirstOrDefault() }).ToList();
    return Results.Ok(new { iis, cagri, hata, saat = HttpSysEslesme.IisSaat(cfg) });
});
// Son HttpSys:Saat (72) saatin gelen portları × exe (IP kartı tablosunda süreç penceresinde görülmeyen portlar için)
app.MapGet("/api/surec/gelenportlar", async (string? ip, IConfiguration cfg, IHttpClientFactory factory, CancellationToken ct) =>
{
    if (!LookupQuery.TryParse(ip, null, null, cfg.GetValue("MaxRangeHours", 24), out var q, out var error)) return Results.BadRequest(new { error });
    var (l, hata) = await HttpSysEslesme.GelenPortlarAsync(q!.Ip, cfg, factory.CreateClient("splunk"), ct);
    return Results.Ok(new { portlar = l, hata, saat = Math.Round((HttpSysEslesme.Aralik(cfg).End - HttpSysEslesme.Aralik(cfg).Start).TotalHours) });
});
// Korelasyon tanısı (düz metin; kullanıcı kopyalayıp gönderebilsin)
app.MapGet("/api/surec/httpsys/tani", async (string? ip, IConfiguration cfg, IHttpClientFactory factory, CancellationToken ct) =>
{
    if (!LookupQuery.TryParse(ip, null, null, cfg.GetValue("MaxRangeHours", 24), out var q, out var error)) return Results.BadRequest(new { error });
    var (kb, ks) = HttpSysEslesme.Aralik(cfg);
    return Results.Text(await HttpSysEslesme.TaniAsync(q!.Ip, kb, ks, cfg, factory.CreateClient("splunk"), ct), "text/plain; charset=utf-8");
});
app.MapGet("/api/surec", async (string? ip, string? start, string? end,
    IConfiguration cfg, IHttpClientFactory factory, EnvanterService envanter, CancellationToken ct) =>
{
    if (!LookupQuery.TryParse(ip, start, end, cfg.GetValue("MaxRangeHours", 24), out var q, out var error))
        return Results.BadRequest(new { error });
    var sw = Stopwatch.StartNew();
    var spTask = Capture(() => SplunkService.ProcessFlowAsync(q!, cfg, factory.CreateClient("splunk"), ct), ct);
    var envTask = Capture(() => envanter.GetAsync(false, ct), ct);
    try
    {
        await Task.WhenAll(spTask, envTask);
    }
    catch (OperationCanceledException) when (ct.IsCancellationRequested)
    {
        return Results.StatusCode(499);
    }
    var (sp, spErr) = spTask.Result;
    var (env, envErr) = envTask.Result;
    var (spSt, _, envSt) = Statuses("splunk", sp, spErr, null, null, env, envErr);
    var procs = sp == null ? [] : ProcessFlowBuilder.Build(q!.Ip, sp, env);
    return Results.Ok(new ProcessFlowResponse(q!.Ip, procs, spSt, envSt, sw.ElapsedMilliseconds));
});

// Oturum akışı: gelen bağlantının açık olduğu süre içinde sunucunun açtığı giden bağlantılar (AppResponse, zaman kapsaması).
// Bağlantı bazında veri çok olduğu için aralık en fazla Oturum:MaxDakika (varsayılan 15); daha uzunsa son kısmı alınır.
app.MapGet("/api/oturum", async (string? ip, string? start, string? end, int? appliance, string? sources,
    IConfiguration cfg, IHttpClientFactory factory, EnvanterService envanter, CancellationToken ct) =>
{
    if (!LookupQuery.TryParse(ip, start, end, cfg.GetValue("MaxRangeHours", 24), out var q, out var error))
        return Results.BadRequest(new { error });
    int maxMin = cfg.GetValue("Oturum:MaxDakika", 15);
    if ((q!.End - q.Start).TotalMinutes > maxMin) q = q with { Start = q.End.AddMinutes(-maxMin) };
    var (env, _) = await Capture(() => envanter.GetAsync(false, ct), ct);
    try
    {
        string wanted = (sources ?? "appresponse,firewall").ToLowerInvariant();
        return Results.Ok(await OturumAkisi.RunAsync(q, appliance ?? -1, wanted.Contains("appresponse"), wanted.Contains("firewall"), cfg,
            factory.CreateClient("appresponse"), factory.CreateClient("splunk"), env, ct));
    }
    catch (OperationCanceledException) when (ct.IsCancellationRequested)
    {
        return Results.StatusCode(499);
    }
    catch (Exception ex)
    {
        return Results.Json(new { error = ex.Message }, statusCode: 502);
    }
});

// F5 URI'leri: sorgulanan IP'nin kendisi + VIP ise kendisi, havuz üyesiyse üyesi olduğu VIP'ler için F5 güvenlik
// loglarındaki URI'ler (IP görünümünde ayrı bölüm). F5:Enabled kapalıysa boş döner.
app.MapGet("/api/f5uri", async (string? ip, string? start, string? end,
    IConfiguration cfg, IHttpClientFactory factory, EnvanterService envanter, CancellationToken ct) =>
{
    var sw = Stopwatch.StartNew();
    if (!LookupQuery.TryParse(ip, start, end, cfg.GetValue("MaxRangeHours", 24), out var q, out var error))
        return Results.BadRequest(new { error });
    if (!F5Waf.Enabled(cfg)) return Results.Ok(new F5UriSonuc(q!.Ip, [], [], SourceStatus.Skipped, 0));
    var (env, _) = await Capture(() => envanter.GetAsync(false, ct), ct);
    var vips = new List<string> { q!.Ip };
    if (env != null) vips.AddRange(env.MemberOf(q.Ip).Select(m => m.LbIp));
    vips = vips.Where(v => LookupQuery.TryParseIpv4(v, out _)).Distinct().Take(20).ToList();
    var (r, err) = await Capture(() => F5Waf.UrisAsync(q, vips, cfg, factory.CreateClient("splunk"), ct), ct);
    if (ct.IsCancellationRequested) return Results.StatusCode(499);
    return Results.Ok(new F5UriSonuc(q.Ip, vips, F5Waf.UriRows(r),
        new SourceStatus(err == null, err, r?.Messages ?? [], r?.ElapsedMs, r?.Rows.Count ?? 0), sw.ElapsedMilliseconds));
});

// Erişim sorgula: kaynak IP'den hedef IP'ye (isteğe bağlı port) erişim olmuş mu — Firewall izin/engel + Carbon Black + envanter.
// Uzun aralık gerekebildiği için en fazla Erisim:MaxGun (varsayılan 30) gün.
app.MapGet("/api/erisim", async (string? src, string? dst, string? port, string? start, string? end, string? sources,
    IConfiguration cfg, IHttpClientFactory factory, EnvanterService envanter, CancellationToken ct) =>
{
    var sw = Stopwatch.StartNew();
    if (!LookupQuery.TryParse(src, start, end, cfg.GetValue("Erisim:MaxGun", 30) * 24, out var q, out var error))
        return Results.BadRequest(new { error = "Kaynak: " + error });
    if (!LookupQuery.TryParseIpv4(dst, out string dstIp))
        return Results.BadRequest(new { error = "Hedef: geçerli bir IPv4 adresi girin." });
    string? p = string.IsNullOrWhiteSpace(port) ? null : port.Trim();
    if (p != null && !(int.TryParse(p, out int pn) && pn is > 0 and < 65536))
        return Results.BadRequest(new { error = "Port 1-65535 arasında bir sayı olmalı." });
    p = p == null ? null : int.Parse(p).ToString();
    string wanted = (sources ?? "splunk,firewall,f5,opinnate").ToLowerInvariant();
    bool useFw = wanted.Contains("firewall") && FirewallService.Enabled(cfg), useCb = wanted.Contains("splunk");

    var fwTask = useFw ? Capture(async () => { var r = await FirewallService.AccessAsync(q!, q!.Ip, dstIp, p, cfg, factory.CreateClient("splunk"), ct); return new[] { r.summary, r.recent }; }, ct)
        : Task.FromResult<(SplunkResult[]?, string?)>((null, null));
    var cbTask = useCb ? Capture(() => Erisim.CarbonBlackAsync(q!, q!.Ip, dstIp, p, cfg, factory.CreateClient("splunk"), ct), ct)
        : Task.FromResult<(SplunkResult?, string?)>((null, null));
    bool useWaf = wanted.Contains("f5") && F5Waf.Enabled(cfg);
    var wafTask = useWaf ? Capture(async () => { var r = await F5Waf.AccessAsync(q!, q!.Ip, dstIp, p, cfg, factory.CreateClient("splunk"), ct); return new[] { r.summary, r.recent }; }, ct)
        : Task.FromResult<(SplunkResult[]?, string?)>((null, null));
    bool useOp = wanted.Contains("opinnate") && OpinnateService.Enabled(cfg);
    // Port verilmediyse Opinnate'e "any" sorulmaz (hep cleanup kuralı döner): firewall / Carbon Black'te görülen portlar sorgulanır.
    var opTask = useOp ? Capture(async () =>
        {
            var ports = new List<string>();
            if (p != null) ports.Add(p);
            else
            {
                var (fwr, _) = await fwTask;
                var (cbr, _) = await cbTask;
                long Cnt(Dictionary<string, string> r) => long.TryParse(r.GetValueOrDefault("count"), out long n) ? n : 0;
                ports.AddRange((fwr?[0].Rows ?? []).OrderByDescending(Cnt).Select(r => r.GetValueOrDefault("dp")).OfType<string>());
                ports.AddRange((cbr?.Rows ?? []).OrderByDescending(Cnt).Select(r => r.GetValueOrDefault("server_port")).OfType<string>());
                ports = ports.Where(x => int.TryParse(x, out int n) && n is > 0 and < 65536).Distinct().ToList();
            }
            return await OpinnateService.CheckManyAsync(q!.Ip, dstIp, ports, cfg, factory.CreateClient("opinnate"), ct);
        }, ct)
        : Task.FromResult<(OpinnateSonuc?, string?)>((null, null));
    var envTask = Capture(() => envanter.GetAsync(false, ct), ct);
    try { await Task.WhenAll(fwTask, cbTask, wafTask, opTask, envTask); }
    catch (OperationCanceledException) when (ct.IsCancellationRequested) { return Results.StatusCode(499); }

    var (fw, fwErr) = fwTask.Result;
    var (cb, cbErr) = cbTask.Result;
    var (env, envErr) = envTask.Result;
    var (wf, wfErr) = wafTask.Result;
    var (op, opErr) = opTask.Result;
    var opSt = !wanted.Contains("opinnate") ? SourceStatus.Skipped
        : !OpinnateService.Enabled(cfg) ? new SourceStatus(false, "Tanımlı değil (Opinnate:BaseUrl)", [], null, 0)
        : new SourceStatus(opErr == null, opErr, op?.Mesajlar ?? [], op?.ElapsedMs, op?.Adimlar.Count() ?? 0);
    var wafSt = !wanted.Contains("f5") ? SourceStatus.Skipped
        : !F5Waf.Enabled(cfg) ? new SourceStatus(false, "Kapalı (F5:Enabled = false)", [], null, 0)
        : new SourceStatus(wfErr == null, wfErr, wf?[0].Messages ?? [], wf?[0].ElapsedMs, wf?[0].Rows.Count ?? 0);
    var fwSt = FirewallStatus(wanted, cfg, fw?[0], fwErr);
    var cbSt = !useCb ? SourceStatus.Skipped : new SourceStatus(cbErr == null, cbErr, cb?.Messages ?? [], cb?.ElapsedMs, cb?.Rows.Count ?? 0);
    var (_, _, envSt) = Statuses(wanted, null, null, null, null, env, envErr);
    return Results.Ok(Erisim.Build(Erisim.Uc(q!.Ip, env), Erisim.Uc(dstIp, env), p, q!, fw?[0], fw?[1], cb, fwSt, cbSt, envSt, sw.ElapsedMilliseconds, wf?[0], wf?[1], wafSt, op, opSt));
});

// Açıklık taraması (Zafiyet.cs, wwwroot/zafiyet.html): kurala (ya da anlık exe listesine) uyan süreçler tüm sunucularda (Carbon Black, toplu)
app.MapGet("/api/zafiyet", async (HttpContext ctx, ZafiyetService z, CancellationToken ct) => Results.Ok(await z.SonucAsync(ct, ctx.User?.Identity?.Name)));
app.MapPost("/api/zafiyet/tara", async (ZafiyetIstek? req, HttpContext ctx, IConfiguration cfg, ZafiyetService z, CancellationToken ct) =>
{
    if (!Yetki.Var(cfg, ctx, Yetki.Zafiyet)) return Yetki.Red(ctx, "Açıklık taraması");
    var (k, hata) = await z.KuralBulAsync(req ?? new ZafiyetIstek(null, null, null), ct, ctx.User?.Identity?.Name);
    if (k == null) return Results.BadRequest(new { error = hata });
    var ipler = z.IpListesi(req?.Ipler, out var ipHata);
    if (ipHata != null) return Results.BadRequest(new { error = ipHata });
    return Results.Ok(z.Baslat(k, req?.Saat ?? 0, ctx.User?.Identity?.Name, ipler, req?.Ekle == true, req?.Dmz == true));
});
app.MapPost("/api/zafiyet/durdur", (HttpContext ctx, IConfiguration cfg, ZafiyetService z) =>
{
    if (!Yetki.Var(cfg, ctx, Yetki.Zafiyet)) return Yetki.Red(ctx, "Açıklık taraması");
    return z.Durdur(ctx.User?.Identity?.Name) ? Results.Ok() : Results.Json(new { error = "Taramayı yalnız başlatan kişi durdurabilir." }, statusCode: 403);
});
// CVE metninden AI ile kural önerisi (yalnız form doldurur; tarama başlatmaz)
app.MapPost("/api/zafiyet/ai", async (ZafiyetAiIstek req, HttpContext ctx, IConfiguration cfg, ZafiyetService z, CancellationToken ct) =>
{
    if (!Yetki.Var(cfg, ctx, Yetki.Zafiyet)) return Yetki.Red(ctx, "Açıklık taraması");
    try { return Results.Ok(await z.AiDoldurAsync(req.Metin ?? "", ct)); }
    catch (ArgumentException ex) { return Results.BadRequest(new { error = ex.Message }); }
    catch (Exception ex) when (ex is not OperationCanceledException) { return Results.Json(new { error = ex.Message }, statusCode: 502); }
});
app.MapPost("/api/zafiyet/kural", async (ZfOzel req, HttpContext ctx, IConfiguration cfg, ZafiyetService z, CancellationToken ct) =>
{
    if (!Yetki.Var(cfg, ctx, Yetki.Zafiyet)) return Yetki.Red(ctx, "Açıklık kuralı kaydetme");
    var (k, hata) = await z.KaydetAsync(req, ctx.User?.Identity?.Name, ct);
    return k == null ? Results.BadRequest(new { error = hata }) : Results.Ok(k);
});
app.MapDelete("/api/zafiyet/kural/{id}", async (string id, HttpContext ctx, IConfiguration cfg, ZafiyetService z, CancellationToken ct) =>
{
    if (!Yetki.Var(cfg, ctx, Yetki.Zafiyet)) return Yetki.Red(ctx, "Açıklık kuralı silme");
    return await z.SilAsync(id, ctx.User?.Identity?.Name, ct) ? Results.Ok() : Results.NotFound(new { error = "Kayıtlı kural bulunamadı (yerleşik / ayardaki kurallar silinemez)." });
});

// DMZ asset'i (Zafiyet:DmzAsset) durumu: hangi asset, kaç IP; asset listesi (ayarı doğru yazmak için, ?q= ad süzgeci)
app.MapGet("/api/zafiyet/dmz", async (ZafiyetService z, CancellationToken ct) => Results.Ok(await z.DmzBilgiAsync(ct)));
// Tanı: Nessus'ta görünüp taramada çıkmayan IP'ler — düz metin (bulgu başına alınır / alınmaz nedeni)
app.MapGet("/api/zafiyet/tani", async (string? ip, string? kural, HttpContext ctx, IConfiguration cfg, ZafiyetService z, CancellationToken ct) =>
{
    if (!Yetki.Var(cfg, ctx, Yetki.Zafiyet)) return Yetki.Red(ctx, "Açıklık taraması tanısı");
    return Results.Text(await z.TaniAsync(ip ?? "", kural, ct, ctx.User?.Identity?.Name), "text/plain; charset=utf-8");
});
app.MapGet("/api/nessus/assetler", async (string? q, HttpContext ctx, IConfiguration cfg, NessusService n, CancellationToken ct) =>
{
    if (!Yetki.Var(cfg, ctx, Yetki.Zafiyet)) return Yetki.Red(ctx, "Nessus asset listesi");
    try { var l = await n.AssetlerAsync(ct); return Results.Ok(string.IsNullOrWhiteSpace(q) ? l : l.Where(x => x.Ad.Contains(q, StringComparison.OrdinalIgnoreCase)).ToList()); }
    catch (Exception ex) when (ex is not OperationCanceledException) { return Results.Json(new { error = ex.Message }, statusCode: 502); }
});
// Sunucu işleten birim (Birim.cs): ERT SUNUCUISLETENBIRIM + boşsa kayıtlı öneri (AI / kural); öneriler DF_BIRIM_ONERI'ye, ERT'ye yazılmaz
app.MapPost("/api/birim/satirlar", async (BirimIstek req, BirimService b, EksikService eksik, CancellationToken ct) =>
{
    var (l, uyari) = await b.SatirlarAsync(req.Ips ?? [], ct, req.Adlar);
    return Results.Ok(new { satirlar = l, uyari, durum = b.Durum(), tahminDisi = eksik.TahminDisiPortlar() });
});
app.MapPost("/api/birim/portlar", async (BirimIstek req, BirimService b, CancellationToken ct) => Results.Ok(await b.PortlarAsync(req.Ips ?? [], ct)));
app.MapGet("/api/birim/katalog", async (BirimService b, CancellationToken ct) => Results.Ok((await b.KatalogAsync(ct)).Select(x => new { birim = x.Birim, sunucu = x.Sunucu })));
app.MapGet("/api/birim/durum", (BirimService b) => Results.Ok(b.Durum()));
app.MapGet("/api/birim/kanit", async (string ip, BirimService b, CancellationToken ct) => Results.Text(await b.KanitMetniAsync(ip, ct), "text/plain; charset=utf-8"));
app.MapPost("/api/birim/calistir", (BirimIstek req, HttpContext ctx, IConfiguration cfg, BirimService b) =>
{
    if (!Yetki.Var(cfg, ctx, Yetki.Yazma)) return Yetki.Red(ctx, "İşleten birim tahmini");
    if (req.Ips is not { Count: > 0 }) return Results.BadRequest(new { error = "Sunucu IP'si yok." });
    return Results.Ok(b.Baslat(req.Ips, req.Yeniden, ctx.User?.Identity?.Name, req.Adlar));
});
app.MapPost("/api/birim/durdur", (HttpContext ctx, IConfiguration cfg, BirimService b) =>
{
    if (!Yetki.Var(cfg, ctx, Yetki.Yazma)) return Yetki.Red(ctx, "İşleten birim tahmini");
    b.Durdur(); return Results.Ok();
});
app.MapPost("/api/birim/karar", async (BirimKarar req, HttpContext ctx, IConfiguration cfg, BirimService b, CancellationToken ct) =>
{
    if (!Yetki.Var(cfg, ctx, Yetki.Yazma)) return Yetki.Red(ctx, "İşleten birim kararı");
    var hata = await b.KararAsync(req, ctx.User?.Identity?.Name, ct);
    return hata == null ? Results.Ok() : Results.BadRequest(new { error = hata });
});
// Kayıtlı açıklık taramaları (DF_ZAFIYET_TARAMA): liste (gövdesiz), sorgusuz aç, sil
// Kayıtlar kişiye özel (kullanıcı: "herkes kendi kayıtlı taramalarını görmeli"): liste, açma, karşılaştırma ve silme yalnız kaydı yapan kişinin
app.MapGet("/api/zafiyet/kayitlar", async (string? kural, HttpContext ctx, ZafiyetService z, CancellationToken ct) =>
    Results.Ok(await z.KayitlarAsync(string.IsNullOrWhiteSpace(kural) ? null : kural.Trim(), ct, ctx.User?.Identity?.Name)));
app.MapGet("/api/zafiyet/kayit/{id:int}", async (int id, HttpContext ctx, ZafiyetService z, CancellationToken ct) =>
{
    var (v, hata) = await z.KayitVeriAsync(id, ct, ctx.User?.Identity?.Name);
    return v == null ? Results.NotFound(new { error = hata }) : Results.Ok(v);
});
app.MapPost("/api/zafiyet/kayit/{id:int}/ac", async (int id, HttpContext ctx, ZafiyetService z, CancellationToken ct) =>
{
    var (i, hata) = await z.KayitAcAsync(id, ct, ctx.User?.Identity?.Name);
    return i == null ? Results.BadRequest(new { error = hata }) : Results.Ok(i);
});
app.MapDelete("/api/zafiyet/kayit/{id:int}", async (int id, HttpContext ctx, IConfiguration cfg, ZafiyetService z, CancellationToken ct) =>
{
    if (!Yetki.Var(cfg, ctx, Yetki.Zafiyet)) return Yetki.Red(ctx, "Açıklık taraması kaydı silme");
    return await z.KayitSilAsync(id, ctx.User?.Identity?.Name, ct) ? Results.Ok() : Results.NotFound(new { error = "Kayıt bulunamadı ya da başka bir kullanıcıya ait." });
});

// Opinnate tanı: rule-checker ve /devices ham yanıtları (düz metin; token / şifre yazılmaz)
app.MapGet("/api/opinnate/tani", async (string? src, string? dst, string? port, IConfiguration cfg, IHttpClientFactory factory, CancellationToken ct) =>
{
    if (!OpinnateService.Enabled(cfg)) return Results.BadRequest(new { error = "Opinnate tanımlı değil (Opinnate:BaseUrl)." });
    if (!LookupQuery.TryParseIpv4(src, out string s) || !LookupQuery.TryParseIpv4(dst, out string d))
        return Results.BadRequest(new { error = "src ve dst geçerli IPv4 olmalı." });
    string? p = int.TryParse(port, out int pn) && pn is > 0 and < 65536 ? pn.ToString() : null;
    return Results.Text(await OpinnateService.TaniAsync(s, d, p, cfg, factory.CreateClient("opinnate"), ct), "text/plain; charset=utf-8");
});

// Uçtan uca yolculuk: sorgulanan sunucudan geriye (dış IP'ler) ve ileriye (DB) durak durak oturum eşleştirmesi.
// Her seviye ayrı veri çekimi olduğu için aralık kısa tutulur (Yolculuk:Dakika, varsayılan 5).
app.MapGet("/api/yolculuk", async (string? ip, string? start, string? end, int? appliance, string? sources, bool? dis,
    IConfiguration cfg, IHttpClientFactory factory, EnvanterService envanter, CancellationToken ct) =>
{
    if (!LookupQuery.TryParse(ip, start, end, cfg.GetValue("MaxRangeHours", 24), out var q, out var error))
        return Results.BadRequest(new { error });
    int maxMin = cfg.GetValue("Yolculuk:Dakika", 5);
    if ((q!.End - q.Start).TotalMinutes > maxMin) q = q with { Start = q.End.AddMinutes(-maxMin) };
    var (env, _) = await Capture(() => envanter.GetAsync(false, ct), ct);
    string wanted = (sources ?? "appresponse,firewall").ToLowerInvariant();
    try
    {
        return Results.Ok(await Yolculuk.RunAsync(q, appliance ?? -1, wanted.Contains("appresponse"), wanted.Contains("firewall"), cfg,
            factory.CreateClient("appresponse"), factory.CreateClient("splunk"), env, ct, dis == true));
    }
    catch (OperationCanceledException) when (ct.IsCancellationRequested)
    {
        return Results.StatusCode(499);
    }
    catch (Exception ex)
    {
        return Results.Json(new { error = ex.Message }, statusCode: 502);
    }
});

// AppResponse ham akış testi (tek kutu, en fazla 15 dk): bağlantılar tek tek mi, süreleri ne, aynı anda kaç tane?
// "Aynı oturumda gelen → giden" eşleştirmesinin bu veriyle yapılıp yapılamayacağını ölçmek için.
app.MapGet("/api/appresponse/akis-testi", async (string? ip, string? start, string? end, int? appliance,
    IConfiguration cfg, IHttpClientFactory factory, CancellationToken ct) =>
{
    if (!LookupQuery.TryParse(ip, start ?? DateTime.Now.AddMinutes(-5).ToString("s"), end, 1, out var q, out var error))
        return Results.BadRequest(new { error });
    if ((q!.End - q.Start).TotalMinutes > 15)
        return Results.BadRequest(new { error = "Test aralığı en fazla 15 dakika olabilir." });
    try
    {
        return Results.Ok(await AkisTesti.RunAsync(q, appliance is null or < 0 ? 0 : appliance.Value, cfg, factory.CreateClient("appresponse"), ct));
    }
    catch (OperationCanceledException) when (ct.IsCancellationRequested)
    {
        return Results.StatusCode(499);
    }
    catch (Exception ex)
    {
        return Results.Json(new { error = ex.Message }, statusCode: 502);
    }
});

// Tek IP akış + topoloji: Splunk ve AppResponse paralel sorgulanır, envanterle zenginleştirilir.
// sources=splunk,appresponse ile kaynak seçilebilir (varsayılan: ikisi de).
app.MapGet("/api/flow", async (string? ip, string? start, string? end, int? appliance, string? sources,
    IConfiguration cfg, IHttpClientFactory factory, EnvanterService envanter, CancellationToken ct) =>
{
    if (!LookupQuery.TryParse(ip, start, end, cfg.GetValue("MaxRangeHours", 24), out var q, out var error))
        return Results.BadRequest(new { error });

    var wanted = (sources ?? "splunk,appresponse,firewall").ToLowerInvariant();
    var sw = Stopwatch.StartNew();

    // Envanter önce: sorgulanan IP bir VIP ise havuz üyeleri ve GW'leri de aynı sorguya eklenir,
    // çünkü LB üyelere VIP adresinden değil kendi GW IP'sinden gider.
    var (env, envErr) = await Capture(() => envanter.GetAsync(false, ct), ct);
    var vipMembers = env?.VipMembers(q!.Ip) ?? [];
    var queryIps = new List<string> { q!.Ip };
    queryIps.AddRange(vipMembers.SelectMany(m => m.GwIps.Prepend(m.Ip))
        .Where(x => LookupQuery.TryParseIpv4(x, out _)).Distinct().Where(x => x != q.Ip)
        .Take(cfg.GetValue("Hop2MaxPeers", 80)));

    var spTask = wanted.Contains("splunk")
        ? Capture(() => SplunkService.QueryAsync(q, cfg, factory.CreateClient("splunk"), ct, queryIps), ct)
        : Task.FromResult<(SplunkResult?, string?)>((null, null));
    var arTask = wanted.Contains("appresponse")
        ? Capture(() => AppResponseService.QueryAnyAsync(q, appliance ?? 0, cfg, factory.CreateClient("appresponse"), ct, queryIps), ct)
        : Task.FromResult<(AppResponseResult?, string?)>((null, null));
    var fwTask = FirewallTask(wanted, q, cfg, factory, ct, queryIps);

    try
    {
        await Task.WhenAll(spTask, arTask, fwTask);
    }
    catch (OperationCanceledException) when (ct.IsCancellationRequested)
    {
        return Results.StatusCode(499);
    }
    if (ct.IsCancellationRequested)
        return Results.StatusCode(499);

    var (sp, spErr) = spTask.Result;
    var (ar, arErr) = arTask.Result;
    var (fw, fwErr) = fwTask.Result;

    var (inbound, outbound) = FlowBuilder.Build(q.Ip, sp, ar, env, fw);
    var target = new TargetInfo(q.Ip, env?.FindSegment(q.Ip), env?.AppsOnIp(q.Ip) ?? []);

    if (env != null)
    {
        inbound = VipResolver.Annotate(inbound, env);
        outbound = VipResolver.Annotate(outbound, env);
        var memberOf = env.MemberOf(q.Ip);
        if (vipMembers.Count > 0)
        {
            // VIP → üyeler "giden" tarafa eklenir; böylece 2. seviye de üyelerin arkasını gösterir.
            var (members, memberEdges) = VipResolver.MemberEdges(vipMembers, sp, ar, env, fw);
            outbound = outbound.Where(e => !memberEdges.Any(m => m.PeerIp == e.PeerIp && m.Port == e.Port))
                .Concat(memberEdges).OrderByDescending(e => e.Hits).ToList();
            target = target with { Vip = members, MemberOf = memberOf.Count > 0 ? memberOf : null };
        }
        else if (memberOf.Count > 0)
        {
            target = target with { MemberOf = memberOf };
        }
    }

    var (spSt, arSt, envSt) = Statuses(wanted, sp, spErr, ar, arErr, env, envErr);
    return Results.Ok(new FlowResponse(target, inbound, outbound, spSt, arSt, envSt, sw.ElapsedMilliseconds)
        { Firewall = FirewallStatus(wanted, cfg, fw, fwErr) });
});

// Ortam filtreleri (ODM, TEST...): arayüzdeki kutucuklar; segment Domain'inde anahtar kelime aranır.
app.MapGet("/api/filtreler", (IConfiguration cfg) => EnvFilter.Load(cfg));

// Uygulama listesi (ERT_HOSTIPADDRESS.APPNAME; "Sistem Portudur" kayıtları hariç)
app.MapGet("/api/apps", async (EnvanterService envanter, CancellationToken ct) =>
{
    try
    {
        var env = await envanter.GetAsync(false, ct);
        return Results.Ok(env.AppCatalog());
    }
    catch (Exception ex)
    {
        return Results.Json(new { error = ex.Message }, statusCode: 502);
    }
});

// Uygulama topolojisi: uygulamanın tüm sunucuları ve VIP'leri tek Splunk sorgusu / tek AppResponse
// raporuyla sorgulanır; akışlar uygulama seviyesinde gruplanır.
app.MapGet("/api/app", async (string? name, string? start, string? end, int? appliance, string? sources, HttpContext ctx,
    IConfiguration cfg, IHttpClientFactory factory, EnvanterService envanter, CancellationToken ct) =>
{
    var sw = Stopwatch.StartNew();
    var (env, envErr) = await Capture(() => envanter.GetAsync(false, ct), ct);
    if (env == null)
        return Results.Json(new { error = "Envanter okunamadı: " + envErr }, statusCode: 502);
    // "etiket:VERIAMBARI" = etiketli sunucuların topolojisi (uygulama görünümüyle aynı çizim)
    string? tag = name?.Trim() is { } nm && nm.StartsWith("etiket:", StringComparison.OrdinalIgnoreCase) ? nm[7..].Trim() : null;
    if (tag != null)
    {
        if (!Yetki.Var(cfg, ctx, Yetki.Topoloji)) return Yetki.Red(ctx, "Topoloji çizme");
        if (env.TagIps(tag).Count == 0)
            return Results.BadRequest(new { error = $"Bu etikette sunucu yok: {tag} (ERT tablosunun TAG kolonunda bu etiket var mı? Sunucu etiketleme sekmesinden eklenebilir.)" });
    }
    else if (string.IsNullOrWhiteSpace(name) || env.AppRows(name.Trim()).Count == 0)
        return Results.BadRequest(new { error = $"Uygulama envanterde bulunamadı: {name}" });
    name = name!.Trim();

    var (servers, vips) = tag != null ? AppTopology.TagEndpoints(tag, env) : AppTopology.Endpoints(name, env);
    // VIP'ler önce (istemciler oraya gelir), sonra sunucular; limit aşılırsa fazlası sorgulanmaz.
    int max = cfg.GetValue("Uygulama:MaxIp", cfg.GetValue("Hop2MaxPeers", 80));
    var queried = vips.Select(v => v.Ip).Concat(servers.Select(s => s.Ip))
        .Where(x => LookupQuery.TryParseIpv4(x, out _)).Distinct().Take(max).ToList();
    if (queried.Count == 0)
        return Results.BadRequest(new { error = "Uygulamanın envanterde geçerli bir IP'si yok." });

    if (!LookupQuery.TryParse(queried[0], start, end, cfg.GetValue("MaxRangeHours", 24), out var q, out var error))
        return Results.BadRequest(new { error });

    var wanted = (sources ?? "splunk,appresponse,firewall").ToLowerInvariant();
    var spTask = wanted.Contains("splunk")
        ? Capture(() => SplunkService.QueryAsync(q!, cfg, factory.CreateClient("splunk"), ct, queried), ct)
        : Task.FromResult<(SplunkResult?, string?)>((null, null));
    var arTask = wanted.Contains("appresponse")
        ? Capture(() => AppResponseService.QueryAnyAsync(q!, appliance ?? 0, cfg, factory.CreateClient("appresponse"), ct, queried), ct)
        : Task.FromResult<(AppResponseResult?, string?)>((null, null));
    var fwTask = FirewallTask(wanted, q!, cfg, factory, ct, queried);
    try
    {
        await Task.WhenAll(spTask, arTask, fwTask);
    }
    catch (OperationCanceledException) when (ct.IsCancellationRequested)
    {
        return Results.StatusCode(499);
    }
    if (ct.IsCancellationRequested)
        return Results.StatusCode(499);

    var (sp, spErr) = spTask.Result;
    var (ar, arErr) = arTask.Result;
    var (fw, fwErr) = fwTask.Result;
    var (spSt, arSt, envSt) = Statuses(wanted, sp, spErr, ar, arErr, env, envErr);
    return Results.Ok(AppTopology.Build(name, servers, vips, queried, sp, ar, fw, env, AppTopology.InfraPorts(cfg), EnvFilter.Load(cfg),
        spSt, arSt, envSt, sw.ElapsedMilliseconds, tag) with { Firewall = FirewallStatus(wanted, cfg, fw, fwErr) });
});

// Sunucu etiketleri (VERIAMBARI vb.): etiket listesi (sunucu sayısıyla) + etiketli IP'ler. Uygulama listesinde
// "etiket:<ad>" olarak seçilir; IP kartında sorgulanan IP'nin etiketleri gösterilir.
app.MapGet("/api/etiketler", async (IConfiguration cfg, EnvanterService envanter, CancellationToken ct) =>
{
    try
    {
        var env = await envanter.GetAsync(false, ct);
        var (desc, _) = await EtiketAciklama.GetAsync(cfg, ct);
        return Results.Ok(new { etiketler = EtiketService.Catalog(env, desc), ipler = env.TaggedIps });
    }
    catch (Exception ex)
    {
        return Results.Json(new { error = ex.Message }, statusCode: 502);
    }
});

// Sunucu etiketleme: ERT sunucuları (arama / etiket / etiketsiz filtresi) ve ERT TAG kolonuna yazma.
app.MapGet("/api/etiket/sunucular", async (string? ip, string? sunucu, string? uygulama, string? muhafiz, string? segment,
    string? etiket, string? sirala, string? yon, int? sayfa, int? boyut, HttpContext ctx,
    IConfiguration cfg, EnvanterService envanter, CancellationToken ct) =>
{
    try
    {
        var env = await envanter.GetAsync(false, ct);
        var list = EtiketService.List(env, new EtiketFiltre(ip, sunucu, uygulama, muhafiz, segment, etiket?.Trim(), sirala,
            yon == "desc", sayfa ?? 1, boyut ?? 100));
        var (desc, uyari) = await EtiketAciklama.GetAsync(cfg, ct);
        return Results.Ok(new { list.Sunucular, list.Toplam, list.Tum, list.Etiketli, etiketler = EtiketService.Catalog(env, desc),
            aciklamaUyari = uyari, yazabilir = EtiketService.CanWrite(cfg, ctx) });
    }
    catch (Exception ex) { return Results.Json(new { error = ex.Message }, statusCode: 502); }
});

app.MapPost("/api/etiket", async (EtiketIstek req, HttpContext ctx, IConfiguration cfg, EnvanterService envanter, CancellationToken ct) =>
{
    string user = ctx.User?.Identity?.Name ?? "?";
    if (!EtiketService.CanWrite(cfg, ctx))
        return Results.Json(new { error = $"Etiket yazma yetkiniz yok ({user})." }, statusCode: 403);
    var ips = (req.Ips ?? []).Select(i => i?.Trim()).Where(i => LookupQuery.TryParseIpv4(i, out _)).Select(i => i!).Distinct().ToList();
    if (ips.Count == 0 || ips.Count > 500) return Results.BadRequest(new { error = "1–500 arası geçerli IP seçin." });
    string? add = EtiketService.NormalizeTag(req.Ekle), remove = EtiketService.NormalizeTag(req.Kaldir);
    if (add == null && remove == null)
        return Results.BadRequest(new { error = "Etiket geçersiz: harf, rakam, _ - . ve boşluk; seviye başına en çok 50 karakter. Alt seviyeler / ile, en çok 4 seviye (ör. IRAK/ACH RTGS/DB/TEST)." });
    try
    {
        var env0 = await envanter.GetAsync(false, ct);
        var ert = ips.Where(env0.ErtteVar).ToList();
        var ertDisi = ips.Where(ip => !env0.ErtteVar(ip)).ToList();
        int n = ert.Count > 0 ? await EtiketService.ApplyAsync(cfg, ert, add, remove, user, app.Logger, ct) : 0;
        if (ertDisi.Count > 0) n += await EtiketEk.ApplyAsync(cfg, ertDisi, add, remove, req.Adlar, user, app.Logger, ct);   // ERT'de olmayanlar: DF_ETIKET_EK
        var env = await envanter.GetAsync(true, ct);   // yeni etiketler hemen görünsün
        var rows = ips.Select(ip => EtiketService.Row(env, ip)).OfType<EtiketSunucu>().ToList();
        return Results.Ok(new EtiketSonuc(n, rows));
    }
    catch (InvalidOperationException ex) { return Results.BadRequest(new { error = ex.Message }); }
    catch (Microsoft.Data.SqlClient.SqlException ex) { return Results.Json(new { error = "SQL: " + ex.Message }, statusCode: 502); }
});

// Etiket / alt etiket açıklaması (boş = sil). Etiketin envanterde olması gerekmez (önceden yazılabilir).
// Etiket düzenleme (yeniden adlandır / taşı, alt seviyelerle; Etiket.cs EtiketDuzen): Uygula=false önizleme
app.MapPost("/api/etiket/duzenle", async (EtiketDuzenIstek req, HttpContext ctx, IConfiguration cfg, EnvanterService envanter, CancellationToken ct) =>
{
    string user = ctx.User?.Identity?.Name ?? "?";
    if (!EtiketService.CanWrite(cfg, ctx)) return Results.Json(new { error = $"Etiket yazma yetkiniz yok ({user})." }, statusCode: 403);
    string? eski = EtiketService.NormalizeTag(req.Eski), yeni = EtiketService.NormalizeTag(req.Yeni);
    if (eski == null || yeni == null)
        return Results.BadRequest(new { error = "Etiket geçersiz: harf, rakam, _ - . ve boşluk; alt seviyeler / ile, en çok 4 seviye." });
    try
    {
        var env = await envanter.GetAsync(false, ct);
        var (ips, etk, hata) = EtiketDuzen.Onizle(env, eski, yeni);
        if (hata != null) return Results.BadRequest(new { error = hata });
        if (!req.Uygula) return Results.Ok(new { eski, yeni, sunucu = ips.Count, etiketler = etk.Select(x => new { eski = x.Eski, yeni = x.Yeni }) });
        int n = await EtiketZincir.DonusturAsync(cfg, env, ips, l => EtiketDuzen.Donustur(l, eski, yeni), "Etiket düzenlendi", user, app.Logger, ct);
        await EtiketDuzen.YanKayitlarAsync(cfg, eski, yeni, app.Logger, ct);
        await EtiketAciklama.GetAsync(cfg, ct, true);
        await envanter.GetAsync(true, ct);
        return Results.Ok(new { eski, yeni, guncellenen = n });
    }
    catch (InvalidOperationException ex) { return Results.BadRequest(new { error = ex.Message }); }
    catch (Microsoft.Data.SqlClient.SqlException ex) { return Results.Json(new { error = "SQL: " + ex.Message }, statusCode: 502); }
});
// Segment getir: MSY / ÇSY sanal sunucu envanterlerinde CIDR'lara düşen VM'ler (ERT'de olmayanlar için; Etiket.cs SanalEnvanter)
app.MapGet("/api/etiket/sanal", async (string? cidr, IConfiguration cfg, CancellationToken ct) =>
{
    var cidrler = (cidr ?? "").Split(new[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries).ToList();
    if (cidrler.Count == 0) return Results.BadRequest(new { error = "cidr gerekli (ör. 10.1.2.0/24)." });
    try
    {
        var (l, uyari) = await SanalEnvanter.TumuAsync(cfg, app.Logger, ct);
        return Results.Ok(new { sunucular = SanalEnvanter.Cidrde(l, cidrler), uyari });
    }
    catch (Exception ex) { return Results.Json(new { error = ex.Message }, statusCode: 502); }
});
// Segment getir: ajanı olmayan sunucuların karşı taraf izi (Etiket.cs KarsiTaraf; merkez sunucuların Carbon Black kayıtlarında remote_ip)
app.MapGet("/api/etiket/karsi", async (string? cidr, int? saat, IConfiguration cfg, IHttpClientFactory factory, CancellationToken ct) =>
{
    var cidrler = (cidr ?? "").Split(new[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries).Where(c => EnvanterSnapshot.TryParseCidr(c, out _, out int p) && p >= 16).ToList();
    if (cidrler.Count == 0) return Results.BadRequest(new { error = "cidr gerekli (en geniş /16)." });
    try
    {
        var (l, m) = await KarsiTaraf.AraAsync(cfg, factory.CreateClient("splunk"), cidrler, Math.Clamp(saat ?? 72, 1, 168), ct);
        return Results.Ok(new { sunucular = l, mesajlar = m });
    }
    catch (Exception ex) when (ex is not OperationCanceledException) { return Results.Json(new { error = ex.Message }, statusCode: 502); }
});
// Zincirleme etiket birleştirme (Etiket.cs EtiketZincir): önizleme ve uygulama
app.MapGet("/api/etiket/zincir", async (EnvanterService envanter, CancellationToken ct) =>
{
    try { return Results.Ok(new { satirlar = EtiketZincir.Onizle(await envanter.GetAsync(false, ct)) }); }
    catch (Exception ex) { return Results.Json(new { error = ex.Message }, statusCode: 502); }
});
app.MapPost("/api/etiket/zincir", async (EtiketZincirIstek req, HttpContext ctx, IConfiguration cfg, EnvanterService envanter, CancellationToken ct) =>
{
    string user = ctx.User?.Identity?.Name ?? "?";
    if (!EtiketService.CanWrite(cfg, ctx)) return Results.Json(new { error = $"Etiket yazma yetkiniz yok ({user})." }, statusCode: 403);
    try
    {
        var env = await envanter.GetAsync(false, ct);
        var ips = req.Ips is { Count: > 0 } l ? l : EtiketZincir.Onizle(env).Select(x => x.Ip).ToList();
        int n = await EtiketZincir.UygulaAsync(cfg, env, ips, user, app.Logger, ct);
        await envanter.GetAsync(true, ct);
        return Results.Ok(new { guncellenen = n });
    }
    catch (InvalidOperationException ex) { return Results.BadRequest(new { error = ex.Message }); }
    catch (Microsoft.Data.SqlClient.SqlException ex) { return Results.Json(new { error = "SQL: " + ex.Message }, statusCode: 502); }
});
app.MapPost("/api/etiket/aciklama", async (EtiketAciklamaIstek req, HttpContext ctx, IConfiguration cfg, CancellationToken ct) =>
{
    string user = ctx.User?.Identity?.Name ?? "?";
    if (!EtiketService.CanWrite(cfg, ctx))
        return Results.Json(new { error = $"Etiket yazma yetkiniz yok ({user})." }, statusCode: 403);
    string? tag = EtiketService.NormalizeTag(req.Etiket);
    if (tag == null) return Results.BadRequest(new { error = "Etiket geçersiz." });
    try
    {
        await EtiketAciklama.SetAsync(cfg, tag, req.Aciklama, user, app.Logger, ct);
        return Results.Ok(new { etiket = tag, aciklama = string.IsNullOrWhiteSpace(req.Aciklama) ? null : req.Aciklama.Trim() });
    }
    catch (InvalidOperationException ex) { return Results.BadRequest(new { error = ex.Message }); }
    catch (Microsoft.Data.SqlClient.SqlException ex) { return Results.Json(new { error = "SQL: " + ex.Message }, statusCode: 502); }
});

// İşlev haritası (Topoloji sekmesi): etiketli sunucular AI ile işlev kümelerine ayrılır (Islev.cs).
// tenant: virgülle kurum adları (KonsolideSegmentler4.Domain); boş = tümü
static List<string>? TenantList(string? tenant) =>
    string.IsNullOrWhiteSpace(tenant) ? null : tenant.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();

// Kurum listesi: etiket verilirse o etiketli sunucuların kurumları (sunucu sayısıyla), yoksa segment tablosundaki tüm kurumlar.
app.MapGet("/api/tenantlar", async (string? etiket, EnvanterService envanter, CancellationToken ct) =>
{
    try
    {
        var env = await envanter.GetAsync(false, ct);
        var ips = string.IsNullOrWhiteSpace(etiket) ? env.HostIps.ToList() : env.TagIps(etiket.Trim());
        var list = ips.GroupBy(ip => IslevService.TenantOf(env, ip), StringComparer.OrdinalIgnoreCase)
            .Select(g => new { ad = g.Key, sunucu = g.Count() }).OrderByDescending(x => x.sunucu).ToList();
        return Results.Ok(list);
    }
    catch (Exception ex) { return Results.Json(new { error = ex.Message }, statusCode: 502); }
});

app.MapGet("/api/islev", async (string etiket, string? tenant, HttpContext ctx, IConfiguration cfg, IslevService islev, CancellationToken ct) =>
{
    try { return Results.Ok(await islev.MapAsync(etiket.Trim(), EtiketService.CanWrite(cfg, ctx), ct, TenantList(tenant))); }
    catch (Exception ex) { return Results.Json(new { error = ex.Message }, statusCode: 502); }
});

// Küme topolojisi: kümeler kutu, içlerinde VIP'ler ve VIP'siz sunucular; aralarındaki trafik (KumeTopoloji.cs).
app.MapGet("/api/islev/topoloji", async (string etiket, string? tenant, string? start, string? end, int? appliance, string? sources, HttpContext ctx,
    IConfiguration cfg, IHttpClientFactory factory, EnvanterService envanter, IslevService islev, CancellationToken ct) =>
{
    if (!Yetki.Var(cfg, ctx, Yetki.Topoloji)) return Yetki.Red(ctx, "Topoloji çizme");
    var sw = Stopwatch.StartNew();
    var (env, envErr) = await Capture(() => envanter.GetAsync(false, ct), ct);
    if (env == null) return Results.Json(new { error = "Envanter okunamadı: " + envErr }, statusCode: 502);
    var map = await islev.MapAsync(etiket.Trim(), false, ct, TenantList(tenant));
    if (map.Toplam == 0) return Results.BadRequest(new { error = $"Bu etikette (seçili kurumlarda) sunucu yok: {etiket}" });
    var queried = KumeTopoloji.Queried(map, cfg.GetValue("Islev:TopolojiMaxIp", 400));
    if (!LookupQuery.TryParse(queried[0], start, end, cfg.GetValue("MaxRangeHours", 24), out var q, out var error))
        return Results.BadRequest(new { error });

    var wanted = (sources ?? "splunk,appresponse,firewall").ToLowerInvariant();
    // Yüzlerce IP tek filtreye sığmasın diye parçalara bölünür (Islev:TopolojiParca), parçalar sırayla sorgulanıp birleştirilir.
    var parts = queried.Chunk(Math.Clamp(cfg.GetValue("Islev:TopolojiParca", 80), 10, 400)).Select(c => (IReadOnlyList<string>)c).ToList();
    async Task<SplunkResult> SpAll(Func<IReadOnlyList<string>, Task<SplunkResult>> one)
    {
        var rs = new List<SplunkResult>();
        foreach (var part in parts) rs.Add(await one(part));
        return new SplunkResult(rs.SelectMany(r => r.Rows).ToList(), rs.SelectMany(r => r.Messages).Distinct().ToList(), rs.Sum(r => r.ElapsedMs));
    }
    async Task<AppResponseResult> ArAll()
    {
        var rs = new List<AppResponseResult>();
        foreach (var part in parts) rs.Add(await AppResponseService.QueryAnyAsync(q!, appliance ?? 0, cfg, factory.CreateClient("appresponse"), ct, part));
        return new AppResponseResult(rs[0].Appliance, rs.Max(r => r.VifgCount), rs.Sum(r => r.RawL4), rs.Sum(r => r.RawL7),
            rs.SelectMany(r => r.L4).ToList(), rs.SelectMany(r => r.L7).ToList(), rs.SelectMany(r => r.Messages).Distinct().ToList(), rs.Sum(r => r.ElapsedMs));
    }
    var spTask = wanted.Contains("splunk")
        ? Capture(() => SpAll(part => SplunkService.QueryAsync(q!, cfg, factory.CreateClient("splunk"), ct, part)), ct)
        : Task.FromResult<(SplunkResult?, string?)>((null, null));
    var arTask = wanted.Contains("appresponse")
        ? Capture(ArAll, ct)
        : Task.FromResult<(AppResponseResult?, string?)>((null, null));
    var fwTask = wanted.Contains("firewall") && FirewallService.Enabled(cfg)
        ? Capture(() => SpAll(part => FirewallService.QueryAsync(q!, cfg, factory.CreateClient("splunk"), ct, part)), ct)
        : Task.FromResult<(SplunkResult?, string?)>((null, null));
    try { await Task.WhenAll(spTask, arTask, fwTask); }
    catch (OperationCanceledException) when (ct.IsCancellationRequested) { return Results.StatusCode(499); }
    if (ct.IsCancellationRequested) return Results.StatusCode(499);

    var (sp, spErr) = spTask.Result;
    var (ar, arErr) = arTask.Result;
    var (fw, fwErr) = fwTask.Result;
    var (spSt, arSt, envSt) = Statuses(wanted, sp, spErr, ar, arErr, env, envErr);
    return Results.Ok(KumeTopoloji.Build(map, queried, sp, ar, fw, env, AppTopology.InfraPorts(cfg), spSt, arSt, envSt, sw.ElapsedMilliseconds)
        with { Firewall = FirewallStatus(wanted, cfg, fw, fwErr) });
});

app.MapGet("/api/islev/durum", (IslevService islev) => Results.Ok(islev.Durum));

// ERT eksikleri (Eksik.cs, wwwroot/eksik.html): APPNAME'i boş (IP, port) satırlarına AI'dan uygulama önerisi; ERT'ye yazılmaz.
app.MapGet("/api/eksik", async (string? ara, string? durum, bool? altyapi, bool? test, string? sirala, string? yon, int? sayfa, int? boyut, string? kurum, HttpContext ctx,
    IConfiguration cfg, EksikService eksik, CancellationToken ct) =>
{
    try
    {
        var l = await eksik.ListAsync(ara, durum, altyapi ?? false, sayfa ?? 1, boyut ?? 200, EtiketService.CanWrite(cfg, ctx), ct, test ?? false, sirala, yon == "desc", kurum);
        return Results.Ok(l with { TopluYetki = Yetki.Var(cfg, ctx, Yetki.Toplu) });
    }
    catch (Exception ex) { return Results.Json(new { error = ex.Message }, statusCode: 502); }
});
app.MapGet("/api/eksik/durum", (EksikService eksik) => Results.Ok(eksik.Durum));
// IP sorgulama kartı: "Bu makinedeki uygulamalar" tablosundaki AI önerisi kolonu (port → öneri)
app.MapGet("/api/eksik/ip", async (string ip, EksikService eksik, CancellationToken ct) =>
{
    if (!LookupQuery.TryParseIpv4(ip, out string v)) return Results.BadRequest(new { error = "Geçersiz IP." });
    try { return Results.Ok(await eksik.ForIpAsync(v, ct)); }
    catch (Exception ex) { return Results.Json(new { error = ex.Message }, statusCode: 502); }
});
app.MapGet("/api/eksik/kanit", async (string ip, bool? yeni, EksikService eksik, CancellationToken ct) =>
{
    if (!LookupQuery.TryParseIpv4(ip, out string v)) return Results.BadRequest(new { error = "Geçersiz IP." });
    try { return Results.Ok(new { ip = v, metin = await eksik.EvidenceAsync(v, ct, yeni ?? false), yeni = yeni ?? false }); }
    catch (Exception ex) { return Results.Json(new { error = ex.Message }, statusCode: 502); }
});
app.MapPost("/api/eksik/calistir", async (EksikCalistir req, HttpContext ctx, IConfiguration cfg, EksikService eksik, CancellationToken ct) =>
{
    string user = ctx.User?.Identity?.Name ?? "?";
    if (!EtiketService.CanWrite(cfg, ctx)) return Results.Json(new { error = $"Yetkiniz yok ({user})." }, statusCode: 403);
    // Tüm boşları tahmin ettirme (IP listesi olmadan) yalnız toplu yetkisi olanlar (Yetki:Toplu); seçili / tek sunucu yenilemesi yazma yetkisi olan herkese
    bool toplu = Yetki.Var(cfg, ctx, Yetki.Toplu);
    if (req.KatalogDisi)
    {
        // Katalogda bulunamayan AI önerilerini yeni katalogla (ERT_APPLICATIONDETAIL dahil) yeniden sor; toplu yetkisi yoksa ilk 50 sunucu
        var kd = await eksik.KatalogDisiPortlarAsync(ct);
        if (kd.Count == 0) return Results.Json(new { error = "Katalogda bulunamayan AI önerisi yok." }, statusCode: 400);
        if (!toplu && kd.Count > 50) kd = kd.Take(50).ToDictionary(kv => kv.Key, kv => kv.Value);
        req = req with { Portlar = kd, Yeniden = true };
    }
    if (req.Portlar is { Count: > 0 }) req = req with { Ips = req.Portlar.Keys.ToList() };   // segment tarama: verilen IP → portlar
    if (req.Ips is not { Count: > 0 } && !toplu)
        return Results.Json(new { error = $"Tüm boşları tahmin ettirme yetkiniz yok ({user}); seçili sunucular için önerebilirsiniz." }, statusCode: 403);
    if (req.Ips is { Count: > 50 } && !toplu)
        return Results.Json(new { error = "Bir seferde en çok 50 sunucu seçebilirsiniz." }, statusCode: 403);
    return eksik.Start(req, user) ? Results.Ok(eksik.Durum) : Results.Json(new { error = "Bir öneri işi zaten çalışıyor.", durum = eksik.Durum }, statusCode: 409);
});
// Segment tarama: taranan IP'lerin port başına önerileri (ERT eksikleriyle aynı kayıt)
app.MapPost("/api/eksik/oneriler", async (SegmentAiIstek req, EksikService eksik, CancellationToken ct) =>
{
    try { return Results.Ok(await eksik.OnerilerAsync(req.Ips ?? [], ct)); }
    catch (Exception ex) { return Results.Json(new { error = ex.Message }, statusCode: 502); }
});
app.MapPost("/api/eksik/durdur", (HttpContext ctx, IConfiguration cfg, EksikService eksik) =>
{
    if (!EtiketService.CanWrite(cfg, ctx)) return Results.Json(new { error = "Yetkiniz yok." }, statusCode: 403);
    eksik.Stop();
    return Results.Ok(eksik.Durum);
});
app.MapPost("/api/eksik/karar", async (EksikKarar req, HttpContext ctx, IConfiguration cfg, EksikService eksik, CancellationToken ct) =>
{
    string user = ctx.User?.Identity?.Name ?? "?";
    if (!EtiketService.CanWrite(cfg, ctx)) return Results.Json(new { error = $"Yetkiniz yok ({user})." }, statusCode: 403);
    try { await eksik.DecideAsync(req, user, ct); return Results.Ok(new { ok = true }); }
    catch (InvalidOperationException ex) { return Results.BadRequest(new { error = ex.Message }); }
    catch (Microsoft.Data.SqlClient.SqlException ex) { return Results.Json(new { error = "SQL: " + ex.Message }, statusCode: 502); }
});
app.MapGet("/api/eksik/csv", async (bool? hepsi, HttpContext ctx, IConfiguration cfg, EksikService eksik, CancellationToken ct) =>
    !Yetki.Var(cfg, ctx, Yetki.Disari) ? Yetki.Red(ctx, "Dışa aktarma") : Results.File(Encoding.UTF8.GetBytes(await eksik.CsvAsync(hepsi ?? false, ct)), "text/csv; charset=utf-8",
        $"ert_uygulama_onerileri_{DateTime.Now:yyyyMMdd_HHmm}.csv"));

// Segment tarama (Segment.cs, wwwroot/segment.html): segmentteki tüm IP'lerin Carbon Black gelen portları ve exe'leri (arka plan işi)
app.MapGet("/api/segment/liste", async (SegmentTaramaService seg, CancellationToken ct) =>
{
    try { return Results.Ok(await seg.ListeAsync(ct)); }
    catch (Exception ex) { return Results.Json(new { error = ex.Message }, statusCode: 502); }
});
app.MapPost("/api/segment/tarama", async (SegmentIstek req, HttpContext ctx, IConfiguration cfg, SegmentTaramaService seg, CancellationToken ct) =>
{
    if (!Yetki.Var(cfg, ctx, Yetki.Segment) && !Yetki.Var(cfg, ctx, Yetki.Etiket)) return Yetki.Red(ctx, "Segment tarama");
    try { return Results.Ok(await seg.BaslatAsync(req, ctx.User?.Identity?.Name ?? "?", ct)); }
    catch (InvalidOperationException ex) { return Results.BadRequest(new { error = ex.Message }); }
});
// SERVİS İMZASI (Imza.cs, wwwroot/imza.html): tüm ERT IP + port → Carbon Black exe + IIS uygulamaları; boş satırlara aynı servisin ERT adı
app.MapGet("/api/imza", async (ServisImzaService imza, CancellationToken ct) => Results.Ok(await imza.SonucAsync(ct)));
app.MapGet("/api/imza/durum", (ServisImzaService imza) => Results.Ok(new { @is = imza.Durum, uyari = imza.Uyari }));
app.MapPost("/api/imza/tara", async (ImzaIstek? req, HttpContext ctx, IConfiguration cfg, ServisImzaService imza, CancellationToken ct) =>
{
    if (!Yetki.Var(cfg, ctx, Yetki.Imza)) return Yetki.Red(ctx, "Servis imzası taraması");
    try { return Results.Ok(await imza.BaslatAsync(req?.Mod ?? "yeni", req?.Ipler, ctx.User?.Identity?.Name ?? "?", ct, req?.Kurum)); }
    catch (InvalidOperationException ex) { return Results.Conflict(new { error = ex.Message }); }
});
app.MapPost("/api/imza/durdur", (HttpContext ctx, IConfiguration cfg, ServisImzaService imza) =>
{
    if (!Yetki.Var(cfg, ctx, Yetki.Imza)) return Yetki.Red(ctx, "Servis imzası taraması");
    imza.Durdur(); return Results.Ok(new { ok = true });
});
// Kayıtlı taramalar (tür + ad başına son tarama; sayfada "kayıtlı" bilgisi için)
app.MapGet("/api/segment/kayitlar", async (SegmentTaramaService seg, CancellationToken ct) =>
    Results.Ok(new { kayitlar = await seg.KayitlarAsync(ct), uyari = seg.KayitUyari }));
app.MapGet("/api/segment/tarama/{id}", (string id, SegmentTaramaService seg) =>
    seg.Durum(id) is { } d ? Results.Ok(d) : Results.NotFound(new { error = "Tarama bulunamadı (süresi dolmuş olabilir)." }));
app.MapPost("/api/segment/tarama/{id}/durdur", (string id, SegmentTaramaService seg) => { seg.Durdur(id); return Results.Ok(new { ok = true }); });
app.MapPost("/api/segment/tarama/{id}/ai", async (string id, SegmentAiIstek? req, HttpContext ctx, IConfiguration cfg, SegmentTaramaService seg, CancellationToken ct) =>
{
    if (!Yetki.Var(cfg, ctx, Yetki.Segment)) return Yetki.Red(ctx, "Segment tarama");
    try { return Results.Ok(await seg.AiBaslatAsync(id, req?.Ips, req?.Yeniden ?? false, ctx.User?.Identity?.Name ?? "?", ct)); }
    catch (InvalidOperationException ex) { return Results.BadRequest(new { error = ex.Message }); }
});
app.MapGet("/api/segment/tarama/{id}/ai", (string id, SegmentTaramaService seg) =>
    seg.AiDurum(id) is { } d ? Results.Ok(d) : Results.NotFound(new { error = "AI tahmini başlatılmadı." }));
// Nessus kurulum testi: anahtarın gördüğü repository'ler; bir IP'nin ham kayıtları (tum=true: plugin filtresiz ilk sayfa) + çözümlenmiş özet
app.MapGet("/api/nessus/repolar", async (HttpContext ctx, IConfiguration cfg, NessusService n, CancellationToken ct) =>
{
    if (!Yetki.Var(cfg, ctx, Yetki.Topoloji)) return Yetki.Red(ctx, "Nessus testi (topoloji)");
    try { return Results.Ok(await n.RepolarAsync(ct)); }
    catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested) { return Results.Json(new { error = ex.Message }, statusCode: 502); }
});
// ---------- Fiziksel envanter (FizikselEnvanter.cs): oda planı → kabin → host → VM → uygulama; doku DB'deki nlyte tablolarını YALNIZ okur ----------
// Yetki:Fiziksel (DokuPanel) — sekmenin tüm uçları; IP kartındaki konum satırı (/api/fiziksel/ip) serbest
static async Task<IResult> FizY(HttpContext ctx, IConfiguration cfg, FizikselService f, CancellationToken ct, Func<FizikselSnapshot, IResult> run) =>
    !Yetki.Var(cfg, ctx, Yetki.Fiziksel) ? Yetki.Red(ctx, "Fiziksel envanter") : await Fiz(f, ct, run);
static async Task<IResult> Fiz(FizikselService f, CancellationToken ct, Func<FizikselSnapshot, IResult> run)
{
    try { return run(await f.GetAsync(false, ct)); }
    catch (OperationCanceledException) when (ct.IsCancellationRequested) { return Results.StatusCode(499); }
    catch (Exception ex) { return Results.Json(new { error = ex.Message }, statusCode: 502); }
}
app.MapGet("/api/fiziksel/ozet", (HttpContext ctx, IConfiguration cfg, FizikselService f, CancellationToken ct) => FizY(ctx, cfg, f, ct, s => Results.Ok(f.Ozet(s))));
app.MapGet("/api/fiziksel/oda", (string ad, HttpContext ctx, IConfiguration cfg, FizikselService f, CancellationToken ct) => FizY(ctx, cfg, f, ct, s => Results.Ok(f.Oda(s, ad))));
app.MapGet("/api/fiziksel/kabin", (string ad, HttpContext ctx, IConfiguration cfg, FizikselService f, CancellationToken ct) =>
    FizY(ctx, cfg, f, ct, s => f.Kabin(s, ad) is { } k ? Results.Ok(k) : Results.NotFound(new { error = $"Kabin bulunamadı: {ad}" })));
app.MapGet("/api/fiziksel/ara", (string q, HttpContext ctx, IConfiguration cfg, FizikselService f, CancellationToken ct) => FizY(ctx, cfg, f, ct, s => Results.Ok(f.Ara(s, q))));
app.MapGet("/api/fiziksel/ip", (string ip, FizikselService f, CancellationToken ct) =>
    Fiz(f, ct, s => Results.Ok(new { bulundu = f.Ip(s, ip.Trim()) is not null, konum = f.Ip(s, ip.Trim()) })));
app.MapGet("/api/fiziksel/eksik", (string? csv, HttpContext ctx, IConfiguration cfg, FizikselService f, CancellationToken ct) => FizY(ctx, cfg, f, ct, s =>
{
    var l = f.Eksik(s).ToList();
    if (csv is "1" or "true" or "True")
        return !Yetki.Var(cfg, ctx, Yetki.Disari) ? Yetki.Red(ctx, "Dışa aktarma")
            : Results.File(Encoding.UTF8.GetBytes(FizikselService.EksikCsv(l, s.TurFarkli)), "text/csv; charset=utf-8", $"nlyte_eksik_hostlar_{DateTime.Now:yyyyMMdd}.csv");
    return Results.Ok(new { hostlar = l, tablodan = s.EksikTablodan, vm = l.Sum(e => e.VmSayisi), turFarkli = s.TurFarkli });
}));
app.MapGet("/api/fiziksel/eslesmeyen", (string? csv, HttpContext ctx, IConfiguration cfg, FizikselService f, CancellationToken ct) => FizY(ctx, cfg, f, ct, s =>
{
    var l = f.Eslesmeyen(s);
    if (csv is "1" or "true" or "True")
        return !Yetki.Var(cfg, ctx, Yetki.Disari) ? Yetki.Red(ctx, "Dışa aktarma")
            : Results.File(Encoding.UTF8.GetBytes(FizikselService.EslesmeyenCsv(l)), "text/csv; charset=utf-8", $"eslesmeyen_hostlar_{DateTime.Now:yyyyMMdd}.csv");
    return Results.Ok(new { vmler = l, anaKapsam = f.AnaKapsam });
}));
app.MapGet("/api/fiziksel/cihaz", (string id, HttpContext ctx, IConfiguration cfg, FizikselService f, CancellationToken ct) =>
    FizY(ctx, cfg, f, ct, s => f.Cihaz(s, id) is { } c ? Results.Ok(c) : Results.NotFound(new { error = $"Cihaz bulunamadı: {id}" })));
// Değer kaydı / elle değer (Yetki:FizikselDeger) ve Excel (Yetki:Fiziksel + Disari); FizikselKayit.cs
static async Task<IResult> FizA(HttpContext ctx, IConfiguration cfg, FizikselService f, CancellationToken ct, string tur, string ne, Func<FizikselSnapshot, Task<IResult>> run)
{
    if (!Yetki.Var(cfg, ctx, Yetki.Fiziksel)) return Yetki.Red(ctx, "Fiziksel envanter");
    if (tur != Yetki.Fiziksel && !Yetki.Var(cfg, ctx, tur)) return Yetki.Red(ctx, ne);
    try { return await run(await f.GetAsync(false, ct)); }
    catch (OperationCanceledException) when (ct.IsCancellationRequested) { return Results.StatusCode(499); }
    catch (Exception ex) { return Results.Json(new { error = ex.Message }, statusCode: 502); }
}
app.MapGet("/api/fiziksel/deger/kayitlar", (HttpContext ctx, IConfiguration cfg, FizikselService f, CancellationToken ct) =>
    FizA(ctx, cfg, f, ct, Yetki.Fiziksel, "", s => f.KayitlarAsync(ct, ctx.User?.Identity?.Name)));
app.MapPost("/api/fiziksel/deger/kaydet", (FizKayitIstek q, HttpContext ctx, IConfiguration cfg, FizikselService f, CancellationToken ct) =>
    FizA(ctx, cfg, f, ct, Yetki.FizikselDeger, "Fiziksel değer kaydetme", s => f.KaydetAsync(s, q.Aciklama, ctx.User?.Identity?.Name, ct)));
app.MapGet("/api/fiziksel/deger/elle", (HttpContext ctx, IConfiguration cfg, FizikselService f, CancellationToken ct) =>
    FizA(ctx, cfg, f, ct, Yetki.Fiziksel, "", s => Task.FromResult(Results.Ok(f.ElleListe(s)))));
app.MapPost("/api/fiziksel/deger/elle", (FizElleIstek q, HttpContext ctx, IConfiguration cfg, FizikselService f, CancellationToken ct) =>
    FizA(ctx, cfg, f, ct, Yetki.FizikselDeger, "Elle değer girme", s => f.ElleYazAsync(s, q, ctx.User?.Identity?.Name, ct)));
app.MapGet("/api/fiziksel/deger/excel", (int? kayit, HttpContext ctx, IConfiguration cfg, FizikselService f, CancellationToken ct) =>
    FizA(ctx, cfg, f, ct, Yetki.Disari, "Dışa aktarma", s => f.ExcelAsync(s, kayit, ctx.User?.Identity?.Name, ct)));
app.MapGet("/api/fiziksel/kurallar", (string? csv, HttpContext ctx, IConfiguration cfg, FizikselService f, CancellationToken ct) => FizY(ctx, cfg, f, ct, s =>
    csv is "1" or "true" or "True"
        ? !Yetki.Var(cfg, ctx, Yetki.Disari) ? Yetki.Red(ctx, "Dışa aktarma")
            : Results.File(Encoding.UTF8.GetBytes(f.DegerCsv(s)), "text/csv; charset=utf-8", $"fiziksel_cihaz_degerleri_{DateTime.Now:yyyyMMdd}.csv")
        : Results.Ok(f.KuralOzet(s))));
app.MapGet("/api/fiziksel/kabindisi", (HttpContext ctx, IConfiguration cfg, FizikselService f, CancellationToken ct) => FizY(ctx, cfg, f, ct, s => Results.Ok(f.KabinDisi(s))));
app.MapPost("/api/fiziksel/yenile", async (HttpContext ctx, IConfiguration cfg, FizikselService f, CancellationToken ct) =>
{
    if (!Yetki.Var(cfg, ctx, Yetki.Fiziksel)) return Yetki.Red(ctx, "Fiziksel envanter");
    try { var s = await f.GetAsync(true, ct); return Results.Ok(new { satir = s.Vmler.Count, kabin = s.KabinVm.Count, yuklendi = s.LoadedAt }); }
    catch (Exception ex) { return Results.Json(new { error = ex.Message }, statusCode: 502); }
});

// TLS bağlantıları (AppResponse tls_handshakes): sorgulanan IP'ye gelen ve onun başlattığı el sıkışmalarında kullanılan TLS sürümleri
app.MapGet("/api/tls", async (string ip, int? saat, string? port, IConfiguration cfg, IHttpClientFactory factory, EnvanterService envanter, CancellationToken ct) =>
{
    if (!LookupQuery.TryParseIpv4(ip, out string v)) return Results.BadRequest(new { error = "Geçerli bir IPv4 girin." });
    var (env, _) = await Capture(() => envanter.GetAsync(false, ct), ct);
    try { return Results.Ok(await TlsAkis.RunAsync(v, saat ?? cfg.GetValue("Tls:Saat", 24), port, cfg, factory.CreateClient("appresponse"), env, ct)); }
    catch (OperationCanceledException) when (ct.IsCancellationRequested) { return Results.StatusCode(499); }
    catch (Exception ex) { return Results.Json(new { error = ex.Message }, statusCode: 502); }
});

// Toplu TLS: IP listesi (Excel'den yapıştırılan kolon) → arka plan işi; IP × port × uygulama × TLS sürümleri (yalnız gelen)
app.MapPost("/api/tls/toplu", (TlsTopluIstek req, HttpContext ctx, IConfiguration cfg, IHttpClientFactory factory, EnvanterService envanter, NessusService nessus) =>
{
    if (!Yetki.Var(cfg, ctx, Yetki.Tls)) return Yetki.Red(ctx, "TLS toplu sorgu");
    var ips = (req.Ips ?? []).Select(x => LookupQuery.TryParseIpv4(x, out string v) ? v : null).OfType<string>().Distinct().ToList();
    if (ips.Count == 0) return Results.BadRequest(new { error = "Geçerli IPv4 adresi yok." });
    int max = cfg.GetValue("Tls:TopluMaxIp", 2000);
    if (ips.Count > max) return Results.BadRequest(new { error = $"En çok {max} IP sorgulanabilir ({ips.Count} verildi; Tls:TopluMaxIp)." });
    int saat = Math.Clamp(req.Saat ?? cfg.GetValue("Tls:Saat", 24), 1, cfg.GetValue("Tls:MaxSaat", 24));
    Dictionary<string, HashSet<string>>? istenen = null;
    foreach (var (k, ps) in req.Portlar ?? [])
        if (LookupQuery.TryParseIpv4(k, out string kip))
            foreach (var pt in ps ?? []) if (int.TryParse(pt?.Trim(), out int pn) && pn is > 0 and < 65536)
                ((istenen ??= [])[kip] = istenen.GetValueOrDefault(kip) ?? []).Add(pn.ToString());
    var j = TlsToplu.Start(ips, saat, req.Sifresiz ?? false, ctx.User.Identity?.Name ?? "", cfg, factory.CreateClient("appresponse"), envanter,
        req.Fqdn ?? false, istenen, factory.CreateClient("splunk"), nessus, req.Giden ?? false, req.Tls ?? true);
    return Results.Ok(new { id = j.Id, ipSayisi = ips.Count, toplamParca = j.ToplamParca });
});
// ?den=N: yalnız N'inci satırdan sonrakiler (satırlar yalnız eklenir, değişmez) — 2000 IP'de her 3 sn'de tüm satırları (on binlerce) göndermesin
app.MapGet("/api/tls/toplu/{id}", (string id, int? den, HttpContext ctx, IConfiguration cfg) =>
{
    if (!Yetki.Var(cfg, ctx, Yetki.Tls)) return Yetki.Red(ctx, "TLS toplu sorgu");
    var j = TlsToplu.Get(id);
    if (j == null) return Results.NotFound(new { error = "İş bulunamadı (süresi dolmuş olabilir)." });
    lock (j) return Results.Ok(new { j.Id, j.Saat, j.Bas, j.Bit, ipSayisi = j.Ips.Count, j.Parca, j.ToplamParca, j.Bitti, j.Hata,
        yontem = string.Join(", ", j.Yontemler), sifresiz = j.Sifresiz, fqdn = j.Fqdn, giden = j.Giden, tls = j.Tls, istenenPort = j.IstenenPort, mesajlar = j.Mesajlar.ToList(), den = Math.Clamp(den ?? 0, 0, j.Satirlar.Count), satirToplam = j.Satirlar.Count,
        satirlar = j.Satirlar.Skip(Math.Clamp(den ?? 0, 0, j.Satirlar.Count)).ToList(),
        gecen = (int)(DateTime.UtcNow - j.Basladi).TotalSeconds, grupGecen = (int)(DateTime.UtcNow - j.GrupBas).TotalSeconds,
        adimlar = j.Adimlar.Select(a => new { ad = a.Ad, durum = a.Durum, bitti = a.Bit != null, sure = (int)((a.Bit ?? DateTime.UtcNow) - a.Bas).TotalSeconds }).ToList() });
});
app.MapPost("/api/tls/toplu/{id}/durdur", (string id, HttpContext ctx, IConfiguration cfg) =>
{
    if (!Yetki.Var(cfg, ctx, Yetki.Tls)) return Yetki.Red(ctx, "TLS toplu sorgu");
    TlsToplu.Get(id)?.Cts.Cancel(); return Results.Ok();
});

// UCMDB web.config (TLS toplu tablosundaki "web.config" kolonu): IP → belgeler (dizin arka planda hazırlanır), belge içeriği (gizli değerler maskeli), tanı
app.MapPost("/api/ucmdb/belgeler", async (UcmdbIstek req, UcmdbService u, EnvanterService envanter, CancellationToken ct) =>
{
    if (!u.Acik) return Results.Ok(new { acik = false });
    var (hazir, hata, asama, gecen) = u.DizinDurumu();
    if (!hazir) return Results.Ok(new { acik = true, hazir = false, hata, asama, gecen });
    var ips = (req.Ips ?? []).Select(x => LookupQuery.TryParseIpv4(x, out string v) ? v : null).OfType<string>().Distinct().Take(5000).ToList();
    var env = await envanter.GetAsync(false, ct);
    var b = u.Belgeler(ips, env);
    return Results.Ok(new { acik = true, hazir = true, belgeler = b.ToDictionary(kv => kv.Key, kv => u.PortAta(kv.Key, kv.Value, env)
        .Select(x => new { id = x.Belge.Id, ad = x.Belge.Ad, yol = x.Belge.Yol, sunucu = x.Belge.Sunucu, ipler = x.Belge.Ipler, eslesme = x.Belge.Eslesme, portlar = x.Portlar, neden = x.Neden })) });
});
// Pencere açılınca: tek IP için port eşleşmesi IIS logu (Splunk, önbellekli) ve web.config içeriğiyle (baseAddress) inceltilir
app.MapGet("/api/ucmdb/ip", async (string ip, UcmdbService u, EnvanterService envanter, IConfiguration cfg, IHttpClientFactory factory, CancellationToken ct) =>
{
    if (!u.Acik || !LookupQuery.TryParseIpv4(ip, out string v)) return Results.BadRequest(new { error = "Geçersiz istek." });
    if (!u.DizinDurumu().Hazir) return Results.Ok(new { hazir = false });
    var env = await envanter.GetAsync(false, ct);
    var l = u.Belgeler([v], env).GetValueOrDefault(v) ?? [];
    List<HttpSysIis>? iis = null; string? iisHata = null, icerikHata = null;
    if (l.Count > 0)
    {
        var iisTask = HttpSysEslesme.IisAsync(v, cfg, factory.CreateClient("splunk"), ct);
        try { await u.IcerikleriYukleAsync(l, ct); } catch (Exception ex) when (ex is not OperationCanceledException) { icerikHata = ex.Message; }
        try { (iis, iisHata) = await iisTask; } catch (Exception ex) when (ex is not OperationCanceledException) { iisHata = ex.Message; }
    }
    return Results.Ok(new { hazir = true, iisHata, icerikHata, belgeler = u.PortAta(v, l, env, iis)
        .Select(x => new { id = x.Belge.Id, ad = x.Belge.Ad, yol = x.Belge.Yol, sunucu = x.Belge.Sunucu, ipler = x.Belge.Ipler, eslesme = x.Belge.Eslesme, portlar = x.Portlar, neden = x.Neden }) });
});
app.MapGet("/api/ucmdb/belge", async (string id, UcmdbService u, CancellationToken ct) =>
{
    if (!u.Acik) return Results.NotFound(new { error = "UCMDB bağlantısı tanımlı değil (Ucmdb:Baglanti)." });
    try
    {
        var r = await u.BelgeAsync(id, ct);
        if (r == null) return Results.NotFound(new { error = "Belge bulunamadı (dizin yenilenmiş olabilir; sayfayı yenileyin)." });
        var (b, metin, bicim, boyut, maske) = r.Value;
        return Results.Ok(new { id = b.Id, ad = b.Ad, yol = b.Yol, sunucu = b.Sunucu, ipler = b.Ipler, zincir = b.Zincir, bicim, boyut, maske, metin });
    }
    catch (Exception ex) when (ex is not OperationCanceledException) { return Results.Ok(new { error = "UCMDB okunamadı: " + ex.Message }); }
});
// Test dökümü: ?tablo=CDM_X → kolonlar + örnek satırlar; tablo yoksa zincir (?ip= o sunucunun web.config'leri, yoksa örnek). ?indir=1 → .txt dosyası
app.MapGet("/api/ucmdb/dokum", async (string? tablo, string? ip, int? ornek, bool? indir, UcmdbService u, EnvanterService envanter, CancellationToken ct) =>
{
    EnvanterSnapshot? env = null;
    try { env = await envanter.GetAsync(false, ct); } catch (Exception ex) when (ex is not OperationCanceledException) { }
    string? v = ip != null && LookupQuery.TryParseIpv4(ip, out string x) ? x : null;
    string metin;
    try { metin = await u.DokumAsync(tablo, v, env, ornek ?? (string.IsNullOrWhiteSpace(tablo) ? 3 : 5), ct); }
    catch (Exception ex) when (ex is not OperationCanceledException) { metin = "Döküm alınamadı: " + ex.Message; }
    if (indir == true)
        return Results.File(Encoding.UTF8.GetPreamble().Concat(Encoding.UTF8.GetBytes(metin)).ToArray(), "text/plain; charset=utf-8",
            $"ucmdb_{(string.IsNullOrWhiteSpace(tablo) ? "zincir" + (v != null ? "_" + v : "") : tablo.ToLowerInvariant())}_{DateTime.Now:yyyyMMdd_HHmm}.txt");
    return Results.Text(metin, "text/plain; charset=utf-8");
});
// İnternetten erişilen servisler (wwwroot/diserisim.html): DisErisimServisi'nin (Windows servisi) yazdığı DF_DIS_ERISIM* tablolarını okur
// IP BİLGİ API'Sİ: IP → VIP mi; VIP ise adı + havuz sunucuları; her sunucunun portları, uygulamaları, varlık muhafızı / sahibi, segment, domain, dışa açık mı, dış IP'ler
app.MapGet("/api/ipbilgi", async (string? ip, int? disIp, DisErisimService d, CancellationToken ct) =>
{
    if (!System.Net.IPAddress.TryParse(ip?.Trim(), out var a) || a.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
        return Results.BadRequest(new { error = "Geçerli bir IPv4 adresi verin: /api/ipbilgi?ip=10.1.2.3" });
    try { return Results.Ok(await d.IpBilgiAsync(a.ToString(), disIp ?? 100, ct)); }
    catch (InvalidOperationException ex) { return Results.BadRequest(new { error = ex.Message }); }
    catch (Microsoft.Data.SqlClient.SqlException ex) { return Results.BadRequest(new { error = "Veritabanı: " + ex.Message }); }
});
// Dış IP'lerin netname / kurum / ülke bilgisi (yalnız DF_IP_KURUM önbelleğinden; arka plan işi doldurur): ?ip=a,b,c
// Paneldeki "Netname getir" düğmesi: verilen dış IP'leri RDAP'a sorar (bilinmeyen bloklar), DF_IP_KURUM'a yazar
// RDAP / proxy tanısı (düz metin): DeltaFlow'un kendi hesabıyla bağlantı denemeleri
// Güvenlik ilanları bağlantı tanısı (düz metin)
app.MapGet("/api/guvenlik/tani", async (string? url, IConfiguration cfg, CancellationToken ct) => Results.Text(await GuvenlikService.TaniAsync(cfg, url, ct), "text/plain; charset=utf-8"));
app.MapGet("/api/ipkurum/tani", async (IpKurumService k, CancellationToken ct) => Results.Text(await k.TaniAsync(ct), "text/plain; charset=utf-8"));
app.MapPost("/api/ipkurum/sor", async (IpKurumIstek r, IpKurumService k, CancellationToken ct) =>
{
    try { var bilgi = await k.SorgulaAsync(r.Ipler ?? [], ct); return Results.Ok(new { durum = k.Durum, bilgi }); }   // durum sorgudan SONRA okunur (önceki isteğin durumu değil)
    catch (InvalidOperationException ex) { return Results.BadRequest(new { error = ex.Message }); }
    catch (Microsoft.Data.SqlClient.SqlException ex) { return Results.BadRequest(new { error = "Veritabanı: " + ex.Message }); }
});
app.MapGet("/api/ipkurum", async (string? ip, IpKurumService k, CancellationToken ct) =>
{
    try { var bilgi = await k.BulAsync((ip ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries), ct); return Results.Ok(new { durum = k.Durum, asnHata = k.AsnHata, bilgi }); }
    catch (InvalidOperationException ex) { return Results.Ok(new { durum = ex.Message, bilgi = new Dictionary<string, object?>() }); }
    catch (Microsoft.Data.SqlClient.SqlException ex) { return Results.BadRequest(new { error = "Veritabanı: " + ex.Message }); }
});
app.MapGet("/api/diserisim", async (int? seri, DisErisimService d, CancellationToken ct) =>
{
    try { return Results.Ok(await d.ListeAsync(Math.Clamp(seri ?? 14, 1, 60), ct)); }
    catch (InvalidOperationException ex) { return Results.BadRequest(new { error = ex.Message }); }
    catch (Microsoft.Data.SqlClient.SqlException ex) { return Results.BadRequest(new { error = "Veritabanı: " + ex.Message }); }
});
app.MapGet("/api/diserisim/servis", async (string ip, int port, DateTime? gun, DisErisimService d, CancellationToken ct) =>
{
    try { return Results.Ok(await d.ServisAsync(ip, port, gun, ct)); }
    catch (InvalidOperationException ex) { return Results.BadRequest(new { error = ex.Message }); }
    catch (Microsoft.Data.SqlClient.SqlException ex) { return Results.BadRequest(new { error = "Veritabanı: " + ex.Message }); }
});
app.MapGet("/api/diserisim/disip", async (string q, DisErisimService d, CancellationToken ct) =>
{
    try { return Results.Ok(await d.DisIpAsync(q, ct)); }
    catch (InvalidOperationException ex) { return Results.BadRequest(new { error = ex.Message }); }
    catch (Microsoft.Data.SqlClient.SqlException ex) { return Results.BadRequest(new { error = "Veritabanı: " + ex.Message }); }
});
// AI yorumu (DisErisimAi.cs): mevcut Ai:Url bağlantısı; exe'leri toplu yorumla (arka plan) + tek servis değerlendirmesi
app.MapGet("/api/diserisim/ai", (DisErisimService d) => Results.Ok(d.AiDurum()));
app.MapPost("/api/diserisim/ai/exe", (bool? hepsi, DisErisimService d) =>
{
    try { return Results.Ok(d.ExeYorumBaslat(hepsi == true)); }
    catch (InvalidOperationException ex) { return Results.BadRequest(new { error = ex.Message }); }
});
app.MapPost("/api/diserisim/ai/servis", async (string ip, int port, bool? yeniden, DisErisimService d, CancellationToken ct) =>
{
    try { return Results.Ok(await d.ServisYorumAsync(ip, port, yeniden == true, ct)); }
    catch (InvalidOperationException ex) { return Results.BadRequest(new { error = ex.Message }); }
    catch (HttpRequestException ex) { return Results.BadRequest(new { error = ex.Message }); }
    catch (TaskCanceledException) when (!ct.IsCancellationRequested) { return Results.BadRequest(new { error = "AI servisi zaman aşımına uğradı (Ai:TimeoutMinutes)." }); }
    catch (Microsoft.Data.SqlClient.SqlException ex) { return Results.BadRequest(new { error = "Veritabanı: " + ex.Message }); }
});
app.MapPost("/api/diserisim/ai/sohbet", async (DeSohbetIstek req, DisErisimService d, CancellationToken ct) =>
{
    try { return Results.Ok(await d.SohbetAsync(req, ct)); }
    catch (InvalidOperationException ex) { return Results.BadRequest(new { error = ex.Message }); }
    catch (HttpRequestException ex) { return Results.BadRequest(new { error = ex.Message }); }
    catch (TaskCanceledException) when (!ct.IsCancellationRequested) { return Results.BadRequest(new { error = "AI servisi zaman aşımına uğradı (Ai:TimeoutMinutes)." }); }
    catch (Microsoft.Data.SqlClient.SqlException ex) { return Results.BadRequest(new { error = "Veritabanı: " + ex.Message }); }
});
// AI risk taraması (DisErisimRisk.cs) + inceleme (DisErisimInceleme.cs; sql/dis_erisim_inceleme.sql)
app.MapGet("/api/diserisim/ai/risk", async (DisErisimService d, CancellationToken ct) => Results.Ok(await d.RiskDurumAsync(ct)));
app.MapPost("/api/diserisim/ai/risk/baslat", (bool? hepsi, string? kaynak, HttpContext ctx, DisErisimService d) =>
{
    try { return Results.Ok(new { basladi = d.RiskBaslat(hepsi == true, $"{(kaynak == "servis" ? "DisErisimServisi" : "elle")} · {ctx.User?.Identity?.Name ?? "?"}") }); }
    catch (InvalidOperationException ex) { return Results.BadRequest(new { error = ex.Message }); }
});
app.MapGet("/api/diserisim/sm", async (string ip, int port, DisErisimService d, CancellationToken ct) => Results.Ok(await d.SmGosterAsync(ip, port, ct)));
app.MapGet("/api/diserisim/onay", async (DisErisimService d, CancellationToken ct) =>
{
    try { return Results.Ok(new { satirlar = await d.OnaylarAsync(ct) }); }
    catch (InvalidOperationException ex) { return Results.BadRequest(new { error = ex.Message }); }
    catch (Microsoft.Data.SqlClient.SqlException ex) { return Results.BadRequest(new { error = "Veritabanı: " + ex.Message }); }
});
app.MapPost("/api/diserisim/onay", async (DeOnayIstek req, HttpContext ctx, IConfiguration cfg, DisErisimService d, CancellationToken ct) =>
{
    if (!Yetki.Var(cfg, ctx, Yetki.DisErisimKarar)) return Yetki.Red(ctx, "Dış erişim karar (sorun yok / dışlama / inceleme)");
    try { return Results.Ok(new { id = await d.OnayEkleAsync(req, ctx.User?.Identity?.Name ?? "?", ct) }); }
    catch (InvalidOperationException ex) { return Results.BadRequest(new { error = ex.Message }); }
    catch (Microsoft.Data.SqlClient.SqlException ex) { return Results.BadRequest(new { error = "Veritabanı: " + ex.Message }); }
});
app.MapPost("/api/diserisim/onay/{id:int}/kaldir", async (int id, HttpContext ctx, IConfiguration cfg, DisErisimService d, CancellationToken ct) =>
{
    if (!Yetki.Var(cfg, ctx, Yetki.DisErisimKarar)) return Yetki.Red(ctx, "Dış erişim karar (sorun yok / dışlama / inceleme)");
    try { await d.OnayKaldirAsync(id, ctx.User?.Identity?.Name ?? "?", ct); return Results.Ok(new { ok = true }); }
    catch (InvalidOperationException ex) { return Results.BadRequest(new { error = ex.Message }); }
    catch (Microsoft.Data.SqlClient.SqlException ex) { return Results.BadRequest(new { error = "Veritabanı: " + ex.Message }); }
});
// Dışlamalar (wwwroot/disdislama.html) + işlem geçmişi (kim ne yaptı)
app.MapGet("/api/diserisim/dislama", async (DisErisimService d, CancellationToken ct) =>
{
    var kurallar = DisErisimService.KanitKurallari.Select(k => new { ad = k.Ad, metin = k.Metin });
    try { return Results.Ok(new { satirlar = await d.DislamalarAsync(ct), kurallar }); }
    catch (Exception ex) when (ex is InvalidOperationException or Microsoft.Data.SqlClient.SqlException) { return Results.Ok(new { satirlar = Array.Empty<object>(), kurallar, hata = ex.Message }); }
});
app.MapPost("/api/diserisim/dislama", async (DeDislamaIstek req, HttpContext ctx, IConfiguration cfg, DisErisimService d, CancellationToken ct) =>
{
    if (!Yetki.Var(cfg, ctx, Yetki.DisErisimKarar)) return Yetki.Red(ctx, "Dış erişim karar (sorun yok / dışlama / inceleme)");
    try { return Results.Ok(new { id = await d.DislamaEkleAsync(req, ctx.User?.Identity?.Name ?? "?", ct) }); }
    catch (InvalidOperationException ex) { return Results.BadRequest(new { error = ex.Message }); }
    catch (Microsoft.Data.SqlClient.SqlException ex) { return Results.BadRequest(new { error = "Veritabanı: " + ex.Message }); }
});
app.MapPost("/api/diserisim/dislama/{id:int}/kaldir", async (int id, HttpContext ctx, IConfiguration cfg, DisErisimService d, CancellationToken ct) =>
{
    if (!Yetki.Var(cfg, ctx, Yetki.DisErisimKarar)) return Yetki.Red(ctx, "Dış erişim karar (sorun yok / dışlama / inceleme)");
    try { await d.DislamaKaldirAsync(id, ctx.User?.Identity?.Name ?? "?", ct); return Results.Ok(new { ok = true }); }
    catch (InvalidOperationException ex) { return Results.BadRequest(new { error = ex.Message }); }
    catch (Microsoft.Data.SqlClient.SqlException ex) { return Results.BadRequest(new { error = "Veritabanı: " + ex.Message }); }
});
app.MapGet("/api/diserisim/islemler", async (string? hedef, string? segment, int? gun, int? max, DisErisimService d, CancellationToken ct) =>
{
    try { return Results.Ok(new { satirlar = await d.IslemlerAsync(hedef, segment, gun ?? 90, max ?? 1000, ct) }); }
    catch (Exception ex) when (ex is InvalidOperationException or Microsoft.Data.SqlClient.SqlException) { return Results.Ok(new { satirlar = Array.Empty<object>(), hata = ex.Message }); }
});
app.MapGet("/api/diserisim/inceleme", async (DisErisimService d, CancellationToken ct) =>
{
    try { return Results.Ok(new { satirlar = await d.IncelemelerAsync(ct), durumlar = DisErisimService.IncelemeDurumlari }); }
    catch (InvalidOperationException ex) { return Results.BadRequest(new { error = ex.Message }); }
    catch (Microsoft.Data.SqlClient.SqlException ex) { return Results.BadRequest(new { error = "Veritabanı: " + ex.Message }); }
});
app.MapGet("/api/diserisim/inceleme/{id:int}", async (int id, DisErisimService d, CancellationToken ct) =>
{
    try { return Results.Ok(await d.IncelemeAsync(id, ct)); }
    catch (InvalidOperationException ex) { return Results.BadRequest(new { error = ex.Message }); }
    catch (Microsoft.Data.SqlClient.SqlException ex) { return Results.BadRequest(new { error = "Veritabanı: " + ex.Message }); }
});
app.MapPost("/api/diserisim/inceleme", async (DeTasiIstek req, HttpContext ctx, IConfiguration cfg, DisErisimService d, CancellationToken ct) =>
{
    if (!Yetki.Var(cfg, ctx, Yetki.DisErisimKarar)) return Yetki.Red(ctx, "Dış erişim karar (sorun yok / dışlama / inceleme)");
    try { return Results.Ok(new { id = await d.TasiAsync(req, ctx.User?.Identity?.Name ?? "?", ct) }); }
    catch (InvalidOperationException ex) { return Results.BadRequest(new { error = ex.Message }); }
    catch (Microsoft.Data.SqlClient.SqlException ex) { return Results.BadRequest(new { error = "Veritabanı: " + ex.Message }); }
});
app.MapPost("/api/diserisim/inceleme/{id:int}/olay", async (int id, DeOlayIstek req, HttpContext ctx, IConfiguration cfg, DisErisimService d, CancellationToken ct) =>
{
    // yalnız AI görüşmesinin kaydı karar sayılmaz (inceleme sayfasını görebilen kaydeder); not / durum karar yetkisi ister
    bool yalnizGorusme = string.IsNullOrWhiteSpace(req.Not) && string.IsNullOrWhiteSpace(req.Durum);
    if (!yalnizGorusme && !Yetki.Var(cfg, ctx, Yetki.DisErisimKarar)) return Yetki.Red(ctx, "Dış erişim karar (sorun yok / dışlama / inceleme)");
    try { await d.OlayEkleAsync(id, req, ctx.User?.Identity?.Name ?? "?", ct); return Results.Ok(new { ok = true }); }
    catch (InvalidOperationException ex) { return Results.BadRequest(new { error = ex.Message }); }
    catch (Microsoft.Data.SqlClient.SqlException ex) { return Results.BadRequest(new { error = "Veritabanı: " + ex.Message }); }
});
// Griddeki süzülmüş liste (sayfa IP:PORT'ları sırayla gönderir); sayfa adı kart adı ya da "Süzülmüş liste"
app.MapPost("/api/diserisim/excel", async (DeExcelIstek r, HttpContext ctx, IConfiguration cfg, DisErisimService d, CancellationToken ct) =>
{
    if (!Yetki.Var(cfg, ctx, Yetki.Disari)) return Yetki.Red(ctx, "Dışa aktarma");
    if (r.Anahtarlar is not { Count: > 0 }) return Results.BadRequest(new { error = "Listede satır yok." });
    try
    {
        var dosya = await d.ExcelAsync(ct, r);
        await d.IslemYazAsync(ctx.User?.Identity?.Name ?? "?", "excel", "tum", $"Excel indirildi ({r.Ad ?? "süzülmüş"} · {r.Anahtarlar.Count} satır)", ct);
        return Results.File(dosya, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", $"internetten_erisilen_{DateTime.Now:yyyyMMdd_HHmm}.xlsx");
    }
    catch (InvalidOperationException ex) { return Results.BadRequest(new { error = ex.Message }); }
    catch (Microsoft.Data.SqlClient.SqlException ex) { return Results.BadRequest(new { error = "Veritabanı: " + ex.Message }); }
});
app.MapGet("/api/diserisim/excel", async (HttpContext ctx, IConfiguration cfg, DisErisimService d, CancellationToken ct) =>
{
    if (!Yetki.Var(cfg, ctx, Yetki.Disari)) return Yetki.Red(ctx, "Dışa aktarma");
    try
    {
        var dosya = await d.ExcelAsync(ct);
        await d.IslemYazAsync(ctx.User?.Identity?.Name ?? "?", "excel", "tum", "Excel indirildi", ct);
        return Results.File(dosya, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", $"internetten_erisilen_{DateTime.Now:yyyyMMdd_HHmm}.xlsx");
    }
    catch (InvalidOperationException ex) { return Results.BadRequest(new { error = ex.Message }); }
    catch (Microsoft.Data.SqlClient.SqlException ex) { return Results.BadRequest(new { error = "Veritabanı: " + ex.Message }); }
});
// Kripto envanteri (wwwroot/kripto.html, Kripto.cs): Nessus sonuçlarından sertifika / anahtar / şifre / SSH envanteri — arka plan işi, sonuç DF_KRIPTO_ENVANTER
app.MapPost("/api/kripto/tara", (KriptoIstek req, HttpContext ctx, KriptoService k) =>
{
    try { var j = k.Baslat(req, ctx.User?.Identity?.Name ?? "?"); return Results.Ok(new { id = j.Id }); }
    catch (InvalidOperationException ex) { return Results.BadRequest(new { error = ex.Message }); }
});
app.MapPost("/api/kripto/durdur", (KriptoService k) => { k.Durdur(); return Results.Ok(); });
app.MapGet("/api/kripto/durum", (KriptoService k) => k.Is is not { } j ? Results.Ok(new { calisiyor = false }) : Results.Ok(new
{
    calisiyor = j.Durum == "calisiyor", j.Id, j.Durum, j.Asama, j.Okunan, j.Toplam, j.Kapsam, j.Kullanici, j.Baslangic, j.Bitis, j.Hata, j.Kesik,
    uyarilar = j.Uyarilar.ToList(), j.KayitId, satir = j.Satirlar?.Count
}));
app.MapGet("/api/kripto/sonuc", async (int? kayit, KriptoService k, CancellationToken ct) =>
{
    try
    {
        var r = await k.SonucAsync(kayit, ct);
        return r is not { } x ? Results.Ok(new { yok = true }) : Results.Ok(new { kayit = x.Kayit, uyarilar = x.Uyarilar, satirlar = x.Satirlar });
    }
    catch (Exception ex) when (ex is InvalidOperationException or Microsoft.Data.SqlClient.SqlException) { return Results.BadRequest(new { error = ex.Message }); }
});
app.MapGet("/api/kripto/kayitlar", async (KriptoService k, CancellationToken ct) =>
{
    try { return Results.Ok(new { kayitlar = await k.KayitlarAsync(ct) }); }
    catch (Exception ex) when (ex is InvalidOperationException or Microsoft.Data.SqlClient.SqlException) { return Results.Ok(new { kayitlar = Array.Empty<object>(), hata = ex.Message }); }
});
app.MapGet("/api/kripto/segmentler", async (SegmentTaramaService seg, IConfiguration cfg, CancellationToken ct) =>
{
    try { return Results.Ok(new { segmentler = (await seg.ListeAsync(ct)).Select(x => new { ad = x.Ad, cidrler = x.Cidrler, sunucu = x.ErtSunucu }), dmzAsset = cfg["Zafiyet:DmzAsset"] }); }
    catch (Exception ex) when (ex is not OperationCanceledException) { return Results.Ok(new { segmentler = Array.Empty<object>(), dmzAsset = cfg["Zafiyet:DmzAsset"], hata = ex.Message }); }
});
// WAF raporu (Waf.cs, wwwroot/waf.html): WAF VIP'leri (Waf:Tablo) → havuz → üye sunucular (F5 sağlık logu + Entropi karşılaştırması)
app.MapGet("/api/waf", async (WafService w, CancellationToken ct) =>
{
    try { return Results.Ok(await w.RaporAsync(ct)); }
    catch (Exception ex) when (ex is InvalidOperationException or Microsoft.Data.SqlClient.SqlException) { return Results.BadRequest(new { error = ex.Message }); }
});
// Update (güncelleme) raporu: KB ↔ CVE tablosu + Splunk Windows Update kurulum olayları + envanter / dışa açıklık
static List<string> UpdCve(string? cve) => (cve ?? "").Split(new[] { ',', ';', ' ', '\n' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();
app.MapGet("/api/update", async (string? cve, int? gun, bool? yenile, bool? canli, UpdateService u, CancellationToken ct) =>
{
    try { return Results.Ok(await u.RaporAsync(UpdCve(cve), gun, yenile == true, ct, canli == true)); }
    catch (Exception ex) when (ex is InvalidOperationException or Microsoft.Data.SqlClient.SqlException) { return Results.BadRequest(new { error = ex.Message }); }
});
app.MapGet("/api/update/cveler", async (string? q, bool? hepsi, UpdateService u, CancellationToken ct) =>
{
    try { var (l, gizli) = await u.CvelerAsync(q, ct, hepsi == true); return Results.Ok(new { varsayilan = u.VarsayilanCve, tablo = u.KbTablo, cveler = l, gizlenen = gizli }); }
    catch (Exception ex) when (ex is InvalidOperationException or Microsoft.Data.SqlClient.SqlException) { return Results.BadRequest(new { error = ex.Message, varsayilan = u.VarsayilanCve, tablo = u.KbTablo }); }
});
app.MapGet("/api/update/excel", async (string? cve, int? gun, bool? canli, HttpContext ctx, IConfiguration cfg, UpdateService u, CancellationToken ct) =>
{
    if (!Yetki.Var(cfg, ctx, Yetki.Disari)) return Yetki.Red(ctx, "Dışa aktarma");
    try { return Results.File(UpdateService.Excel(await u.RaporAsync(UpdCve(cve), gun, false, ct, canli == true)), "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", $"update_raporu_{DateTime.Now:yyyyMMdd_HHmm}.xlsx"); }
    catch (Exception ex) when (ex is InvalidOperationException or Microsoft.Data.SqlClient.SqlException) { return Results.BadRequest(new { error = ex.Message }); }
});
// Sürüm kontrol (Surum.cs, wwwroot/surum.html): Java / PHP / Node.js / nginx / .NET … sürümleri sunucu sunucu — Splunk kurulu programlar + Nessus tespit plugin'leri;
// yetki /api/surumkontrol → Update | Zafiyet (Yetki.SayfaYetkisi)
app.MapGet("/api/surumkontrol", (bool? yenile, SurumService s) => Results.Ok(s.Durum(yenile == true)));
app.MapGet("/api/surumkontrol/tani", async (string urun, SurumService s, CancellationToken ct) => Results.Text(await s.TaniAsync(urun, ct), "text/plain; charset=utf-8"));
app.MapGet("/api/surumkontrol/excel", (HttpContext ctx, IConfiguration cfg, SurumService s) =>
{
    if (!Yetki.Var(cfg, ctx, Yetki.Disari)) return Yetki.Red(ctx, "Dışa aktarma");
    return s.SonRapor is { } r ? Results.File(SurumService.Excel(r), "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", $"surum_kontrol_{DateTime.Now:yyyyMMdd_HHmm}.xlsx")
        : Results.BadRequest(new { error = "Önce sayfada Getir ile sonucu alın." });
});
// Güvenlik ilanları (Guvenlik.cs): RSS / duyuru toplama + AI ön eleme; yetki /api/guvenlik → Zafiyet (Yetki.SayfaYetkisi)
app.MapGet("/api/guvenlik/durum", async (GuvenlikService g, CancellationToken ct) => Results.Ok(await g.DurumAsync(ct)));
app.MapGet("/api/guvenlik/ilanlar", async (int? gun, string? seviye, string? kaynak, string? ara, int? max, GuvenlikService g, GuvenlikTaramaService t, CancellationToken ct) =>
    Results.Ok(await g.ListeAsync(gun, seviye, kaynak, ara, max ?? 1500, ct, await t.OzetAsync(ct))));
app.MapGet("/api/guvenlik/urunler", (GuvenlikService g) => Results.Ok(new { filtre = g.UrunFiltresi, urunler = g.IzlenenUrunler() }));
// 2. aşama: envanter taraması (GuvenlikTarama.cs) — kritik / yüksek ilanların aramaları Sürüm kontrol / Nessus / UCMDB / Carbon Black / firewall'da
app.MapPost("/api/guvenlik/tara", (GvTaraIstek? ist, HttpContext ctx, GuvenlikTaramaService t) =>
    Results.Ok(t.Baslat(ist?.Anahtarlar, ist?.Yeniden == true, ctx.User.Identity?.Name)));
app.MapGet("/api/guvenlik/waf/tani", async (string q, GuvenlikTaramaService t, CancellationToken ct) => Results.Text(await t.WafTaniAsync(q, ct), "text/plain; charset=utf-8"));
app.MapGet("/api/guvenlik/tara/durum", async (GuvenlikTaramaService t, CancellationToken ct) => Results.Ok(await t.DurumAsync(ct)));
app.MapGet("/api/guvenlik/olay/{anahtar}", async (string anahtar, GuvenlikTaramaService t, CancellationToken ct) =>
    await t.OlayAsync(anahtar, ct) is { } o ? Results.Ok(o) : Results.NotFound(new { error = "Bu ilan henüz envanterde taranmadı." }));
// alarmlar: bant (son Guvenlik:AlarmBantSaat=24 saat, açık) + geçmiş (eski açık / kapatılan / çözülen); kapatma ve yeniden açma kim / ne zaman / neden ile kaydedilir
app.MapGet("/api/guvenlik/alarmlar", async (int? gun, GuvenlikTaramaService t, CancellationToken ct) =>
    Results.Ok(new { alarmlar = await t.AlarmlarAsync(gun ?? 90, ct), turler = GuvenlikTaramaService.KapatmaTurleri }));
app.MapPost("/api/guvenlik/olay/{anahtar}/kapat", async (string anahtar, GvKapatIstek? ist, HttpContext ctx, GuvenlikTaramaService t, CancellationToken ct) =>
    await t.KapatAsync(anahtar, true, ist?.Tur, ist?.Not, ctx.User.Identity?.Name, ct) is var (o, h) && o != null ? Results.Ok(o) : Results.BadRequest(new { error = h }));
app.MapPost("/api/guvenlik/olay/{anahtar}/ac", async (string anahtar, GvKapatIstek? ist, HttpContext ctx, GuvenlikTaramaService t, CancellationToken ct) =>
    await t.KapatAsync(anahtar, false, null, ist?.Not, ctx.User.Identity?.Name, ct) is var (o, h) && o != null ? Results.Ok(o) : Results.BadRequest(new { error = h }));
app.MapGet("/api/guvenlik/olay/{anahtar}/excel", async (string anahtar, HttpContext ctx, IConfiguration cfg, GuvenlikTaramaService t, CancellationToken ct) =>
{
    if (!Yetki.Var(cfg, ctx, Yetki.Disari)) return Yetki.Red(ctx, "Dışa aktarma");
    return await t.OlayAsync(anahtar, ct) is { } o
        ? Results.File(GuvenlikTaramaService.Excel(o), "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", $"guvenlik_olay_{DateTime.Now:yyyyMMdd_HHmm}.xlsx")
        : Results.NotFound(new { error = "Bu ilan henüz envanterde taranmadı." });
});
// USOM zararlı adres listesi (GuvenlikUsom.cs): bugünden itibaren toplanır, Carbon Black / firewall / dış erişimde aranır, adres başına olay + alarm
app.MapGet("/api/guvenlik/usom", async (GuvenlikTaramaService t, CancellationToken ct) => Results.Ok(await t.UsomDurumAsync(ct)));
app.MapPost("/api/guvenlik/usom/calistir", (UsomIstek? ist, HttpContext ctx, GuvenlikTaramaService t) =>
    t.UsomBaslat(ist?.Topla ?? true, ist?.Tara ?? true, ctx.User.Identity?.Name) ? Results.Ok(new { basladi = true }) : Results.Conflict(new { error = "USOM işi zaten çalışıyor." }));
app.MapGet("/api/guvenlik/test", async (GuvenlikService g, CancellationToken ct) => Results.Ok(await g.TestAsync(ct)));
app.MapPost("/api/guvenlik/topla", async (GvToplaIstek? ist, GuvenlikService g, CancellationToken ct) =>
    Results.Ok(await g.BaslatAsync(ist ?? new GvToplaIstek(true, false, null), ct)));
// DMZ sayfası (Dmz.cs): firewall zonuna göre tek DMZ tanımı + Nessus / ad kuralı karşılaştırması; yetki /api/dmz → Dmz
app.MapGet("/api/dmz", async (DmzService d, CancellationToken ct) =>
{
    try { return Results.Ok(await d.RaporAsync(ct)); }
    catch (Exception ex) when (ex is InvalidOperationException or Microsoft.Data.SqlClient.SqlException) { return Results.BadRequest(new { error = ex.Message }); }
});
app.MapGet("/api/dmz/segment", async (string ad, DmzService d, CancellationToken ct) => Results.Ok(await d.SegmentIpAsync(ad, ct)));
app.MapGet("/api/dmz/durum", (DmzService d) => Results.Ok(d.Is));
app.MapPost("/api/dmz/tara", (HttpContext ctx, IConfiguration cfg, DmzService d) =>
    !Yetki.Var(cfg, ctx, Yetki.Topoloji) ? Yetki.Red(ctx, "Firewall taraması") : Results.Ok(d.Baslat(ctx.User.Identity?.Name)));
app.MapPost("/api/dmz/zon", async (DmzZonKarar k, HttpContext ctx, IConfiguration cfg, DmzService d, CancellationToken ct) =>
{
    if (!Yetki.Var(cfg, ctx, Yetki.Yazma)) return Yetki.Red(ctx, "Zon kararı");
    try { await d.KararYazAsync(k, ctx.User.Identity?.Name, ct); return Results.Ok(new { ok = true }); }
    catch (InvalidOperationException ex) { return Results.BadRequest(new { error = ex.Message }); }
});
app.MapGet("/api/dmz/excel", async (HttpContext ctx, IConfiguration cfg, DmzService d, CancellationToken ct) =>
{
    if (!Yetki.Var(cfg, ctx, Yetki.Disari)) return Yetki.Red(ctx, "Dışa aktarma");
    return Results.File(DmzService.Excel(await d.RaporAsync(ct)), "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", $"dmz_{DateTime.Now:yyyyMMdd_HHmm}.xlsx");
});
// Yama kontrol · UCMDB tanısı (UcmdbYama.cs): UCMDB kurulu güncellemeleri topluyor mu (düz metin, yalnız okur); yetki /api/update → Update | Zafiyet
app.MapGet("/api/update/ucmdbtani", async (int? ornek, bool? indir, UcmdbService u, CancellationToken ct) =>
{
    string metin;
    try { metin = await u.YamaTaniAsync(ornek ?? 3, ct); }
    catch (Exception ex) when (ex is not OperationCanceledException) { metin = "UCMDB tanısı alınamadı: " + ex.Message; }
    return indir == true
        ? Results.File(Encoding.UTF8.GetPreamble().Concat(Encoding.UTF8.GetBytes(metin)).ToArray(), "text/plain; charset=utf-8", $"ucmdb_yama_tani_{DateTime.Now:yyyyMMdd_HHmm}.txt")
        : Results.Text(metin, "text/plain; charset=utf-8");
});
// Yama kontrol (Yama.cs): aylık Windows / .NET güncellemelerini alan / almayan sunucular (saatlik tablodan)
app.MapGet("/api/yama", async (string? ay, bool? yenile, UpdateService u, CancellationToken ct) =>
{
    try { return Results.Ok(await u.YamaAsync(ay, yenile == true, ct)); }
    catch (Exception ex) when (ex is InvalidOperationException or Microsoft.Data.SqlClient.SqlException) { return Results.BadRequest(new { error = ex.Message }); }
});
// Yama kontrol · Nessus tanısı (düz metin): aylık Microsoft plugin adlarının biçimi, seçili ayın plugin'leri, kimlikli tarama sayısı; ip verilirse o IP'nin bulguları
app.MapGet("/api/yama/nessustani", async (string? ay, string? ip, bool? indir, UpdateService u, CancellationToken ct) =>
{
    string metin;
    try { metin = await u.YamaNessusTaniAsync(ay, ip, ct); }
    catch (Exception ex) when (ex is not OperationCanceledException) { metin = "Nessus tanısı alınamadı: " + ex.Message; }
    return indir == true ? Results.File(System.Text.Encoding.UTF8.GetBytes(metin), "text/plain; charset=utf-8", $"yama_nessus_tani_{DateTime.Now:yyyyMMdd_HHmm}.txt")
        : Results.Text(metin, "text/plain; charset=utf-8");
});
app.MapGet("/api/yama/excel", async (string? ay, HttpContext ctx, IConfiguration cfg, UpdateService u, CancellationToken ct) =>
{
    if (!Yetki.Var(cfg, ctx, Yetki.Disari)) return Yetki.Red(ctx, "Dışa aktarma");
    try { return Results.File(UpdateService.YamaExcel(await u.YamaAsync(ay, false, ct)), "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", $"yama_kontrol_{DateTime.Now:yyyyMMdd_HHmm}.xlsx"); }
    catch (Exception ex) when (ex is InvalidOperationException or Microsoft.Data.SqlClient.SqlException) { return Results.BadRequest(new { error = ex.Message }); }
});
app.MapPost("/api/waf/f5", (WafF5Istek? r, WafService w) => Results.Ok(new { basladi = w.F5Baslat(r?.Bastan == true) }));
app.MapGet("/api/waf/excel", async (HttpContext ctx, IConfiguration cfg, WafService w, CancellationToken ct) =>
{
    if (!Yetki.Var(cfg, ctx, Yetki.Disari)) return Yetki.Red(ctx, "Dışa aktarma");
    try
    {
        var r = await w.RaporAsync(ct);
        // WAF'sız süzgeci ekrandan gelir (httpdisi, port, domain); verilmeyen değer varsayılanda kalır
        var q = ctx.Request.Query; var v = r.WafsizVarsayilan;
        if (q.ContainsKey("httpdisi") || q.ContainsKey("port") || q.ContainsKey("domain"))
        {
            var s = new WafsizSuzgec(q.ContainsKey("httpdisi") ? q["httpdisi"] == "1" : v.HttpDisi,
                q.ContainsKey("port") ? WafsizSuzgec.Bol(q["port"]) : v.Portlar, q.ContainsKey("domain") ? WafsizSuzgec.Bol(q["domain"]) : v.Domainler);
            r = r with { Wafsiz = r.Wafsiz.Select(x => x with { Haric = s.Neden(x) }).OrderBy(x => x.Haric == null ? 0 : 1).ThenBy(x => x.Web ? 0 : 1).ThenByDescending(x => x.SonDisIp ?? 0).ThenBy(x => x.Ip).ToList(), WafsizVarsayilan = s };
        }
        return Results.File(WafService.Excel(r), "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", $"waf_raporu_{DateTime.Now:yyyyMMdd_HHmm}.xlsx");
    }
    catch (Exception ex) when (ex is InvalidOperationException or Microsoft.Data.SqlClient.SqlException) { return Results.BadRequest(new { error = ex.Message }); }
});
app.MapGet("/api/kripto/excel", async (int? kayit, HttpContext ctx, IConfiguration cfg, KriptoService k, CancellationToken ct) =>
{
    if (!Yetki.Var(cfg, ctx, Yetki.Disari)) return Yetki.Red(ctx, "Dışa aktarma");
    try
    {
        if (await k.SonucAsync(kayit, ct) is not { } x) return Results.NotFound(new { error = "Kayıtlı kripto envanteri yok." });
        return Results.File(KriptoService.Excel(x.Kayit, x.Uyarilar, x.Satirlar), "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", $"kripto_envanteri_{DateTime.Now:yyyyMMdd_HHmm}.xlsx");
    }
    catch (Exception ex) when (ex is InvalidOperationException or Microsoft.Data.SqlClient.SqlException) { return Results.BadRequest(new { error = ex.Message }); }
});
// Ekranda süzülen satırlarla Excel (kullanıcı: "Excel filtrelediğim şekli ile gitmiyor"): anahtar = ip|port|protokol, ekrandaki sırayla; suzgec = süzgeç açıklaması
app.MapPost("/api/kripto/excel", async (KriptoExcelIstek r, HttpContext ctx, IConfiguration cfg, KriptoService k, CancellationToken ct) =>
{
    if (!Yetki.Var(cfg, ctx, Yetki.Disari)) return Yetki.Red(ctx, "Dışa aktarma");
    try
    {
        if (await k.SonucAsync(r.Kayit, ct) is not { } x) return Results.NotFound(new { error = "Kayıtlı kripto envanteri yok." });
        var satirlar = x.Satirlar;
        if (r.Anahtarlar is { } an)
        {
            var d = new Dictionary<string, KriptoSatir>(StringComparer.Ordinal);
            foreach (var s in x.Satirlar) d.TryAdd($"{s.Ip}|{s.Port}|{s.Protokol}", s);
            satirlar = an.Select(a => d.GetValueOrDefault(a)).OfType<KriptoSatir>().ToList();
        }
        return Results.File(KriptoService.Excel(x.Kayit, x.Uyarilar, satirlar, r.Suzgec, x.Satirlar.Count), "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            $"kripto_envanteri_{DateTime.Now:yyyyMMdd_HHmm}{(r.Anahtarlar != null ? "_suzulmus" : "")}.xlsx");
    }
    catch (Exception ex) when (ex is InvalidOperationException or Microsoft.Data.SqlClient.SqlException) { return Results.BadRequest(new { error = ex.Message }); }
});
// web.config taraması sayfası (wwwroot/webconfig.html): kapsam (IP / segment / Nessus DMZ / tüm ağ) → arka plan işi; listeler artımlı (?db=&du=&de=&da=)
app.MapGet("/api/ucmdb/segmentler", async (SegmentTaramaService seg, IConfiguration cfg, CancellationToken ct) =>
{
    try { return Results.Ok(new { segmentler = (await seg.ListeAsync(ct)).Select(x => new { ad = x.Ad, cidrler = x.Cidrler, sunucu = x.ErtSunucu }), dmzAsset = cfg["Zafiyet:DmzAsset"] }); }
    catch (Exception ex) when (ex is not OperationCanceledException) { return Results.Ok(new { segmentler = Array.Empty<object>(), dmzAsset = cfg["Zafiyet:DmzAsset"], hata = ex.Message }); }
});
app.MapPost("/api/ucmdb/tara", async (WcTaramaIstek req, HttpContext ctx, UcmdbService u, EnvanterService envanter, NessusService nessus, DisErisimService dis, CancellationToken ct) =>
{
    try { var j = await u.WcBaslatAsync(req, ctx.User?.Identity?.Name ?? "?", envanter, nessus, ct, dis); return Results.Ok(new { id = j.Id }); }
    catch (InvalidOperationException ex) { return Results.BadRequest(new { error = ex.Message }); }
    catch (Exception ex) when (ex is not OperationCanceledException) { return Results.BadRequest(new { error = ex.Message }); }
});
app.MapGet("/api/ucmdb/tara/{id}", (string id, int? db, int? du, int? de, int? da, int? dz, UcmdbService u) =>
{
    var j = u.WcIs(id);
    if (j == null) return Results.NotFound(new { error = "Tarama bulunamadı (süresi dolmuş olabilir; yeniden başlatın)." });
    static List<T> Den<T>(List<T> l, int? n) => l.Skip(Math.Clamp(n ?? 0, 0, l.Count)).ToList();
    lock (j) return Results.Ok(new
    {
        j.Id, j.Kapsam, j.Toplam, j.Okunan, j.Asama, j.Bitti, j.Hata, mesajlar = j.Mesajlar.ToList(), aramalar = j.Aramalar,
        gecen = (int)((j.BittiZaman ?? DateTime.UtcNow) - j.Basladi).TotalSeconds, icerikMb = Math.Round(j.IcerikBayt / 1048576.0, 1), j.IcerikKesik,
        sayi = new { belge = j.Belgeler.Count, url = j.Urller.Count, exe = j.Exeler.Count, eslesme = j.Eslesmeler.Count, bulgu = j.Bulgular.Count },
        db = db ?? 0, du = du ?? 0, de = de ?? 0, da = da ?? 0, dz = dz ?? 0,
        disAcik = (db ?? 0) == 0 ? j.DisAcik : null, j.DisAcikBilgi, domain = (db ?? 0) == 0 ? j.Domain : null,
        kurallar = j.Kurallar.Select(x => x.K), belgesizIpler = j.BelgesizIpler, kapsamTur = j.KapsamTur, aramaRegex = j.AramaRegex, aramaBk = j.AramaBk,
        belgeler = Den(j.Belgeler, db), urller = Den(j.Urller, du), exeler = Den(j.Exeler, de), eslesmeler = Den(j.Eslesmeler, da), bulgular = Den(j.Bulgular, dz)
    });
});
// Tek dosya Excel (.xlsx): özet + web.config + adresler + exe + arama (ara=…&ara=… verilirse bellekte yeniden aranır)
app.MapGet("/api/ucmdb/tara/{id}/excel", (string id, string[]? ara, bool? bk, bool? rx, HttpContext ctx, IConfiguration cfg, UcmdbService u) =>
{
    if (!Yetki.Var(cfg, ctx, Yetki.Disari)) return Yetki.Red(ctx, "Dışa aktarma");
    var j = u.WcIs(id);
    if (j == null) return Results.NotFound(new { error = "Tarama bulunamadı (süresi dolmuş olabilir; yeniden başlatın)." });
    try { return Results.File(u.WcExcel(j, ara?.ToList(), bk ?? false, rx ?? false), "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        $"config_tarama_{DateTime.Now:yyyyMMdd_HHmm}.xlsx"); }
    catch (InvalidOperationException ex) { return Results.BadRequest(new { error = ex.Message }); }
});
// Zafiyet kuralları (Ucmdb:ZafiyetKurallari ya da varsayılan) ve UCMDB'deki config dosyası türleri (tanı: sayım, içerik okunmaz)
app.MapGet("/api/ucmdb/kurallar", (UcmdbService u) => Results.Ok(u.Kurallar()));
app.MapGet("/api/ucmdb/dosyaturleri", async (bool? yenile, UcmdbService u, CancellationToken ct) =>
{
    try { return Results.Ok(await u.DosyaTurleriAsync(yenile == true, ct)); }
    catch (Exception ex) when (ex is not OperationCanceledException) { return Results.BadRequest(new { error = ex.Message }); }
});
app.MapPost("/api/ucmdb/tara/{id}/durdur", (string id, UcmdbService u) => { u.WcIs(id)?.Cts.Cancel(); return Results.Ok(); });
app.MapPost("/api/ucmdb/tara/{id}/ara", (string id, WcAramaIstek req, UcmdbService u) =>
{
    var j = u.WcIs(id);
    if (j == null) return Results.NotFound(new { error = "Tarama bulunamadı (süresi dolmuş olabilir; yeniden başlatın)." });
    try
    {
        var (l, say, belge, aranan, kesik) = u.WcYenidenAra(j, req.Aramalar, req.BuyukKucuk ?? false, req.Regex ?? false);
        return Results.Ok(new { eslesmeler = l, terimSayi = say, belge, aranan, kesik, bitti = j.Bitti });
    }
    catch (InvalidOperationException ex) { return Results.BadRequest(new { error = ex.Message }); }
});
app.MapGet("/api/ucmdb/tani", async (string? ip, UcmdbService u, EnvanterService envanter, CancellationToken ct) =>
{
    EnvanterSnapshot? env = null;
    try { env = await envanter.GetAsync(false, ct); } catch (Exception ex) when (ex is not OperationCanceledException) { }
    string? v = ip != null && LookupQuery.TryParseIpv4(ip, out string x) ? x : null;
    return Results.Text(await u.TaniAsync(v, env, ct), "text/plain; charset=utf-8");
});

// IP kartı (Gelen portlar ve çalışan süreçler tablosu): o IP'nin Nessus özeti — port başına TLS sürümleri, teknoloji, sertifika
app.MapGet("/api/nessus/ip", async (string ip, NessusService n, CancellationToken ct) =>
{
    if (!n.Acik) return Results.Ok(new { acik = false });
    if (!LookupQuery.TryParseIpv4(ip, out string v)) return Results.BadRequest(new { error = "Geçerli bir IPv4 girin." });
    try { return Results.Ok(new { acik = true, sunucu = (await n.SunucularAsync([v], null, ct)).GetValueOrDefault(v) }); }
    catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested) { return Results.Ok(new { acik = true, hata = ex.Message }); }
});
app.MapGet("/api/nessus/test", async (string ip, bool? tum, HttpContext ctx, IConfiguration cfg, NessusService n, CancellationToken ct) =>
{
    if (!Yetki.Var(cfg, ctx, Yetki.Topoloji)) return Yetki.Red(ctx, "Nessus testi (topoloji)");
    if (!LookupQuery.TryParseIpv4(ip, out _)) return Results.BadRequest(new { error = "Geçerli bir IPv4 girin." });
    try { return Results.Ok(await n.TestAsync(ip.Trim(), tum == true, ct)); }
    catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested) { return Results.Json(new { error = ex.Message }, statusCode: 502); }
});
// Exe ilişki ağı (ExeAgi.cs): tarama işi (id) ya da kayıtlı tarama (tur + ad) → küme topolojisi verisi (topoloji.html ?exeag=1)
app.MapGet("/api/segment/exeag", async (string? id, string? tur, string? ad, bool? genel, IConfiguration cfg, SegmentTaramaService seg,
    EnvanterService envanter, CancellationToken ct) =>
{
    if (await seg.SonucAsync(id, tur, ad, ct) is not { } r) return Results.NotFound(new { error = "Tarama bulunamadı (kayıtlı tarama yok ya da süresi dolmuş)." });
    if (r.Baglar == null) return Results.Json(new { error = "Bu tarama exe ağı verisi içermiyor (eski kayıt). Segment / etiket tarama sayfasında 🔄 Yeniden çek ile yenileyin." }, statusCode: 409);
    try { return Results.Ok(ExeAgi.Build(r, await envanter.GetAsync(false, ct), AppTopology.InfraPorts(cfg), genel ?? false)); }
    catch (Exception ex) when (ex is not OperationCanceledException) { return Results.Json(new { error = ex.Message }, statusCode: 500); }
});
// Benzer sunucular (Benzer.cs): tarama sonucundan exe / port / trafik / Nessus parmak izi → aynı amaçlı gruplar, yakın amaçlılar, alakasızlar
app.MapGet("/api/segment/tarama/{id}/benzer", async (string id, double? ayni, double? yakin, IConfiguration cfg, SegmentTaramaService seg,
    EnvanterService envanter, CancellationToken ct) =>
{
    if (seg.Durum(id)?.Sonuc is not { } r) return Results.NotFound(new { error = "Tarama bulunamadı ya da bitmedi (süresi dolmuş olabilir)." });
    try { return Results.Ok(SunucuBenzerlik.Hesapla(r, await envanter.GetAsync(false, ct), cfg, ayni, yakin)); }
    catch (Exception ex) when (ex is not OperationCanceledException) { return Results.Json(new { error = ex.Message }, statusCode: 500); }
});
app.MapGet("/api/segment/tarama/{id}/benzer/karsilastir", async (string id, string a, string b, IConfiguration cfg, SegmentTaramaService seg,
    EnvanterService envanter, CancellationToken ct) =>
{
    if (seg.Durum(id)?.Sonuc is not { } r) return Results.NotFound(new { error = "Tarama bulunamadı ya da bitmedi." });
    try { return Results.Ok(SunucuBenzerlik.Karsilastir(r, await envanter.GetAsync(false, ct), cfg, a, b)); }
    catch (InvalidOperationException ex) { return Results.BadRequest(new { error = ex.Message }); }
});
app.MapPost("/api/segment/tarama/{id}/ai/durdur", (string id, SegmentTaramaService seg) => { seg.AiDurdur(id); return Results.Ok(new { ok = true }); });

// Versiyonlar (Versiyon.cs): işlev haritası + küme topolojisi birlikte; etiket başına son Islev:VersiyonSayisi (3).
app.MapGet("/api/islev/versiyonlar", async (string etiket, IConfiguration cfg, CancellationToken ct) =>
{
    try { return Results.Ok(new { versiyonlar = await VersiyonService.ListAsync(cfg, etiket.Trim(), ct), tutulan = VersiyonService.Keep(cfg) }); }
    catch (InvalidOperationException ex) { return Results.Ok(new { versiyonlar = Array.Empty<VersiyonOzet>(), tutulan = VersiyonService.Keep(cfg), uyari = ex.Message }); }
    catch (Exception ex) { return Results.Json(new { error = ex.Message }, statusCode: 502); }
});

app.MapGet("/api/islev/versiyon/{id:int}", async (int id, IConfiguration cfg, CancellationToken ct) =>
{
    try
    {
        if (await VersiyonService.GetAsync(cfg, id, ct) is not { } v) return Results.NotFound(new { error = "Versiyon bulunamadı (silinmiş olabilir)." });
        // Kayıtlı JSON'lar yeniden ayrıştırılmadan gömülür
        string json = $"{{\"ozet\":{JsonSerializer.Serialize(v.Ozet, new JsonSerializerOptions(JsonSerializerDefaults.Web))},\"harita\":{v.Harita},\"topoloji\":{v.Topoloji}}}";
        return Results.Content(json, "application/json; charset=utf-8");
    }
    catch (Exception ex) { return Results.Json(new { error = ex.Message }, statusCode: 502); }
});

app.MapPost("/api/islev/versiyon", async (VersiyonKaydet req, HttpContext ctx, IConfiguration cfg, CancellationToken ct) =>
{
    string user = ctx.User?.Identity?.Name ?? "?";
    if (!EtiketService.CanWrite(cfg, ctx))
        return Results.Json(new { error = $"Versiyon kaydetme yetkiniz yok ({user})." }, statusCode: 403);
    if (string.IsNullOrWhiteSpace(req.Etiket)) return Results.BadRequest(new { error = "Etiket gerekli." });
    try
    {
        int id = await VersiyonService.SaveAsync(cfg, req.Etiket.Trim(), req, user, app.Logger, ct);
        return Results.Ok(new { id, versiyonlar = await VersiyonService.ListAsync(cfg, req.Etiket.Trim(), ct), tutulan = VersiyonService.Keep(cfg) });
    }
    catch (InvalidOperationException ex) { return Results.BadRequest(new { error = ex.Message }); }
    catch (Microsoft.Data.SqlClient.SqlException ex) { return Results.Json(new { error = "SQL: " + ex.Message }, statusCode: 502); }
});

app.MapDelete("/api/islev/versiyon/{id:int}", async (int id, HttpContext ctx, IConfiguration cfg, CancellationToken ct) =>
{
    string user = ctx.User?.Identity?.Name ?? "?";
    if (!EtiketService.CanWrite(cfg, ctx)) return Results.Json(new { error = "Yetkiniz yok." }, statusCode: 403);
    try { return await VersiyonService.DeleteAsync(cfg, id, user, app.Logger, ct) ? Results.Ok(new { silindi = id }) : Results.NotFound(new { error = "Versiyon bulunamadı." }); }
    catch (Exception ex) { return Results.Json(new { error = ex.Message }, statusCode: 502); }
});

// Bir sunucunun AI'a giden bilgi özeti + ham kayıtlar (SM talepleri bağlantılarıyla).
app.MapGet("/api/islev/profil", async (string ip, IslevService islev, CancellationToken ct) =>
{
    if (!LookupQuery.TryParseIpv4(ip, out string v)) return Results.BadRequest(new { error = "Geçersiz IP." });
    try { return Results.Ok(await islev.ProfileAsync(v, ct)); }
    catch (Exception ex) { return Results.Json(new { error = ex.Message }, statusCode: 502); }
});

app.MapPost("/api/islev/calistir", (IslevCalistir req, HttpContext ctx, IConfiguration cfg, IslevService islev) =>
{
    string user = ctx.User?.Identity?.Name ?? "?";
    if (!EtiketService.CanWrite(cfg, ctx))
        return Results.Json(new { error = $"Sınıflandırma başlatma yetkiniz yok ({user})." }, statusCode: 403);
    if (string.IsNullOrWhiteSpace(req.Etiket)) return Results.BadRequest(new { error = "Etiket seçin." });
    return islev.Start(req, req.Etiket.Trim(), user)
        ? Results.Ok(islev.Durum)
        : Results.Json(new { error = "Bir sınıflandırma zaten çalışıyor.", durum = islev.Durum }, statusCode: 409);
});

app.MapPost("/api/islev/durdur", (HttpContext ctx, IConfiguration cfg, IslevService islev) =>
{
    if (!EtiketService.CanWrite(cfg, ctx)) return Results.Json(new { error = "Yetkiniz yok." }, statusCode: 403);
    islev.Stop();
    return Results.Ok(islev.Durum);
});

app.MapPost("/api/islev/yeniden-adlandir", async (IslevAd req, HttpContext ctx, IConfiguration cfg, IslevService islev, CancellationToken ct) =>
{
    string user = ctx.User?.Identity?.Name ?? "?";
    if (!EtiketService.CanWrite(cfg, ctx))
        return Results.Json(new { error = $"Yeniden adlandırma yetkiniz yok ({user})." }, statusCode: 403);
    string? eski = req.Eski?.Trim(), yeni = req.Yeni?.Trim(), tag = req.Etiket?.Trim();
    if (string.IsNullOrEmpty(tag) || string.IsNullOrEmpty(eski) || string.IsNullOrEmpty(yeni))
        return Results.BadRequest(new { error = "Etiket, eski ve yeni küme adı gerekli." });
    if (yeni.Length > 100 || yeni.Any(char.IsControl) || yeni == "Sınıflanmamış") return Results.BadRequest(new { error = "Geçersiz küme adı (en çok 100 karakter)." });
    try { return Results.Ok(new { guncellenen = await islev.RenameAsync(tag, eski, yeni, user, ct) }); }
    catch (InvalidOperationException ex) { return Results.BadRequest(new { error = ex.Message }); }
    catch (Microsoft.Data.SqlClient.SqlException ex) { return Results.Json(new { error = "SQL: " + ex.Message }, statusCode: 502); }
});

app.MapPost("/api/islev/duzelt", async (IslevDuzelt req, HttpContext ctx, IConfiguration cfg, IslevService islev, CancellationToken ct) =>
{
    string user = ctx.User?.Identity?.Name ?? "?";
    if (!EtiketService.CanWrite(cfg, ctx))
        return Results.Json(new { error = $"Düzeltme yetkiniz yok ({user})." }, statusCode: 403);
    var ips = (req.Ips ?? []).Select(i => i?.Trim()).Where(i => LookupQuery.TryParseIpv4(i, out _)).Select(i => i!).Distinct().ToList();
    string? kume = string.IsNullOrWhiteSpace(req.Kume) ? null : req.Kume.Trim();
    if (ips.Count == 0 || ips.Count > 500) return Results.BadRequest(new { error = "1–500 arası geçerli IP seçin." });
    if (kume is { Length: > 100 } || (kume?.Any(char.IsControl) ?? false)) return Results.BadRequest(new { error = "Küme adı en çok 100 karakter." });
    string? aciklama = string.IsNullOrWhiteSpace(req.Aciklama) ? null : req.Aciklama.Trim();
    if (aciklama is { Length: > 300 }) return Results.BadRequest(new { error = "Açıklama en çok 300 karakter." });
    try { return Results.Ok(new { guncellenen = await islev.FixAsync(ips, kume, aciklama, user, ct) }); }
    catch (InvalidOperationException ex) { return Results.BadRequest(new { error = ex.Message }); }
    catch (Microsoft.Data.SqlClient.SqlException ex) { return Results.Json(new { error = "SQL: " + ex.Message }, statusCode: 502); }
});

// 2. seviye: sorgulanan IP'nin karşısındaki sunucuların kendi trafiği (tek sorguda, tüm sunucular için).
// Her sunucu için gelen/giden trafik segment bazında özetlenir; sorgulanan IP özetten çıkarılır.
app.MapPost("/api/hop2", async (Hop2Request req, IConfiguration cfg, IHttpClientFactory factory,
    EnvanterService envanter, CancellationToken ct) =>
{
    if (!LookupQuery.TryParse(req.Target, req.Start, req.End, cfg.GetValue("MaxRangeHours", 24), out var q, out var error))
        return Results.BadRequest(new { error });

    int maxPeers = cfg.GetValue("Hop2MaxPeers", 80);
    var ips = new List<string>();
    foreach (var raw in req.Ips ?? [])
    {
        if (!LookupQuery.TryParseIpv4(raw, out var ip))
            return Results.BadRequest(new { error = $"Geçersiz IP: {raw}" });
        if (ip != q!.Ip && !ips.Contains(ip)) ips.Add(ip);
    }
    int requested = ips.Count;
    if (ips.Count > maxPeers) ips = ips.Take(maxPeers).ToList();
    if (ips.Count == 0)
        return Results.BadRequest(new { error = "Sorgulanacak sunucu IP'si yok." });

    var wanted = (req.Sources ?? "splunk,appresponse,firewall").ToLowerInvariant();
    var sw = Stopwatch.StartNew();

    var spTask = wanted.Contains("splunk")
        ? Capture(() => SplunkService.QueryAsync(q!, cfg, factory.CreateClient("splunk"), ct, ips), ct)
        : Task.FromResult<(SplunkResult?, string?)>((null, null));
    var arTask = wanted.Contains("appresponse")
        ? Capture(() => AppResponseService.QueryAnyAsync(q!, req.Appliance ?? 0, cfg, factory.CreateClient("appresponse"), ct, ips), ct)
        : Task.FromResult<(AppResponseResult?, string?)>((null, null));
    var fwTask = FirewallTask(wanted, q!, cfg, factory, ct, ips);
    var envTask = Capture(() => envanter.GetAsync(false, ct), ct);

    try
    {
        await Task.WhenAll(spTask, arTask, fwTask, envTask);
    }
    catch (OperationCanceledException) when (ct.IsCancellationRequested)
    {
        return Results.StatusCode(499);
    }
    if (ct.IsCancellationRequested)
        return Results.StatusCode(499);

    var (sp, spErr) = spTask.Result;
    var (ar, arErr) = arTask.Result;
    var (env, envErr) = envTask.Result;
    var (fw, fwErr) = fwTask.Result;

    var peers = ips.Select(ip => Hop2Builder.Build(ip, q!.Ip, sp, ar, env, fw)).ToList();
    var (spSt, arSt, envSt) = Statuses(wanted, sp, spErr, ar, arErr, env, envErr);
    return Results.Ok(new Hop2Response(peers, requested, ips.Count, spSt, arSt, envSt, sw.ElapsedMilliseconds)
        { Firewall = FirewallStatus(wanted, cfg, fw, fwErr) });
});

// Sorgu sonucunun özetiyle şirket içi AI'a "bu sunucuda değişiklik olursa nereler etkilenir" sorusu.
app.MapPost("/api/ai/etki", async (AiRequest req, IConfiguration cfg, IHttpClientFactory factory, CancellationToken ct) =>
{
    if (!LookupQuery.TryParseIpv4(req.Ip, out _))
        return Results.BadRequest(new { error = "Geçerli bir IPv4 adresi yok." });
    try
    {
        return Results.Ok(await AiEtkiService.AskAsync(req, cfg, factory.CreateClient("ai"), ct));
    }
    catch (OperationCanceledException) when (ct.IsCancellationRequested)
    {
        return Results.StatusCode(499);
    }
    catch (TaskCanceledException)
    {
        return Results.Json(new { error = "AI servisi zaman aşımına uğradı." }, statusCode: 504);
    }
    catch (Exception ex)
    {
        return Results.Json(new { error = ex.Message }, statusCode: 502);
    }
});

app.MapGet("/api/envanter/durum", async (EnvanterService envanter, CancellationToken ct) =>
{
    try
    {
        var env = await envanter.GetAsync(false, ct);
        return Results.Ok(new { loadedAt = env.LoadedAt, segments = env.SegmentCount, hosts = env.HostCount });
    }
    catch (Exception ex)
    {
        return Results.Json(new { error = ex.Message }, statusCode: 502);
    }
});

app.MapPost("/api/envanter/yenile", async (EnvanterService envanter, CancellationToken ct) =>
{
    try
    {
        var env = await envanter.GetAsync(true, ct);
        return Results.Ok(new { loadedAt = env.LoadedAt, segments = env.SegmentCount, hosts = env.HostCount });
    }
    catch (Exception ex)
    {
        return Results.Json(new { error = ex.Message }, statusCode: 502);
    }
});

app.Run();

static (SourceStatus sp, SourceStatus ar, SourceStatus env) Statuses(string wanted,
    SplunkResult? sp, string? spErr, AppResponseResult? ar, string? arErr, EnvanterSnapshot? env, string? envErr)
{
    SourceStatus Status(bool asked, string? err, List<string>? msgs, long? ms, int rows) =>
        !asked ? SourceStatus.Skipped : new SourceStatus(err == null, err, msgs ?? [], ms, rows);

    return (
        Status(wanted.Contains("splunk"), spErr, sp?.Messages, sp?.ElapsedMs, sp?.Rows.Count ?? 0),
        Status(wanted.Contains("appresponse"), arErr, ar?.Messages, ar?.ElapsedMs, (ar?.L4.Count ?? 0) + (ar?.L7.Count ?? 0)),
        new SourceStatus(env != null, envErr,
            env == null ? [] : [$"{env.SegmentCount} segment, {env.HostCount} host kaydı ({env.LoadedAt:HH:mm:ss} yüklendi)"],
            null, env?.HostCount ?? 0));
}

// Firewall (Palo Alto) sorgusu: kaynak seçildiyse ve Firewall:Enabled açıksa Splunk bağlantısıyla çalışır.
static Task<(SplunkResult? result, string? error)> FirewallTask(string wanted, LookupQuery q, IConfiguration cfg,
    IHttpClientFactory factory, CancellationToken ct, IReadOnlyList<string> ips) =>
    wanted.Contains("firewall") && FirewallService.Enabled(cfg)
        ? Capture(() => FirewallService.QueryAsync(q, cfg, factory.CreateClient("splunk"), ct, ips), ct)
        : Task.FromResult<(SplunkResult?, string?)>((null, null));

static SourceStatus FirewallStatus(string wanted, IConfiguration cfg, SplunkResult? fw, string? err) =>
    !wanted.Contains("firewall") ? SourceStatus.Skipped
    : !FirewallService.Enabled(cfg) ? new SourceStatus(false, "Kapalı (Firewall:Enabled = false)", [], null, 0)
    : new SourceStatus(err == null, err, fw?.Messages ?? [], fw?.ElapsedMs, fw?.Rows.Count ?? 0);

// Bir kaynağın hatası diğerlerini durdurmasın: sonucu veya hata mesajını döndür.
// Sadece kullanıcı isteği iptal ettiyse fırlat; HttpClient timeout'u hata mesajı olarak döner.
static async Task<(T? result, string? error)> Capture<T>(Func<Task<T>> run, CancellationToken ct) where T : class
{
    try
    {
        return (await run(), null);
    }
    catch (OperationCanceledException) when (ct.IsCancellationRequested)
    {
        throw;
    }
    catch (TaskCanceledException)
    {
        return (null, "Zaman aşımı: kaynak belirlenen sürede yanıt vermedi.");
    }
    catch (Exception ex)
    {
        return (null, ex.Message);
    }
}

static HttpMessageHandler CreateHandler(bool ignoreSslErrors)
{
    // Kurumsal proxy isteğe karışmasın: Splunk ve AppResponse iç adresler.
    var handler = new HttpClientHandler { UseProxy = false };
    if (ignoreSslErrors)
        handler.ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator;
    return handler;
}

// ---------------------------------------------------------------------------
// Ortak sorgu parametreleri
// ---------------------------------------------------------------------------
record LookupQuery(string Ip, DateTimeOffset Start, DateTimeOffset End)
{
    public long StartUnix => Start.ToUnixTimeSeconds();
    public long EndUnix => End.ToUnixTimeSeconds();

    public static bool TryParse(string? ipText, string? startText, string? endText, int maxRangeHours,
        out LookupQuery? query, out string error)
    {
        query = null;
        error = "";

        if (!TryParseIpv4(ipText, out string ip))
        {
            error = "Geçerli bir IPv4 adresi girin, ör. 10.50.20.15.";
            return false;
        }

        var end = ParseTime(endText) ?? DateTimeOffset.Now;
        var start = ParseTime(startText) ?? end.AddHours(-1);

        if (end <= start)
        {
            error = "Bitiş zamanı başlangıçtan sonra olmalı.";
            return false;
        }
        if ((end - start).TotalHours > maxRangeHours)
        {
            error = $"Zaman aralığı en fazla {maxRangeHours} saat olabilir.";
            return false;
        }

        query = new LookupQuery(ip, start, end);
        return true;
    }

    // 4 oktet şartı: IPAddress.TryParse "10" gibi girdileri de kabul ettiği için.
    // IP doğrulaması aynı zamanda SPL / STEELFILTER injection'ını engeller.
    public static bool TryParseIpv4(string? text, out string ip)
    {
        ip = "";
        text = text?.Trim();
        if (string.IsNullOrEmpty(text) || text.Split('.').Length != 4 ||
            !IPAddress.TryParse(text, out var addr) || addr.AddressFamily != AddressFamily.InterNetwork)
            return false;
        ip = addr.ToString();
        return true;
    }

    static DateTimeOffset? ParseTime(string? text) =>
        DateTime.TryParse(text, CultureInfo.InvariantCulture, DateTimeStyles.AssumeLocal, out var dt)
            ? new DateTimeOffset(dt)
            : null;
}

// ---------------------------------------------------------------------------
// Splunk / Carbon Black
// ---------------------------------------------------------------------------
static class SplunkService
{
    // ips verilirse tek sorguda birden fazla IP aranır (2. seviye); verilmezse q.Ip.
    public static async Task<SplunkResult> QueryAsync(LookupQuery q, IConfiguration cfg, HttpClient http, CancellationToken ct,
        IReadOnlyList<string>? ips = null)
    {
        ips ??= [q.Ip];
        string terms = ips.Count == 1 ? $"TERM({ips[0]})" : "(" + string.Join(" OR ", ips.Select(ip => $"TERM({ip})")) + ")";
        var s = cfg.GetSection("Splunk");
        string index = s["Index"] ?? "carbonblack";
        string sourcetype = s["Sourcetype"] ?? "bit9:carbonblack:json";

        // TERM(): IP'nin geçmediği olaylar hiç okunmaz (hızın kaynağı).
        string spl = $"""
            search index={index} sourcetype="{sourcetype}" {terms}
            | eval dir=lower(direction),
                   client_ip   = if(dir=="outbound", local_ip, remote_ip),
                   server_ip   = if(dir=="outbound", remote_ip, local_ip),
                   server_port = if(dir=="outbound", remote_port, local_port),
                   process     = replace(process_path, "^.*[\\\\/]", "")
            | stats count min(_time) as first_seen max(_time) as last_seen
                    values(computer_name) as computer_name values(process) as process
                    by client_ip server_ip server_port Protocol
            | sort 0 - count
            | eval first_seen=strftime(first_seen, "%Y-%m-%d %H:%M:%S"), last_seen=strftime(last_seen, "%Y-%m-%d %H:%M:%S")
            """;

        return await ExportAsync(spl, q, cfg, http, ct, "Splunk");
    }

    // Sunucu içi akış: yalnızca sorgulanan sunucunun kendi ajanının olayları (local_ip = IP), süreç bazında.
    // Gelen: port = sunucunun dinlediği port; giden: port = karşının portu.
    public static async Task<SplunkResult> ProcessFlowAsync(LookupQuery q, IConfiguration cfg, HttpClient http, CancellationToken ct)
    {
        var s = cfg.GetSection("Splunk");
        string index = s["Index"] ?? "carbonblack";
        string sourcetype = s["Sourcetype"] ?? "bit9:carbonblack:json";
        string pidField = s["ProcessIdField"] is { Length: > 0 } pf && System.Text.RegularExpressions.Regex.IsMatch(pf, "^[A-Za-z0-9_.]+$") ? pf : "process_pid";

        string spl = $"""
            search index={index} sourcetype="{sourcetype}" TERM({q.Ip}) local_ip="{q.Ip}"
            | eval yon=if(lower(direction)=="outbound", "out", "in"),
                   process=replace(process_path, "^.*[\\\\/]", ""),
                   yol=coalesce(process_path, "-"),
                   pid=coalesce('{pidField}', "-"),
                   peer=remote_ip,
                   port=if(yon=="out", remote_port, local_port)
            | stats count by process pid yon peer port yol
            | sort 0 - count
            """;
        return await ExportAsync(spl, q, cfg, http, ct, "Splunk");
    }

    // Splunk export API'sine bir SPL gönderir; NDJSON yanıtın "result" satırlarını ve uyarılarını döndürür.
    // Firewall (Palo Alto) sorgusu da aynı Splunk bağlantısını kullanır.
    // Bağlantı veri akarken koparsa (TLS "The decryption operation failed", connection reset — genelde aradaki cihazın
    // zaman aşımı) hiç satır gelmemişse istek bir kez tekrarlanır; satır gelmişse eldekiyle devam edilir ve uyarı yazılır.
    // sure: verilirse bu süre dolunca okuma bırakılır, o ana kadar gelen satırlar döner (WARN mesajıyla); bağlantı kapanınca Splunk aramayı iptal eder
    public static async Task<SplunkResult> ExportAsync(string spl, LookupQuery q, IConfiguration cfg, HttpClient http,
        CancellationToken ct, string label, TimeSpan? sure = null)
    {
        try { return await ExportOnceAsync(spl, q, cfg, http, ct, label, sure); }
        // bağlantı hiç kurulamadıysa (connect zaman aşımı / reddedildi: Splunk'a hiçbir şey gitmedi) süre sınırlı sorgularda da bir kez yeniden denenir
        // (kullanıcı: Sürüm kontrol'de "A connection attempt failed … (…:8089)" — anlık kesinti doğrudan hata oluyordu)
        catch (Exception ex) when (!ct.IsCancellationRequested && ((IsTransportError(ex) && sure == null) || BaglantiKurulamadi(ex)))
        {
            var r = await ExportOnceAsync(spl, q, cfg, http, ct, label, sure);
            r.Messages.Insert(0, $"WARN: {label} bağlantısı ilk denemede koptu ({ex.Message}), tekrar denendi.");
            return r;
        }
    }

    static bool BaglantiKurulamadi(Exception ex) =>
        ex is HttpRequestException { StatusCode: null } h && h.InnerException is System.Net.Sockets.SocketException;

    static bool IsTransportError(Exception ex) =>
        ex is IOException || (ex is HttpRequestException h && h.StatusCode == null && h.InnerException is IOException or System.Net.Sockets.SocketException);

    static async Task<SplunkResult> ExportOnceAsync(string spl, LookupQuery q, IConfiguration cfg, HttpClient http,
        CancellationToken ct0, string label, TimeSpan? sure = null)
    {
        using var sureCts = CancellationTokenSource.CreateLinkedTokenSource(ct0);
        if (sure is { } su) sureCts.CancelAfter(su);
        var ct = sureCts.Token;
        bool SureDoldu() => sure != null && sureCts.IsCancellationRequested && !ct0.IsCancellationRequested;
        var s = cfg.GetSection("Splunk");
        string baseUrl = (s["BaseUrl"] ?? throw new InvalidOperationException("Splunk:BaseUrl tanımlı değil.")).TrimEnd('/');
        string exportPath = s["ExportPath"] ?? "/services/search/v2/jobs/export";

        using var req = new HttpRequestMessage(HttpMethod.Post, baseUrl + exportPath)
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["search"] = spl,
                ["earliest_time"] = q.StartUnix.ToString(),
                ["latest_time"] = q.EndUnix.ToString(),
                ["output_mode"] = "json"
            })
        };

        string? token = s["Token"];
        if (!string.IsNullOrWhiteSpace(token))
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        }
        else
        {
            if (string.IsNullOrEmpty(s["Username"]))
                throw new InvalidOperationException("Splunk:Token veya Splunk:Username/Password tanımlı değil.");
            string basic = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{s["Username"]}:{s["Password"]}"));
            req.Headers.Authorization = new AuthenticationHeaderValue("Basic", basic);
        }

        var sw = Stopwatch.StartNew();
        HttpResponseMessage resp0;
        try { resp0 = await http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct); }
        catch (OperationCanceledException) when (SureDoldu())
        { return new SplunkResult([], [$"WARN: {label} {sure!.Value.TotalSeconds:0} sn içinde cevap vermedi"], sw.ElapsedMilliseconds); }
        using var resp = resp0;
        if (!resp.IsSuccessStatusCode)
        {
            string body = await resp.Content.ReadAsStringAsync(ct);
            throw new HttpRequestException($"{label} HTTP {(int)resp.StatusCode}: {Truncate(body, 400)}");
        }

        var rows = new List<Dictionary<string, string>>();
        var messages = new List<string>();

        // Export endpoint'i her satırda ayrı bir JSON nesnesi döner.
        using var reader = new StreamReader(await resp.Content.ReadAsStreamAsync(ct));
        string? line;
        while (true)
        {
            try { line = await reader.ReadLineAsync(ct); }
            catch (OperationCanceledException) when (SureDoldu())
            {
                messages.Add($"WARN: {label} {sure!.Value.TotalSeconds:0} sn sınırında kesildi; {rows.Count:N0} satır alındı (sonuç kısmi)");
                break;
            }
            catch (IOException) when (SureDoldu())
            {
                messages.Add($"WARN: {label} {sure!.Value.TotalSeconds:0} sn sınırında kesildi; {rows.Count:N0} satır alındı (sonuç kısmi)");
                break;
            }
            catch (IOException ex) when (rows.Count > 0 && !ct.IsCancellationRequested)
            {
                messages.Add($"WARN: {label} bağlantısı veri akarken koptu ({ex.Message}); {rows.Count:N0} satır alındı, sonuç eksik olabilir. Aralığı kısaltmayı deneyin.");
                break;
            }
            if (line == null) break;
            if (string.IsNullOrWhiteSpace(line)) continue;

            JsonNode? node;
            try { node = JsonNode.Parse(line); }
            catch (JsonException) { continue; }

            if (node?["preview"] is JsonValue pv && pv.TryGetValue<bool>(out bool isPreview) && isPreview)
                continue;

            if (node?["result"] is JsonObject result)
                rows.Add(result.ToDictionary(kv => kv.Key, kv => NodeToText(kv.Value)));

            if (node?["messages"] is JsonArray msgs)
            {
                foreach (var m in msgs)
                {
                    string? type = m?["type"]?.ToString();
                    if (type is "ERROR" or "FATAL" or "WARN")
                        messages.Add($"{type}: {m?["text"]}");
                }
            }
        }

        return new SplunkResult(rows, messages, sw.ElapsedMilliseconds);
    }

    static string NodeToText(JsonNode? node) => node switch
    {
        null => "",
        JsonArray arr => string.Join(", ", arr.Select(x => x?.ToString())),
        _ => node.ToString()
    };

    static string Truncate(string text, int max) => text.Length <= max ? text : text[..max] + "…";
}

// ---------------------------------------------------------------------------
// Riverbed AppResponse — mantık DeltaFlow Tek IP test aracından birebir alındı
// ---------------------------------------------------------------------------
static class AppResponseService
{
    public const int AllAppliances = -1;

    // applianceIndex = -1: config'deki tüm cihazlar paralel sorgulanır, sonuçlar birleştirilir.
    // Bir cihaz hata verirse diğerleri devam eder; hata mesajlara eklenir.
    public static async Task<AppResponseResult> QueryAnyAsync(LookupQuery q, int applianceIndex, IConfiguration cfg, HttpClient http,
        CancellationToken ct, IReadOnlyList<string>? ips = null)
    {
        if (applianceIndex != AllAppliances)
            return await QueryAsync(q, applianceIndex, cfg, http, ct, ips);

        var names = cfg.GetSection("Servers").GetChildren().Select((s, i) => s["Name"] ?? $"Cihaz {i + 1}").ToList();
        if (names.Count == 0)
            throw new InvalidOperationException("Config'de 'Servers' listesi boş.");

        var results = await Task.WhenAll(names.Select(async (name, i) =>
        {
            try
            {
                return (name, result: await QueryAsync(q, i, cfg, http, ct, ips), error: (string?)null);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                return (name, result: (AppResponseResult?)null, error: ex is TaskCanceledException ? "Zaman aşımı" : ex.Message);
            }
        }));

        var ok = results.Where(r => r.result != null).ToList();
        if (ok.Count == 0)
            throw new InvalidOperationException("Hiçbir AppResponse cihazından sonuç alınamadı: " +
                string.Join(" | ", results.Select(r => $"{r.name}: {r.error}")));

        string Label(string name, string vifg) => string.IsNullOrEmpty(vifg) ? name : $"{name}/{vifg}";
        var messages = results.Where(r => r.error != null).Select(r => $"[{r.name}] {r.error}")
            .Concat(ok.SelectMany(r => r.result!.Messages.Select(m => $"[{r.name}] {m}")))
            .ToList();

        return new AppResponseResult(
            $"Tüm cihazlar ({ok.Count}/{names.Count})",
            ok.Sum(r => r.result!.VifgCount),
            ok.Sum(r => r.result!.RawL4),
            ok.Sum(r => r.result!.RawL7),
            ok.SelectMany(r => r.result!.L4.Select(x => x with { Vifg = Label(r.name, x.Vifg) })).OrderByDescending(x => x.Hit).ToList(),
            ok.SelectMany(r => r.result!.L7.Select(x => x with { Vifg = Label(r.name, x.Vifg) })).OrderByDescending(x => x.Hit).ToList(),
            messages,
            ok.Max(r => r.result!.ElapsedMs));
    }

    // ips verilirse tek raporda birden fazla IP aranır (2. seviye); verilmezse q.Ip.
    public static async Task<AppResponseResult> QueryAsync(LookupQuery q, int applianceIndex, IConfiguration cfg, HttpClient http, CancellationToken ct,
        IReadOnlyList<string>? ips = null)
    {
        ips ??= [q.Ip];
        var (applianceName, baseUrl, jwt) = await ConnectAsync(applianceIndex, cfg, http, ct);

        string sourcePathType = cfg["SourcePathType"] ?? "jobs";
        string sourceL4Name = cfg["SourceL4"] ?? "flow_tcp";
        string sourceL7Name = cfg["SourceL7"] ?? "wtapages";
        bool deleteInstances = cfg.GetValue("DeleteReportInstances", true);

        var vifgIds = cfg.GetSection("VifgIds").GetChildren()
            .Select(c => (c.Value ?? "").Trim())
            .ToList();
        if (vifgIds.Count == 0) vifgIds.Add("");

        var sw = Stopwatch.StartNew();
        var messages = new List<string>();
        var l4 = new List<L4Row>();
        var l7 = new List<L7Row>();
        int rawL4Total = 0, rawL7Total = 0;

        // 2. IP filtresi: hem client hem server olarak geçen akışlar
        string ipFilter = "(" + string.Join(" or ", ips.Select(ip => $"cli_tcp.ip == {ip} or srv_tcp.ip == {ip}")) + ")";
        var steelFilters = new object[] { new { id = "traffic", type = "STEELFILTER", value = ipFilter } };

        foreach (var vifg in vifgIds)
        {
            string label = string.IsNullOrWhiteSpace(vifg) ? "" : vifg;

            object sourceL4Obj = string.IsNullOrWhiteSpace(vifg)
                ? new { name = sourceL4Name }
                : new { name = sourceL4Name, path = $"{sourcePathType}/{vifg}" };

            object sourceL7Obj = string.IsNullOrWhiteSpace(vifg)
                ? new { name = sourceL7Name }
                : new { name = sourceL7Name, path = $"{sourcePathType}/{vifg}" };

            var sorguPayload = new
            {
                info = new { name = "Tek IP Analiz Raporu", description = $"{(ips.Count == 1 ? ips[0] : $"{ips.Count} IP")} | {q.Start:HH:mm}-{q.End:HH:mm}" },
                data_defs = new object[]
                {
                    new
                    {
                        source = sourceL4Obj,
                        columns = new[] { "start_time", "cli_tcp.ip", "srv_tcp.ip", "srv_tcp.port" },
                        time = new { start = q.StartUnix.ToString(), end = q.EndUnix.ToString() },
                        filters = steelFilters
                    },
                    new
                    {
                        source = sourceL7Obj,
                        columns = new[] { "start_time", "web.client_ip", "web.server_ip", "web.url" },
                        time = new { start = q.StartUnix.ToString(), end = q.EndUnix.ToString() },
                        filters = steelFilters,
                        topn = 50000
                    }
                }
            };

            // 3. Rapor instance oluştur
            using var instancesResp = await http.SendAsync(
                Req(HttpMethod.Post, $"{baseUrl}/api/npm.reports/1.0/instances", jwt, Json(sorguPayload)), ct);

            if (!instancesResp.IsSuccessStatusCode)
            {
                string errBody = await instancesResp.Content.ReadAsStringAsync(ct);
                messages.Add($"{Prefix(label)}Rapor oluşturulamadı (HTTP {(int)instancesResp.StatusCode}): {Truncate(errBody, 300)}");
                continue;
            }

            string? raporId = JsonNode.Parse(await instancesResp.Content.ReadAsStringAsync(ct))?["id"]?.ToString();
            if (string.IsNullOrEmpty(raporId))
            {
                messages.Add($"{Prefix(label)}Rapor ID dönmedi.");
                continue;
            }

            try
            {
                // 4. Tamamlanana kadar bekle (30 x 2 sn)
                bool completed = false, failed = false;
                for (int bekle = 0; bekle < 30; bekle++)
                {
                    await Task.Delay(2000, ct);

                    using var stResp = await http.SendAsync(
                        Req(HttpMethod.Get, $"{baseUrl}/api/npm.reports/1.0/instances/items/{raporId}", jwt), ct);
                    string stBody = await stResp.Content.ReadAsStringAsync(ct);
                    string? durum = JsonNode.Parse(stBody)?["data_defs"]?.AsArray()?[0]?["status"]?["state"]?.ToString();

                    if (durum == "completed") { completed = true; break; }
                    if (durum == "error")
                    {
                        messages.Add($"{Prefix(label)}Rapor hata ile sonuçlandı: {Truncate(stBody, 300)}");
                        failed = true;
                        break;
                    }
                }

                if (!completed)
                {
                    if (!failed)
                        messages.Add($"{Prefix(label)}Rapor 60 saniyede tamamlanmadı.");
                    continue;
                }

                // 5. Verileri çek
                var verilerL4 = await GetDataAsync(http, baseUrl, raporId, 1, jwt, ct);
                var verilerL7 = await GetDataAsync(http, baseUrl, raporId, 2, jwt, ct);
                rawL4Total += verilerL4?.Count ?? 0;
                rawL7Total += verilerL7?.Count ?? 0;

                // 6. Gruplama (konsol uygulamasındaki ile aynı)
                if (verilerL4 != null)
                {
                    l4.AddRange(verilerL4.Where(v => v != null)
                        .Select(v => v!.AsArray())
                        .Select(arr => new
                        {
                            CliIp = arr.Count > 1 ? arr[1]?.ToString() ?? "-" : "-",
                            SrvIp = arr.Count > 2 ? arr[2]?.ToString() ?? "-" : "-",
                            SrvPort = arr.Count > 3 ? arr[3]?.ToString() ?? "-" : "-"
                        })
                        .GroupBy(x => new { x.CliIp, x.SrvIp, x.SrvPort })
                        .Select(g => new L4Row(label, g.Key.CliIp, g.Key.SrvIp, g.Key.SrvPort, g.Count())));
                }

                if (verilerL7 != null)
                {
                    l7.AddRange(verilerL7.Where(v => v != null)
                        .Select(v => v!.AsArray())
                        .Select(arr => new
                        {
                            CliIp = arr.Count > 1 ? arr[1]?.ToString() ?? "-" : "-",
                            SrvIp = arr.Count > 2 ? arr[2]?.ToString() ?? "-" : "-",
                            Url = arr.Count > 3 ? arr[3]?.ToString() ?? "-" : "-"
                        })
                        .GroupBy(x => new { x.CliIp, x.SrvIp, x.Url })
                        .Select(g => new L7Row(label, g.Key.CliIp, g.Key.SrvIp, g.Key.Url, g.Count())));
                }
            }
            finally
            {
                // Cihazda biriken rapor instance'larını temizle; hata olursa yok say.
                if (deleteInstances)
                {
                    try
                    {
                        using var delResp = await http.SendAsync(
                            Req(HttpMethod.Delete, $"{baseUrl}/api/npm.reports/1.0/instances/items/{raporId}", jwt),
                            CancellationToken.None);
                    }
                    catch { /* yok say */ }
                }
            }
        }

        return new AppResponseResult(
            applianceName,
            vifgIds.Count(v => !string.IsNullOrWhiteSpace(v)),
            rawL4Total,
            rawL7Total,
            l4.OrderByDescending(r => r.Hit).ToList(),
            l7.OrderByDescending(r => r.Hit).ToList(),
            messages,
            sw.ElapsedMilliseconds);
    }

    // Kutuya bağlan: config'den kullanıcı/şifre ve kutu adresi, token al.
    public static async Task<(string name, string baseUrl, string jwt)> ConnectAsync(int applianceIndex, IConfiguration cfg,
        HttpClient http, CancellationToken ct)
    {
        string? username = cfg["Credentials:Username"];
        string? password = cfg["Credentials:Password"];
        if (string.IsNullOrEmpty(username) || string.IsNullOrEmpty(password))
            throw new InvalidOperationException("Config'de Credentials.Username veya Credentials.Password eksik.");

        var servers = cfg.GetSection("Servers").GetChildren().ToList();
        if (servers.Count == 0)
            throw new InvalidOperationException("Config'de 'Servers' listesi boş.");
        if (applianceIndex < 0 || applianceIndex >= servers.Count)
            applianceIndex = 0;

        string applianceName = servers[applianceIndex]["Name"] ?? "Riverbed";
        string applianceIp = servers[applianceIndex]["Ip"] is { Length: > 0 } sip && !string.IsNullOrWhiteSpace(sip)
            ? sip.Trim()
            : throw new InvalidOperationException($"'{applianceName}' cihazının Ip değeri tanımlı değil.");
        string baseUrl = $"https://{applianceIp}";

        var tokenPayload = new { user_credentials = new { username, password }, generate_refresh_token = true };
        using var tokenReq = new HttpRequestMessage(HttpMethod.Post, $"{baseUrl}/api/mgmt.aaa/1.0/token")
        {
            // Content-Type'a charset eklenmesin: bazı AppResponse sürümleri 415 döndürüyor.
            Content = new StringContent(JsonSerializer.Serialize(tokenPayload), Encoding.UTF8)
        };
        tokenReq.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        tokenReq.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

        using var tokenResp = await http.SendAsync(tokenReq, ct);
        if (!tokenResp.IsSuccessStatusCode)
        {
            string tokenBody = await tokenResp.Content.ReadAsStringAsync(ct);
            throw new HttpRequestException(
                $"AppResponse token alınamadı ({applianceName} / {applianceIp}, HTTP {(int)tokenResp.StatusCode}): {Truncate(tokenBody, 400)}");
        }

        string jwt = JsonNode.Parse(await tokenResp.Content.ReadAsStringAsync(ct))?["access_token"]?.ToString()
            ?? throw new InvalidOperationException("AppResponse token yanıtında access_token yok.");
        return (applianceName, baseUrl, jwt);
    }

    // Tek data_def'li rapor: oluştur → bekle → veriyi al → sil. Hata durumunda AppResponse'un mesajı fırlatılır.
    public static async Task<JsonArray> RunSingleAsync(string baseUrl, string jwt, object dataDef, bool delete,
        HttpClient http, CancellationToken ct, int maxWaitSeconds = 60)
    {
        var payload = new { info = new { name = "DeltaFlow ham akış", description = "" }, data_defs = new[] { dataDef } };
        using var createResp = await http.SendAsync(Req(HttpMethod.Post, $"{baseUrl}/api/npm.reports/1.0/instances", jwt, Json(payload)), ct);
        string createBody = await createResp.Content.ReadAsStringAsync(ct);
        if (!createResp.IsSuccessStatusCode)
            throw new HttpRequestException($"Rapor oluşturulamadı (HTTP {(int)createResp.StatusCode}): {Truncate(createBody, 400)}");
        string id = JsonNode.Parse(createBody)?["id"]?.ToString() ?? throw new InvalidOperationException("Rapor ID dönmedi.");
        try
        {
            for (int i = 0; i < maxWaitSeconds / 2; i++)
            {
                await Task.Delay(2000, ct);
                using var st = await http.SendAsync(Req(HttpMethod.Get, $"{baseUrl}/api/npm.reports/1.0/instances/items/{id}", jwt), ct);
                var def = JsonNode.Parse(await st.Content.ReadAsStringAsync(ct))?["data_defs"]?.AsArray()?[0];
                string? state = def?["status"]?["state"]?.ToString();
                if (state == "error")
                    throw new InvalidOperationException("Rapor hata verdi: " + Truncate(def?["status"]?.ToJsonString() ?? "", 400));
                if (state != "completed") continue;
                return await GetDataAsync(http, baseUrl, id, 1, jwt, ct) ?? [];
            }
            throw new TimeoutException($"Rapor {maxWaitSeconds} sn'de tamamlanmadı.");
        }
        finally
        {
            if (delete)
                try { using var _ = await http.SendAsync(Req(HttpMethod.Delete, $"{baseUrl}/api/npm.reports/1.0/instances/items/{id}", jwt), CancellationToken.None); }
                catch { /* yok say */ }
        }
    }

    static async Task<JsonArray?> GetDataAsync(HttpClient http, string baseUrl, string raporId, int dataDef, string jwt, CancellationToken ct)
    {
        using var resp = await http.SendAsync(Req(HttpMethod.Get,
            $"{baseUrl}/api/npm.reports/1.0/instances/items/{raporId}/data_defs/items/{dataDef}/data?limit=1000000", jwt), ct);
        string raw = await resp.Content.ReadAsStringAsync(ct);
        return JsonNode.Parse(raw)?["data"]?.AsArray();
    }

    static HttpRequestMessage Req(HttpMethod method, string url, string jwt, HttpContent? content = null)
    {
        var r = new HttpRequestMessage(method, url) { Content = content };
        r.Headers.Authorization = new AuthenticationHeaderValue("Bearer", jwt);
        r.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        return r;
    }

    static StringContent Json(object payload) =>
        new(JsonSerializer.Serialize(payload), Encoding.UTF8, "application/json");

    static string Prefix(string vifg) => string.IsNullOrEmpty(vifg) ? "" : $"[{vifg}] ";

    static string Truncate(string text, int max) => text.Length <= max ? text : text[..max] + "…";
}

// JSON çıktısı (camelCase) önceki anonim nesnelerle birebir aynı: mevcut arayüz etkilenmez.
record ImzaIstek(string? Mod, List<string>? Ipler, string? Kurum);
record SplunkResult(List<Dictionary<string, string>> Rows, List<string> Messages, long ElapsedMs);
record AppResponseResult(string Appliance, int VifgCount, int RawL4, int RawL7,
    List<L4Row> L4, List<L7Row> L7, List<string> Messages, long ElapsedMs);

record L4Row(string Vifg, string ClientIp, string ServerIp, string Port, int Hit);
record L7Row(string Vifg, string ClientIp, string ServerIp, string Url, int Hit);

// Portlar: girişte IP + port verilen satırlar (ip → portlar; yalnız bu portlar listelenir); Fqdn: FQDN / endpoint araması
record UcmdbIstek(List<string>? Ips);
record TlsTopluIstek(List<string>? Ips, int? Saat, bool? Sifresiz, bool? Fqdn = null, Dictionary<string, List<string>>? Portlar = null, bool? Giden = null, bool? Tls = null);
