using ITInventory.Data;
using ITInventory.Web.Configuration;
using Microsoft.Extensions.Options;
using ITInventory.Web.Services;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;

var builder = WebApplication.CreateBuilder(args);

// Add services to the container.
// PropertyNamingPolicy = null keeps @Json.Serialize(...) output in the exact C# PascalCase
// property names (CountryId, Branch, ...) instead of the framework's camelCase default --
// the inline <script> blocks that read this JSON (branch/vendor comboboxes, company contacts)
// all reference the PascalCase names.
builder.Services.AddControllersWithViews(options =>
    {
        // Suresi dolmus bir form gonderildiginde bos bir 400 yerine giris
        // ekranina mesajla donulur; bkz. AntiforgeryRedirectFilter.
        options.Filters.Add<ITInventory.Web.Common.AntiforgeryRedirectFilter>();
    })
    .AddJsonOptions(options => options.JsonSerializerOptions.PropertyNamingPolicy = null);

builder.Services.AddDbContext<ITInventoryDbContext>(options =>
    options.UseSqlServer(builder.Configuration.GetConnectionString("ITInventory")));

// Antiforgery token'i ve kimlik cerezi Data Protection anahtariyla sifrelenir.
// Anahtar kalici bir yere yazilmazsa iki sekilde bozulur:
//
//   * IIS'te app pool kimliginin profili yuklu degilse anahtar YALNIZCA
//     BELLEKTE tutulur. Uygulama her yeniden baslatildiginda yeni anahtar
//     uretilir ve tarayicidaki eski token cozulemez:
//     "The key {...} was not found in the key ring" -- kullanici giris
//     ekranindan ileri gidemez.
//   * Birden fazla ornek (pod/sunucu) calisiyorsa her ornek kendi anahtarini
//     uretir. Istek hangi ornege duserse orada cozulemez; hata aralikli
//     gorunur ve bu yuzden teshisi zordur.
//
// Yol yapilandirmadan gelir. Bos birakilirsa .NET'in varsayilan davranisi
// korunur -- tek gelistirici makinesinde bu yeterlidir. Uretimde doldurun:
// IIS'te app pool'un yazabildigi bir klasor, OpenShift'te PVC'nin baglandigi
// /app/keys. Birden fazla ornek AYNI klasoru gormelidir.
var anahtarYolu = builder.Configuration["DataProtection:KeyPath"];
if (!string.IsNullOrWhiteSpace(anahtarYolu))
{
    Directory.CreateDirectory(anahtarYolu);
    builder.Services.AddDataProtection()
        .PersistKeysToFileSystem(new DirectoryInfo(anahtarYolu))
        // Ayni klasoru paylasan uygulamalarin anahtarlari karismasin; ayrica
        // uygulama adi degisirse eski anahtarlar okunamaz hale gelecegi icin
        // acikca sabitliyoruz.
        .SetApplicationName("ITInventory");
}

builder.Services.Configure<LdapSettings>(builder.Configuration.GetSection(LdapSettings.SectionName));
builder.Services.AddSingleton<ILdapAuthenticationService, LdapAuthenticationService>();


builder.Services.AddHttpContextAccessor();
builder.Services.AddScoped<ICurrentUserService, CurrentUserService>();
builder.Services.AddScoped<IDevicePoolService, DevicePoolService>();

builder.Services.Configure<VropsSettings>(builder.Configuration.GetSection(VropsSettings.SectionName));
builder.Services.Configure<DevLoginSettings>(builder.Configuration.GetSection(DevLoginSettings.SectionName));
builder.Services.AddMemoryCache();

// vROps kendi ic sertifikasini kullaniyor olabilir. DOGRU cozum o sertifikayi
// sunucunun guvenilen koklerine eklemek; asagidaki bayrak sadece bunun mumkun
// olmadigi kurulumlar icin ve VARSAYILAN OLARAK KAPALI.
builder.Services.AddHttpClient<IVropsService, VropsService>()
    .ConfigurePrimaryHttpMessageHandler(sp =>
    {
        var ayar = sp.GetRequiredService<IOptions<VropsSettings>>().Value;
        var handler = new HttpClientHandler();
        if (ayar.SkipCertificateValidation)
            handler.ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator;
        return handler;
    });
builder.Services.AddScoped<IActivityLogger, ActivityLogger>();

builder.Services
    .AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(options =>
    {
        options.LoginPath = "/Account/Login";
        options.AccessDeniedPath = "/Account/AccessDenied";
        options.ExpireTimeSpan = TimeSpan.FromMinutes(30);
        options.SlidingExpiration = true;
        options.Cookie.HttpOnly = true;
        options.Cookie.SameSite = SameSiteMode.Strict;
        // SameAsRequest only in Development so the plain-http launch profile still works locally --
        // everywhere else HTTPS is enforced (UseHttpsRedirection/UseHsts below) so the cookie should
        // never be sent unencrypted.
        options.Cookie.SecurePolicy = builder.Environment.IsDevelopment()
            ? CookieSecurePolicy.SameAsRequest
            : CookieSecurePolicy.Always;
    });

builder.Services.AddAuthorization(options =>
{
    options.FallbackPolicy = new AuthorizationPolicyBuilder()
        .RequireAuthenticatedUser()
        .Build();
});

var app = builder.Build();

// Configure the HTTP request pipeline.
if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Home/Error");
    // The default HSTS value is 30 days. You may want to change this for production scenarios, see https://aka.ms/aspnetcore-hsts.
    app.UseHsts();
}

// Gelistirme giris anahtari uretimde acik kalmasin. Bunu bir hatirlama
// isi olarak birakmiyoruz: ortam Development degilken bayrak aciksa
// uygulama hic baslamaz. Sessizce yok saymak daha tehlikeli olurdu --
// bayragin acik oldugunu saniriz, aslinda kapali olur ya da tersi.
{
    var devLogin = app.Services.GetRequiredService<IOptions<DevLoginSettings>>().Value;
    if (devLogin.Enabled)
    {
        if (!app.Environment.IsDevelopment())
        {
            throw new InvalidOperationException(
                "DevLogin:Enabled = true, ancak ortam Development degil (" + app.Environment.EnvironmentName + "). " +
                "Bu ayar AD/LDAP dogrulamasini tamamen devre disi birakir ve uretimde acik kalamaz. " +
                "appsettings.Development.json disindaki yapilandirmalardan kaldirin.");
        }

        app.Logger.LogWarning(
            "DEVLOGIN ACIK -- AD/LDAP dogrulamasi ATLANIYOR. dbo.YDUsers icindeki herhangi bir " +
            "kullanici adi, parola kontrolu olmadan giris yapabilir. Yalnizca gelistirme icindir.");
    }
}

app.UseHttpsRedirection();

// Baseline security response headers. No Content-Security-Policy here on purpose -- the app's
// views rely on inline <script> blocks throughout, and a CSP tight enough to matter would need
// per-page nonces to avoid breaking them; that's a larger, separate piece of work.
app.Use(async (context, next) =>
{
    context.Response.Headers.Append("X-Content-Type-Options", "nosniff");
    context.Response.Headers.Append("Referrer-Policy", "strict-origin-when-cross-origin");

    // X-Frame-Options DENY, bu uygulamanin KENDI sayfalarinin da cerceve
    // icinde acilmasini engelliyor. Topoloji ekrani yuklenen PDF'i bir
    // <iframe> icinde gosteriyor; DENY yuzunden tarayici onu reddediyor ve
    // kullanici "yukledim ama gorunmuyor" diyordu.
    //
    // O tek uc nokta icin SAMEORIGIN: kendi sayfamiz cerceveleyebilir, baska
    // siteler yine cerceveleyemez. Clickjacking korumasi geri kalan her yerde
    // DENY olarak duruyor.
    var yol = context.Request.Path;
    var topolojiOnizleme = yol.StartsWithSegments("/CountryTopology/Preview",
        StringComparison.OrdinalIgnoreCase);

    context.Response.Headers.Append("X-Frame-Options", topolojiOnizleme ? "SAMEORIGIN" : "DENY");

    await next();
});

app.UseStaticFiles();

app.UseRouting();

app.UseAuthentication();
app.UseAuthorization();

app.MapControllerRoute(
    name: "default",
    pattern: "{controller=Home}/{action=Index}/{id?}");

app.Run();
