using ITInventory.Data;
using ITInventory.Data.Common;
using ITInventory.Data.Entities;
using ITInventory.Web.Common;
using ITInventory.Web.Models;
using ITInventory.Web.Models.VropsPool;
using ITInventory.Web.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace ITInventory.Web.Controllers;

/// <summary>
/// vROps/Aria havuzu: bir ulkenin datacenter'larindaki ESXi host'lari ve
/// uzerlerinde calisan VM'leri gosterir, envantere aktarimi baslatir.
///
/// Device Pool ile ayni desen: liste disaridan gelir, "envantere ekle" linki
/// ilgili formu on-doldurur. Fark, kaynagin SQL tablosu degil canli API olmasi.
/// </summary>
public class VropsPoolController : Controller
{
    private readonly IVropsService _vrops;
    private readonly ITInventoryDbContext _db;
    private readonly ICurrentUserService _currentUser;
    private readonly IActivityLogger _activityLogger;

    public VropsPoolController(IVropsService vrops, ITInventoryDbContext db,
        ICurrentUserService currentUser, IActivityLogger activityLogger)
    {
        _vrops = vrops;
        _db = db;
        _currentUser = currentUser;
        _activityLogger = activityLogger;
    }

    [HttpGet]
    public async Task<IActionResult> Index(int? countryId, bool showSystemVms = false, int vmPage = 1)
    {
        var isAdmin = User.IsAdministrator();
        var scopedCountryId = User.ScopedCountryId();

        ViewBag.IsAdmin = isAdmin;
        ViewBag.CanEdit = _currentUser.CanEdit;
        ViewBag.ShowSystemVms = showSystemVms;
        ViewBag.IsConfigured = _vrops.IsConfigured;

        // Admin her ulkeyi secebilir; digerleri yalnizca kendi ulkesini gorur.
        // Secim istekten gelse de kapsam kontrolu sorgunun icinde.
        var seciliUlkeId = isAdmin ? countryId : scopedCountryId;

        var ulkeler = await _db.VropsDatacenters
            .Where(d => d.IsActive && (isAdmin || d.CountryId == scopedCountryId))
            .Select(d => d.Country!)
            .Distinct()
            .OrderBy(c => c.DisplayName ?? c.Name)
            .ToListAsync();

        ViewBag.Countries = ulkeler;
        ViewBag.SelectedCountryId = seciliUlkeId;

        if (!seciliUlkeId.HasValue)
        {
            ViewBag.NoCountryAssigned = !isAdmin;
            return View(new List<VropsDatacenterContent>());
        }

        // Ulkenin datacenter'lari -- kapsam kosulu sorgunun icinde.
        var datacenterlar = await _db.VropsDatacenters
            .Where(d => d.CountryId == seciliUlkeId.Value
                     && d.IsActive
                     && (isAdmin || d.CountryId == scopedCountryId))
            .OrderBy(d => d.DatacenterName)
            .ToListAsync();

        if (datacenterlar.Count == 0)
        {
            ViewBag.NoDatacenterMapped = true;
            return View(new List<VropsDatacenterContent>());
        }

        var icerikler = new List<VropsDatacenterContent>();
        foreach (var dc in datacenterlar)
        {
            var icerik = await _vrops.GetDatacenterContentAsync(dc.DatacenterName, dc.ResourceKind, HttpContext.RequestAborted);
            icerikler.Add(icerik);
        }

        // "Zaten envanterde mi" isareti: ada gore eslestiriyoruz, cunku vROps
        // kimligini tutan bir alanimiz henuz yok. Aktarim calistiginda o alan
        // eklenecek ve bu kontrol ona tasinacak.
        var hostAdlari = icerikler.SelectMany(i => i.Hosts).Select(h => h.Name).Distinct().ToList();
        // VM adi VE konuk isletim sistemindeki ad, ikisi birden. Bir donem
        // "envantere ekle" baglantisi konuk adini gonderiyordu; o adla
        // kaydedilmis satirlar yalnizca VM adina bakildiginda eslesmiyor ve
        // sonsuza kadar "Not added" gorunuyordu -- kullanici da ayni makineyi
        // ikinci kez ekliyordu.
        var vmAdlari = icerikler.SelectMany(i => i.Vms)
            .SelectMany(v => new[] { v.Name, v.GuestHostName })
            .Where(a => !string.IsNullOrWhiteSpace(a))
            .Select(a => a!)
            .Distinct()
            .ToList();

        var mevcutCihazlar = await _db.PhysicalDevices
            .Where(d => hostAdlari.Contains(d.DeviceName)
                     && (isAdmin || d.CountryId == scopedCountryId))
            .Select(d => new { d.Id, d.DeviceName })
            .ToListAsync();

        var mevcutSunucular = await _db.Servers
            .Where(s => vmAdlari.Contains(s.HostName)
                     && (isAdmin || s.CountryId == scopedCountryId))
            .Select(s => new { s.Id, s.HostName })
            .ToListAsync();

        var cihazSozluk = mevcutCihazlar
            .GroupBy(x => x.DeviceName, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First().Id, StringComparer.OrdinalIgnoreCase);

        var sunucuSozluk = mevcutSunucular
            .GroupBy(x => x.HostName, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First().Id, StringComparer.OrdinalIgnoreCase);

        foreach (var icerik in icerikler)
        {
            foreach (var h in icerik.Hosts)
                if (cihazSozluk.TryGetValue(h.Name, out var cihazId)) h.ExistingPhysicalDeviceId = cihazId;

            foreach (var v in icerik.Vms)
            {
                if (sunucuSozluk.TryGetValue(v.Name, out var sunucuId))
                    v.ExistingServerId = sunucuId;
                else if (!string.IsNullOrWhiteSpace(v.GuestHostName)
                         && sunucuSozluk.TryGetValue(v.GuestHostName, out var konukId))
                    v.ExistingServerId = konukId;
            }
        }

        // Liste KIRPILMIYOR: her vCenter'in tum host'lari ve tum VM'leri
        // yukarida duruyor. Burada yalnizca VM tablosunun gosterilecek dilimi
        // seciliyor ve IP / isletim sistemi alanlari O DILIM icin cekiliyor.
        //
        // Onceki surum alanlari liste buyukse hic cekmiyor, ekranda da
        // "liste cok buyuk" yaziyordu; kullanici acisindan bu bir cozum
        // degil, kusurun aciklamasiydi. 25 satir icin 25 istek ise normal.
        const int sayfaBoyutu = PaginationExtensions.DefaultPageSize;
        if (vmPage < 1) vmPage = 1;

        foreach (var icerik in icerikler)
        {
            var gorunenler = showSystemVms
                ? icerik.Vms
                : icerik.Vms.Where(v => !v.IsSystemVm).ToList();

            icerik.HiddenSystemVmCount = icerik.Vms.Count - gorunenler.Count;
            icerik.VisibleVmCount = gorunenler.Count;

            var sirali = gorunenler
                .OrderBy(v => v.HostName)
                .ThenBy(v => v.Name)
                .ToList();

            var toplamSayfa = (int)Math.Ceiling(sirali.Count / (double)sayfaBoyutu);
            var buSayfa = toplamSayfa == 0 ? 1 : Math.Min(vmPage, toplamSayfa);

            icerik.PageVms = sirali
                .Skip((buSayfa - 1) * sayfaBoyutu)
                .Take(sayfaBoyutu)
                .ToList();

            icerik.VmPagination = new PaginationInfo
            {
                PageNumber = buSayfa,
                PageSize = sayfaBoyutu,
                TotalCount = sirali.Count,
                TotalPages = toplamSayfa,
                ParameterName = "vmPage"
            };

            await _vrops.AlanlariDoldurAsync(icerik.PageVms, HttpContext.RequestAborted);
        }

        ViewBag.SelectedCountryName = ulkeler.FirstOrDefault(c => c.Id == seciliUlkeId.Value)?.DisplayName
                                      ?? ulkeler.FirstOrDefault(c => c.Id == seciliUlkeId.Value)?.Name;

        return View(icerikler);
    }

    /// <summary>
    /// Secilen sanal makineleri DOGRUDAN Servers'a aktarir -- her biri icin
    /// form acmadan.
    ///
    /// NEDEN:
    /// Bir VM icin envantere girilen bilgilerin tamami zaten Aria'da duruyor:
    /// adi, IP'si, isletim sistemi ve uzerinde calistigi ESXi host. Tek tek
    /// form acip ayni alanlari elle doldurmak, var olan veriyi ikinci kez
    /// yazmaktan ibaretti.
    ///
    /// ESXi HOST ENVANTERDE OLMAK ZORUNDA DEGIL:
    /// Ilk surumde host Physical Devices'ta yoksa VM aktarilmiyordu, cunku
    /// sube / lokasyon / site rolu host'un kaydindan geliyor. Ama bu, fiziksel
    /// tarafi sirayla doldurmayi sanal envanterin onkosulu haline getiriyordu.
    /// Artik host adi Servers.EsxHostName alanina METIN olarak yaziliyor --
    /// bilgi Aria'da zaten var. Host envanterdeyse ayrica baglanti kuruluyor
    /// ve sube/rol ondan aliniyor; degilse o alanlar bos kaliyor ve ozet
    /// mesajinda kac kaydin boyle geldigi yaziyor.
    /// </summary>
    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> SunuculariEkle(int countryId, string[] vmIds,
        bool tumu = false, bool showSystemVms = false, int vmPage = 1)
    {
        var isAdmin = User.IsAdministrator();
        var scopedCountryId = User.ScopedCountryId();

        if (!_currentUser.CanEdit) return Forbid();

        // Kapsam kosulu sorgunun icinde: baska ulkenin vCenter'i bu yoldan
        // da okunamaz.
        var ulke = await _db.Countries.FirstOrDefaultAsync(c => c.Id == countryId
            && (isAdmin || c.Id == scopedCountryId));
        if (ulke is null) return Forbid();

        if (!tumu && (vmIds is null || vmIds.Length == 0))
            return RedirectToAction(nameof(Index), new { countryId, showSystemVms, vmPage });

        var datacenterlar = await _db.VropsDatacenters
            .Where(d => d.CountryId == ulke.Id && d.IsActive
                     && (isAdmin || d.CountryId == scopedCountryId))
            .ToListAsync();

        var istenenler = (vmIds ?? Array.Empty<string>()).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var secilenVmler = new List<VropsVmDto>();

        foreach (var dc in datacenterlar)
        {
            var icerik = await _vrops.GetDatacenterContentAsync(dc.DatacenterName, dc.ResourceKind, HttpContext.RequestAborted);

            // "Hepsini aktar" sayfadan bagimsiz calisir: ekranda gorunen 25
            // satir degil, vCenter'daki tum VM'ler. Sistem VM'leri (vCLS-...)
            // ekranda gizliyse burada da disarida kalir -- envantere girmeleri
            // gereken makineler degil.
            var aday = tumu
                ? icerik.Vms.Where(v => showSystemVms || !v.IsSystemVm)
                : icerik.Vms.Where(v => istenenler.Contains(v.VropsId));

            secilenVmler.AddRange(aday);
        }

        if (secilenVmler.Count == 0)
        {
            TempData["Error"] = "The selected virtual machines could not be read from Aria. Please refresh the list and try again.";
            return RedirectToAction(nameof(Index), new { countryId, showSystemVms, vmPage });
        }

        // IP ve isletim sistemi kaynak basina bir istek gerektiriyor ve liste
        // ekrani onlari yalnizca gosterilen sayfa icin cekiyor. Aktarilacak
        // VM'lerin alanlari burada garantiye aliniyor.
        await _vrops.AlanlariDoldurAsync(secilenVmler, HttpContext.RequestAborted);

        // Host adlarinin Physical Devices karsiliklari.
        var hostAdlari = secilenVmler.Select(v => v.HostName).Distinct().ToList();
        var hostCihazlar = await _db.PhysicalDevices
            .Where(d => hostAdlari.Contains(d.DeviceName)
                     && (isAdmin || d.CountryId == scopedCountryId))
            .ToListAsync();

        var hostSozluk = hostCihazlar
            .GroupBy(d => d.DeviceName, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);

        // Zaten envanterde olanlar: hem VM adi hem konuk adiyla bakiyoruz,
        // ikisi farkli olabiliyor.
        var adaylar = secilenVmler
            .SelectMany(v => new[] { v.Name, v.GuestHostName })
            .Where(a => !string.IsNullOrWhiteSpace(a))
            .Select(a => a!)
            .Distinct()
            .ToList();

        var mevcutAdlar = (await _db.Servers
                .Where(x => adaylar.Contains(x.HostName)
                         && (isAdmin || x.CountryId == scopedCountryId))
                .Select(x => x.HostName)
                .ToListAsync())
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        var eklenen = 0;
        var zatenVar = new List<string>();
        var hostYok = new List<string>();

        foreach (var vm in secilenVmler.OrderBy(v => v.Name))
        {
            if (mevcutAdlar.Contains(vm.Name)
                || (!string.IsNullOrWhiteSpace(vm.GuestHostName) && mevcutAdlar.Contains(vm.GuestHostName)))
            {
                zatenVar.Add(vm.Name);
                continue;
            }

            // Host envanterde VARSA sube/rol ondan gelir ve baglanti kurulur.
            // Yoksa kayit yine olusur: host ADI Aria'dan geliyor ve
            // EsxHostName alaninda duruyor.
            hostSozluk.TryGetValue(vm.HostName, out var hostCihaz);
            if (hostCihaz is null) hostYok.Add(vm.Name);

            var sunucu = new Server
            {
                CountryId = ulke.Id,
                HostName = vm.Name,
                ApplianceType = ApplianceType.Virtual,
                OperatingSystem = vm.OperatingSystem,
                EsxHostName = vm.HostName,
                LocationCategory = hostCihaz?.LocationCategory ?? LocationCategory.Local,
                SiteRole = hostCihaz?.SiteRole ?? SiteRole.Primary,
                Branch = hostCihaz?.Branch,
                HostPhysicalDeviceId = hostCihaz?.Id,
                CreatedAt = DateTime.UtcNow,
                CreatedBy = _currentUser.Username
            };

            // Sunucunun IP'si ayri bir ServerEndpoint satirinda duruyor.
            // Ayni islemde ekliyoruz ki IP'siz sunucu kaydi kalmasin.
            if (!string.IsNullOrWhiteSpace(vm.IpAddress))
            {
                sunucu.Endpoints.Add(new ServerEndpoint
                {
                    IpAddress = vm.IpAddress,
                    CreatedAt = DateTime.UtcNow,
                    CreatedBy = _currentUser.Username
                });
            }

            _db.Servers.Add(sunucu);
            mevcutAdlar.Add(vm.Name);
            eklenen++;
        }

        if (eklenen > 0)
        {
            await _db.SaveChangesAsync();
            await _activityLogger.LogAsync("Create", "Server",
                details: $"{eklenen} virtual machine(s) transferred from the Aria pool.");
        }

        var ozet = new List<string>();
        if (eklenen > 0) ozet.Add($"{eklenen} virtual machine(s) added to Servers.");
        if (zatenVar.Count > 0) ozet.Add($"{zatenVar.Count} already in inventory.");
        if (hostYok.Count > 0)
        {
            // Bu bir engel degil, bir not: kayitlar olustu ama subesiz.
            ozet.Add($"{hostYok.Count} of them have no branch or site role yet, because their ESXi host "
                   + "is not in Physical Devices. The host name is recorded; add the host and those "
                   + "fields can be completed.");
        }

        TempData[eklenen == 0 && zatenVar.Count == 0 ? "Error" : "Info"] = string.Join(" ", ozet);
        return RedirectToAction(nameof(Index), new { countryId, showSystemVms, vmPage });
    }

    /// <summary>Uzun listelerde ozet mesaji sisirmemek icin ilk birkac adi yazar.</summary>
    private static string Birlestir(List<string> adlar)
    {
        const int goster = 5;
        return adlar.Count <= goster
            ? string.Join(", ", adlar)
            : string.Join(", ", adlar.Take(goster)) + $" and {adlar.Count - goster} more";
    }

    /// <summary>
    /// Teshis ekrani: ornek VM ve host'larin HAM vROps alanlari.
    ///
    /// "Envantere ekle" formunu hangi property'den dolduracagimiza karar
    /// vermek icin vROps'un gercek alan adlari gerekiyor; bu adlar surume
    /// gore degisiyor, tahminle kodlanamiyor.
    ///
    /// Ham altyapi bilgisi oldugu icin YALNIZCA ADMIN. Ulke kapsami
    /// uygulanamiyor: alanlar ulkeye gore ayrilmiyor, ornekler vROps'un
    /// tamamindan geliyor.
    /// </summary>
    [HttpGet]
    public async Task<IActionResult> Alanlar(int ornekSayisi = 3)
    {
        if (!User.IsAdministrator()) return Forbid();

        ViewBag.IsConfigured = _vrops.IsConfigured;
        ViewBag.OrnekSayisi = Math.Clamp(ornekSayisi, 1, 10);

        var model = await _vrops.OrnekAlanlariGetirAsync(ornekSayisi, HttpContext.RequestAborted);
        return View(model);
    }
}
