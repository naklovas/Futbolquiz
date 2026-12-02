using ITInventory.Data;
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

    public VropsPoolController(IVropsService vrops, ITInventoryDbContext db, ICurrentUserService currentUser)
    {
        _vrops = vrops;
        _db = db;
        _currentUser = currentUser;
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
