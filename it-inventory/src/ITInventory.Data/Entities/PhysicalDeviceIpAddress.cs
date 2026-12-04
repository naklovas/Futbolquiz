namespace ITInventory.Data.Entities;

/// <summary>
/// Bir fiziksel cihazin EK IP adresi. Bir cihazda birden fazla satir olabilir.
///
/// NEDEN:
/// Firewall, yuk dengeleyici ve coklu bacakli cihazlarda ayni donanimin
/// birden fazla IP'si var (inside/outside/HA/yonetim). Cihaz kaydinda
/// yalnizca IpAddress ve MgmtIp vardi; kalan adresler ya hic girilmiyor ya
/// da ayni cihaz ikinci, ucuncu kez acilarak envanter sisiriliyordu.
/// Cihaz havuzunda da o adresler sonsuza kadar "not added" gorunuyordu.
///
/// PhysicalDevices.IpAddress ve MgmtIp KALDI: liste ekranlari, Excel ciktisi,
/// havuz eslestirmesi ve Aria aktarimi o kolonlara bakiyor. Bu tablo onlarin
/// yerine degil, YANINA ek adresleri tutuyor -- birincil adres yine kaydin
/// kendi IpAddress alanidir.
/// </summary>
public class PhysicalDeviceIpAddress
{
    public int Id { get; set; }

    public int PhysicalDeviceId { get; set; }
    public PhysicalDevice? PhysicalDevice { get; set; }

    public string IpAddress { get; set; } = string.Empty;

    /// <summary>Bu adresin ne oldugu: "inside", "outside", "HA", "failover" gibi. Istege bagli.</summary>
    public string? Label { get; set; }

    /// <summary>
    /// Adres cihaz havuzundan geldiyse kaynak tarama satiri. Havuz, "bu kayit
    /// zaten envanterde mi" sorusunu IP esitligine ek olarak bu alanla da
    /// cevapliyor; IP sonradan degistirilse bile satir kapanmis kaliyor.
    /// </summary>
    public int? SourceZiraatYdId { get; set; }
}
