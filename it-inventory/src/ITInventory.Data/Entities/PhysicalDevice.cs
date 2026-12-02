using ITInventory.Data.Common;

namespace ITInventory.Data.Entities;

/// <summary>
/// Ağ, güvenlik, ses/görüntü, depolama, yazıcı vb. fiziksel/sanal cihaz envanteri.
/// Elle girilebilir ya da ülkenin cihaz havuzundan (Ziraat_YD) seçilerek oluşturulabilir.
/// </summary>
public class PhysicalDevice : AuditableEntity
{
    public int Id { get; set; }

    public int CountryId { get; set; }
    public Country? Country { get; set; }

    public int CategoryId { get; set; }
    public DeviceCategory? Category { get; set; }

    public int? DeviceProfileId { get; set; }
    public DeviceProfileCatalog? DeviceProfile { get; set; }

    /// <summary>Cihaz havuzundan seçildiyse kaynak Ziraat_YD.Id, iz sürmek için.</summary>
    public int? SourceZiraatYdId { get; set; }

    public string DeviceName { get; set; } = string.Empty;
    public string? Brand { get; set; }
    public string? Model { get; set; }
    public ApplianceType ApplianceType { get; set; }
    public LocationCategory LocationCategory { get; set; }
    public SiteRole SiteRole { get; set; }
    public string? SoftwareVersion { get; set; }
    public string? SerialNo { get; set; }
    /// <summary>Birincil IP. Cihazin ek adresleri icin <see cref="AdditionalIpAddresses"/>.</summary>
    public string? IpAddress { get; set; }
    public string? MgmtIp { get; set; }

    /// <summary>
    /// Cihazin birincil adresi disindaki IP'leri. Firewall, yuk dengeleyici
    /// gibi coklu bacakli cihazlarda ayni donanim birden fazla adres tasir;
    /// bunlar ayri cihaz kaydi acilmadan burada toplanir.
    /// </summary>
    public ICollection<PhysicalDeviceIpAddress> AdditionalIpAddresses { get; set; } = new List<PhysicalDeviceIpAddress>();
    public string? Branch { get; set; }
    public string Location { get; set; } = string.Empty;
    public string? VendorSupplier { get; set; }
    public string? LicenceInfo { get; set; }

    public DateTime? StartOfSupportDate { get; set; }
    public DateTime? EndOfSupportDate { get; set; }
    public DateTime? EndOfLifeDate { get; set; }

    /// <summary>
    /// Ureticinin kullanim omru sonu tarihini HENUZ ACIKLAMADIGI cihazlar.
    /// Yeni cikmis donanimda bu normaldir; tarih zorunlu tutuldugunda
    /// kullanici uydurma bir tarih giriyordu ve yanlis zamanda uyari
    /// uretiyordu. Uydurma tarih, bos alandan kotudur.
    /// </summary>
    public bool EndOfLifeNotAnnounced { get; set; }

    /// <summary>
    /// Donanimin AYRI bir bakim anlasmasi yok.
    ///
    /// Lisansin destek tarihleriyle donanimin destek tarihleri farkli
    /// sozlesmelerdir ve ayri ayri takip edilir (bkz. ExpirationCheckService).
    /// Ama her cihazin ayri bir donanim anlasmasi olmuyor; o durumda bu
    /// isaretlenir ve tarihler bos birakilir.
    /// </summary>
    public bool NoSupportContract { get; set; }

    public string? Notes { get; set; }
}
