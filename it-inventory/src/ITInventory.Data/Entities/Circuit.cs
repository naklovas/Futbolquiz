using ITInventory.Data.Common;

namespace ITInventory.Data.Entities;

/// <summary>Hat/devre envanteri (Internet, L3 MPLS, vb.).</summary>
public class Circuit : AuditableEntity
{
    public int Id { get; set; }

    public int CountryId { get; set; }
    public Country? Country { get; set; }

    /// <summary>
    /// Devrenin kendi adi / saglayicinin devre numarasi. Ariza kaydi acarken
    /// saglayicinin ilk sordugu sey budur; bu alan olmadan ayni tipte iki hat
    /// birbirinden ayirt edilemiyordu.
    /// </summary>
    public string? CircuitName { get; set; }

    public string CircuitType { get; set; } = string.Empty;
    public string? CircuitCapacity { get; set; }
    public string? Provider { get; set; }
    /// <summary>Yerel uc: hattin bu ucundaki sube. Branch bu bilgiyi tasiyor.</summary>
    public string? Branch { get; set; }
    public string Location { get; set; } = string.Empty;

    /// <summary>
    /// Karsi uc: hattin diger ucundaki yer (veri merkezi, baska sube,
    /// saglayicinin POP'u). Noktadan noktaya hatlarda tek basina Branch
    /// hattin nereye gittigini soylemiyordu.
    /// </summary>
    public string? RemoteSite { get; set; }

    public DateTime? StartDate { get; set; }
    public DateTime? EndDate { get; set; }

    public string? Notes { get; set; }
}
