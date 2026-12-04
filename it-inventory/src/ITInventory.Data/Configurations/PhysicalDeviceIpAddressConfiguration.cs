using ITInventory.Data.Entities;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace ITInventory.Data.Configurations;

public class PhysicalDeviceIpAddressConfiguration : IEntityTypeConfiguration<PhysicalDeviceIpAddress>
{
    public void Configure(EntityTypeBuilder<PhysicalDeviceIpAddress> builder)
    {
        builder.ToTable("PhysicalDeviceIpAddresses", "dbo");

        builder.HasKey(x => x.Id);
        builder.Property(x => x.IpAddress).HasMaxLength(50).IsRequired();
        builder.Property(x => x.Label).HasMaxLength(100);

        builder.HasOne(x => x.PhysicalDevice)
            .WithMany(d => d.AdditionalIpAddresses)
            .HasForeignKey(x => x.PhysicalDeviceId)
            .OnDelete(DeleteBehavior.Cascade);

        // Ayni adres ayni cihazda iki kez bulunmasin. Formdaki satirlar
        // elle ekleniyor, havuzdan aktarimda da ayni adres iki kez
        // secilebiliyor; ikisinde de tekrar listede gorunur bir hata olurdu.
        builder.HasIndex(x => new { x.PhysicalDeviceId, x.IpAddress }).IsUnique();

        // Havuz "bu IP zaten envanterde mi" diye bu kolonu tariyor.
        builder.HasIndex(x => x.IpAddress);
    }
}
