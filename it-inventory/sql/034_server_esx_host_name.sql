-- 034_server_esx_host_name.sql
--
-- Sunucu kaydina "uzerinde calistigi ESXi host'un adi" alanini ekler.
--
-- NEDEN:
-- Host bilgisi yalnizca HostPhysicalDeviceId kolonunda, yani Physical
-- Devices'a bir baglanti olarak tutuluyordu. Bunun sonucu, bir sanal
-- sunucuyu envantere almanin onkosulunun once fiziksel host'u girmek
-- olmasiydi. Oysa host adi Aria'da zaten duruyor; sanal envanteri fiziksel
-- envanterin tamamlanmasina bagli kilmanin bir sebebi yok.
--
-- Bu kolon host adini METIN olarak tutar. Host envanterdeyse baglanti da
-- kurulur ve ekran onu gosterir; degilse ekran bu adi gosterir. Host
-- sonradan Physical Devices'a eklenirse kayitlar elle baglanabilir.
--
-- Mevcut kayitlar etkilenmez: kolon NULL kabul eder ve dolduruldugunda
-- hicbir dogrulama kurali onu zorunlu saymaz.
--
-- Idempotenttir.

SET NOCOUNT ON;

IF NOT EXISTS (SELECT 1 FROM sys.columns
               WHERE object_id = OBJECT_ID('dbo.Servers') AND name = 'EsxHostName')
BEGIN
    ALTER TABLE dbo.Servers ADD EsxHostName nvarchar(255) NULL;
    PRINT 'Servers.EsxHostName eklendi.';
END
ELSE
    PRINT 'Servers.EsxHostName zaten var.';
GO

-- Mevcut kayitlarda bagli bir host varsa adini da yaziyoruz: ekran artik
-- once baglantiya, o yoksa bu kolona bakiyor; ikisinin ayni seyi soylemesi
-- host kaydi sonradan silinirse bilginin kaybolmamasini sagliyor.
UPDATE s
   SET s.EsxHostName = c.DeviceName
  FROM dbo.Servers AS s
 INNER JOIN dbo.PhysicalDevices AS c ON c.Id = s.HostPhysicalDeviceId
 WHERE s.EsxHostName IS NULL;

PRINT CONCAT('Mevcut baglantidan doldurulan: ', @@ROWCOUNT);
GO

-- Kontrol.
SELECT TOP 20 Id, HostName, EsxHostName, HostPhysicalDeviceId, Branch
FROM dbo.Servers
ORDER BY Id DESC;
GO
