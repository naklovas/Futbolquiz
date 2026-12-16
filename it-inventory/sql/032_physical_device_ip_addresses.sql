-- 032_physical_device_ip_addresses.sql
--
-- Bir fiziksel cihaza birden fazla IP adresi baglanabilmesini saglar.
--
-- NEDEN:
-- Firewall, yuk dengeleyici ve coklu bacakli cihazlarda ayni donanimin
-- birden fazla adresi var (inside / outside / DMZ / HA). Cihaz kaydinda
-- yalnizca IpAddress ve MgmtIp vardi; kalan adresler ya hic girilmiyor ya
-- da ayni cihaz ikinci, ucuncu kez acilarak envanter sisiyordu. Cihaz
-- havuzunda da o adresler sonsuza kadar "not added" gorunuyordu, cunku
-- hicbir kayitla eslesmiyorlardi.
--
-- PhysicalDevices.IpAddress ve MgmtIp KALDI:
-- Liste ekranlari, Excel ciktisi, havuz eslestirmesi ve Aria aktarimi o
-- kolonlara bakiyor. Bu tablo onlarin YERINE degil YANINA calisiyor --
-- birincil adres yine kaydin kendi IpAddress alanidir, burada yalnizca
-- ek adresler durur.
--
-- Label: adresin ne oldugunu yazmak isteyen icin serbest metin
-- ("Inside / LAN", "HA / Failover" gibi). Zorunlu degildir.
--
-- SourceZiraatYdId: adres cihaz havuzundan geldiyse kaynak tarama satiri.
-- Havuz "bu kayit zaten envanterde mi" sorusunu IP esitligine ek olarak
-- bununla da cevapliyor, boylece IP sonradan degistirilse bile satir
-- kapanmis kaliyor.
--
-- GERI DONUS:
-- Tabloyu silmek yeterlidir (DROP TABLE dbo.PhysicalDeviceIpAddresses).
-- Cihaz kayitlari ve birincil adresleri etkilenmez; yalnizca ek adresler
-- kaybolur.
--
-- Idempotenttir.

SET NOCOUNT ON;

IF OBJECT_ID('dbo.PhysicalDeviceIpAddresses', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.PhysicalDeviceIpAddresses
    (
        Id               int IDENTITY(1,1) NOT NULL,
        PhysicalDeviceId int           NOT NULL,
        IpAddress        nvarchar(50)  NOT NULL,
        Label            nvarchar(100) NULL,
        SourceZiraatYdId int           NULL,
        CONSTRAINT PK_PhysicalDeviceIpAddresses PRIMARY KEY (Id),
        CONSTRAINT FK_PhysicalDeviceIpAddresses_PhysicalDevices_PhysicalDeviceId
            FOREIGN KEY (PhysicalDeviceId) REFERENCES dbo.PhysicalDevices (Id) ON DELETE CASCADE
    );
    PRINT 'dbo.PhysicalDeviceIpAddresses olusturuldu.';
END
ELSE
    PRINT 'dbo.PhysicalDeviceIpAddresses zaten var.';
GO

-- Ayni adres ayni cihazda iki kez bulunmasin: hangi satirin dogru oldugu
-- belirsiz bir envanter uretir ve havuz eslestirmesini de ikiye boler.
IF NOT EXISTS (SELECT 1 FROM sys.indexes
               WHERE name = 'IX_PhysicalDeviceIpAddresses_PhysicalDeviceId_IpAddress'
                 AND object_id = OBJECT_ID('dbo.PhysicalDeviceIpAddresses'))
BEGIN
    CREATE UNIQUE INDEX IX_PhysicalDeviceIpAddresses_PhysicalDeviceId_IpAddress
        ON dbo.PhysicalDeviceIpAddresses (PhysicalDeviceId, IpAddress);
    PRINT 'IX_PhysicalDeviceIpAddresses_PhysicalDeviceId_IpAddress olusturuldu.';
END
ELSE
    PRINT 'IX_PhysicalDeviceIpAddresses_PhysicalDeviceId_IpAddress zaten var.';
GO

-- Havuz ekrani her acilista "bu IP envanterde mi" diye tum tabloyu tariyor.
IF NOT EXISTS (SELECT 1 FROM sys.indexes
               WHERE name = 'IX_PhysicalDeviceIpAddresses_IpAddress'
                 AND object_id = OBJECT_ID('dbo.PhysicalDeviceIpAddresses'))
BEGIN
    CREATE INDEX IX_PhysicalDeviceIpAddresses_IpAddress
        ON dbo.PhysicalDeviceIpAddresses (IpAddress);
    PRINT 'IX_PhysicalDeviceIpAddresses_IpAddress olusturuldu.';
END
ELSE
    PRINT 'IX_PhysicalDeviceIpAddresses_IpAddress zaten var.';
GO

-- Kontrol: birden fazla adresi olan cihazlar.
SELECT c.Id,
       c.DeviceName,
       c.IpAddress AS BirincilIp,
       COUNT(a.Id) AS EkAdresSayisi
FROM dbo.PhysicalDevices AS c
LEFT JOIN dbo.PhysicalDeviceIpAddresses AS a ON a.PhysicalDeviceId = c.Id
GROUP BY c.Id, c.DeviceName, c.IpAddress
HAVING COUNT(a.Id) > 0
ORDER BY c.DeviceName;
GO
