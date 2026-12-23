-- Dış IP → netname / kurum / ülke önbelleği (RDAP, IpKurum.cs). IP bloğu başına bir satır; BAS / BIT IPv4'ün sayı karşılığı.
-- HATA dolu satır: o IP sorulamadı (BAS = BIT = IP), IpKurum:HataGun gün sonra yeniden denenir. DeltaFlow yalnız bu tabloya yazar.
IF OBJECT_ID('dbo.DF_IP_KURUM') IS NULL
CREATE TABLE dbo.DF_IP_KURUM (
  BAS     BIGINT         NOT NULL,
  BIT     BIGINT         NOT NULL,
  NETNAME NVARCHAR(200)  NULL,
  KURUM   NVARCHAR(300)  NULL,
  ULKE    NVARCHAR(10)   NULL,
  HATA    NVARCHAR(400)  NULL,
  TARIH   DATETIME2(0)   NOT NULL CONSTRAINT DF_DF_IP_KURUM_TARIH DEFAULT SYSDATETIME(),
  CONSTRAINT PK_DF_IP_KURUM PRIMARY KEY (BAS, BIT)
);
