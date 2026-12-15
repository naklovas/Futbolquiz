-- ---------------------------------------------------------------------------
-- DMZ sayfası (Dmz.cs, wwwroot/dmz.html). DeltaFlow yazar / okur. Yeniden çalıştırmak zararsızdır.
--   DF_DMZ_TARAMA : son firewall zon taraması (tek satır, gzip JSON: zon × IP × oturum)
--   DF_DMZ_ZON    : hangi firewall zonunun DMZ olduğu kararı (sayfadan; karar yoksa zon adına bakılır)
-- ---------------------------------------------------------------------------
IF OBJECT_ID('dbo.DF_DMZ_TARAMA') IS NULL
CREATE TABLE dbo.DF_DMZ_TARAMA (
    ID      INT            NOT NULL PRIMARY KEY,
    VERI    VARBINARY(MAX) NOT NULL,
    TARIH   DATETIME2(0)   NOT NULL,
    GUN     INT            NULL,
    SATIR   INT            NULL,
    KAYNAK  NVARCHAR(400)  NULL
);
GO
IF OBJECT_ID('dbo.DF_DMZ_ZON') IS NULL
CREATE TABLE dbo.DF_DMZ_ZON (
    ZON          NVARCHAR(200) NOT NULL PRIMARY KEY,
    DMZ          BIT           NOT NULL,
    NOT_METNI    NVARCHAR(500) NULL,
    GUNCELLEYEN  NVARCHAR(200) NULL,
    TARIH        DATETIME2(0)  NOT NULL DEFAULT SYSDATETIME()
);
GO
