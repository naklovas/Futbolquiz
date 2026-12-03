-- ---------------------------------------------------------------------------
-- WAF raporu (Waf.cs, wwwroot/waf.html): F5 sağlık kontrolü logundan (Splunk index=f5, "monitor status") okunan havuz → üye kayıtları.
-- DeltaFlow'un yazdığı tek tablo budur; WAF VIP listesi (Waf:Tablo, varsayılan dbo.wafs) kullanıcının kendi tablosudur, yalnız okunur.
-- Yeniden çalıştırmak zararsızdır. Tablo yoksa sonuç DeltaFlow'un belleğinde tutulur (uygulama yeniden başlayınca kaybolur).
-- ---------------------------------------------------------------------------
IF OBJECT_ID('dbo.DF_F5_HAVUZ_UYE') IS NULL
CREATE TABLE dbo.DF_F5_HAVUZ_UYE (
    HAVUZ        NVARCHAR(200)  NOT NULL,   -- F5 havuz adı (/Common/ atılmış); '~guncelleme~' = son güncelleme işaret satırı
    UYE_HAM      NVARCHAR(200)  NOT NULL,   -- logdaki üye (ip:port ya da node adı:port)
    UYE_IP       VARCHAR(45)    NULL,
    UYE_PORT     VARCHAR(10)    NULL,
    SON_DURUM    NVARCHAR(30)   NULL,       -- up / down / ... (en son durum değişimi)
    DEGISIM      INT            NOT NULL DEFAULT 0,
    ILK_GORULME  DATETIME2(0)   NULL,
    SON_GORULME  DATETIME2(0)   NULL,
    GUNCELLEME   DATETIME2(0)   NOT NULL DEFAULT SYSDATETIME(),
    CONSTRAINT PK_DF_F5_HAVUZ_UYE PRIMARY KEY (HAVUZ, UYE_HAM)
);
GO
