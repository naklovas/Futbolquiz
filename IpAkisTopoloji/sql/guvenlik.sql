-- Güvenlik ilanları (Guvenlik.cs, wwwroot/guvenlik.html): RSS / duyuru kaynaklarından toplanan ilanlar ve AI ön eleme sonucu.
-- DeltaFlow yalnız bu tabloya yazar (doku DB). Tablo adı Guvenlik:Tablo ile değişebilir.
IF OBJECT_ID('dbo.DF_GUVENLIK_ILAN') IS NULL
BEGIN
    CREATE TABLE dbo.DF_GUVENLIK_ILAN (
        ANAHTAR   NVARCHAR(64)   NOT NULL PRIMARY KEY,  -- SHA-256(kaynak | guid / link / CVE) ilk 40 hane
        KAYNAK    NVARCHAR(100)  NOT NULL,
        BASLIK    NVARCHAR(500)  NOT NULL,
        LINK      NVARCHAR(1000) NULL,
        YAYIN     DATETIME2      NOT NULL,
        OZET      NVARCHAR(MAX)  NULL,
        CVE       NVARCHAR(2000) NULL,                  -- virgülle
        KEV       BIT            NOT NULL DEFAULT 0,    -- CISA KEV kaydı (aktif istismar)
        TOPLANMA  DATETIME2      NOT NULL DEFAULT SYSDATETIME(),
        AI_DURUM  NVARCHAR(20)   NOT NULL DEFAULT 'bekliyor',  -- bekliyor | tamam | hata
        SEVIYE    NVARCHAR(20)   NULL,                  -- kritik | yuksek | izle | ilgisiz
        AI_SONUC  NVARCHAR(MAX)  NULL,                  -- JSON (ürünler, CVE, IOC, aramalar)
        AI_TARIH  DATETIME2      NULL,
        AI_HATA   NVARCHAR(1000) NULL,
        AI_MODEL  NVARCHAR(100)  NULL
    );
    CREATE INDEX IX_DF_GUVENLIK_ILAN_YAYIN ON dbo.DF_GUVENLIK_ILAN (YAYIN DESC) INCLUDE (SEVIYE, KAYNAK);
END
GO

-- 2. aşama: ilan başına envanter taraması (olay raporu; GuvenlikTarama.cs). SONUC = olayın tamamı (JSON: sunucular, bulgular, notlar, AI yorumu).
IF OBJECT_ID('dbo.DF_GUVENLIK_OLAY') IS NULL
BEGIN
    CREATE TABLE dbo.DF_GUVENLIK_OLAY (
        ANAHTAR   NVARCHAR(64)  NOT NULL PRIMARY KEY,   -- DF_GUVENLIK_ILAN.ANAHTAR
        TARIH     DATETIME2     NOT NULL,               -- son tarama
        DURUM     NVARCHAR(20)  NOT NULL,               -- alarm | etkilenen | kontrol | temiz
        ETKILENEN INT NOT NULL DEFAULT 0,
        OLASI     INT NOT NULL DEFAULT 0,
        IOC       INT NOT NULL DEFAULT 0,
        SONUC     NVARCHAR(MAX) NULL
    );
END
GO
