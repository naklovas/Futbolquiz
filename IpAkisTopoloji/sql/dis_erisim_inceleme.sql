-- ---------------------------------------------------------------------------
-- Dış erişim inceleme + AI risk taraması — DeltaFlow YAZAR (yalnız bu DF_ tabloları), wwwroot/disinceleme.html ve diserisim.html okur.
-- sql/dis_erisim.sql'den SONRA, doku DB'de (ConnectionStrings:Envanter) bir kez çalıştırın. Yeniden çalıştırmak zararsızdır (IF OBJECT_ID).
-- Tablo adları DisErisim:Tablolar:Inceleme / IncelemeOlay / Risk ayarıyla değiştirilebilir.
-- ---------------------------------------------------------------------------

-- İncelemeye taşınan servis (IP + port başına tek kayıt; tekrar taşınırsa aynı kayda olay eklenir)
IF OBJECT_ID('dbo.DF_DIS_ERISIM_INCELEME') IS NULL
CREATE TABLE dbo.DF_DIS_ERISIM_INCELEME (
    ID              INT IDENTITY(1,1) NOT NULL CONSTRAINT PK_DF_DIS_ERISIM_INCELEME PRIMARY KEY,
    IP              VARCHAR(45)    NOT NULL,
    PORT            INT            NOT NULL,
    DURUM           NVARCHAR(30)   NOT NULL DEFAULT N'Açık',   -- Açık | İnceleniyor | Risk kabul | Yanlış alarm | Kapatıldı
    BASLIK          NVARCHAR(400)  NULL,       -- taşırken: uygulama / sunucu / kısa açıklama
    SERVIS_OZET     NVARCHAR(MAX)  NULL,       -- taşındığı andaki servis bilgileri (JSON)
    EKLEYEN         NVARCHAR(200)  NULL,
    EKLEME          DATETIME2(0)   NOT NULL DEFAULT SYSDATETIME(),
    GUNCELLEYEN     NVARCHAR(200)  NULL,
    GUNCELLEME      DATETIME2(0)   NULL,
    CONSTRAINT UQ_DF_DIS_ERISIM_INCELEME UNIQUE (IP, PORT)
);
GO

-- İncelemenin geçmişi: biriken notlar, durum değişiklikleri, AI yorumları ve AI görüşmeleri
IF OBJECT_ID('dbo.DF_DIS_ERISIM_INCELEME_OLAY') IS NULL
CREATE TABLE dbo.DF_DIS_ERISIM_INCELEME_OLAY (
    ID              INT IDENTITY(1,1) NOT NULL CONSTRAINT PK_DF_DIS_ERISIM_INCELEME_OLAY PRIMARY KEY,
    INCELEME_ID     INT            NOT NULL,
    TARIH           DATETIME2(0)   NOT NULL DEFAULT SYSDATETIME(),
    KULLANICI       NVARCHAR(200)  NULL,
    TUR             VARCHAR(20)    NOT NULL,   -- tasindi | not | durum | ai-risk | ai-exe | gorusme
    METIN           NVARCHAR(MAX)  NULL,       -- not / açıklama; görüşmede JSON [{rol, metin}]
    CONSTRAINT FK_DF_DIS_ERISIM_INCELEME_OLAY FOREIGN KEY (INCELEME_ID) REFERENCES dbo.DF_DIS_ERISIM_INCELEME (ID) ON DELETE CASCADE
);
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_DF_DIS_ERISIM_INCELEME_OLAY')
    CREATE INDEX IX_DF_DIS_ERISIM_INCELEME_OLAY ON dbo.DF_DIS_ERISIM_INCELEME_OLAY (INCELEME_ID, TARIH);
GO

-- AI'ın satır satır risk değerlendirmesi (gece otomatik ya da sayfadan; satırın bilgileri değişmedikçe yeniden sorulmaz)
IF OBJECT_ID('dbo.DF_DIS_ERISIM_AI_RISK') IS NULL
CREATE TABLE dbo.DF_DIS_ERISIM_AI_RISK (
    IP              VARCHAR(45)    NOT NULL,
    PORT            INT            NOT NULL,
    SEVIYE          VARCHAR(10)    NOT NULL,   -- kritik | yuksek | orta | dusuk
    PUAN            INT            NULL,       -- 0–100
    GEREKCE         NVARCHAR(1000) NULL,
    ONERI           NVARCHAR(500)  NULL,
    IMZA            VARCHAR(64)    NOT NULL,   -- değerlendirilen bilgilerin özeti: değişince yeniden sorulur
    MODEL           NVARCHAR(100)  NULL,
    TARIH           DATETIME2(0)   NOT NULL DEFAULT SYSDATETIME(),
    CONSTRAINT PK_DF_DIS_ERISIM_AI_RISK PRIMARY KEY (IP, PORT)
);
GO
