-- ---------------------------------------------------------------------------
-- Kripto envanteri (Kripto.cs, wwwroot/kripto.html) — DeltaFlow YAZAR (yalnız bu DF_ tablosu). Nessus sonuçlarından çıkarılan envanterin son
-- Kripto:KayitSayisi (10) çalıştırması gzip'li JSON olarak saklanır; sayfa açılınca en sonuncusu gösterilir. Tablo adı Kripto:Tablo ile değişir.
-- doku DB'de (ConnectionStrings:Envanter) bir kez çalıştırın; yeniden çalıştırmak zararsızdır.
-- ---------------------------------------------------------------------------
IF OBJECT_ID('dbo.DF_KRIPTO_ENVANTER') IS NULL
CREATE TABLE dbo.DF_KRIPTO_ENVANTER (
    ID          INT IDENTITY(1,1) NOT NULL CONSTRAINT PK_DF_KRIPTO_ENVANTER PRIMARY KEY,
    KAPSAM      NVARCHAR(1000) NOT NULL,   -- tüm repo / DMZ asset'i / segment / IP listesi
    TARIH       DATETIME2(0)   NOT NULL DEFAULT SYSDATETIME(),
    KULLANICI   NVARCHAR(200)  NULL,
    SATIR       INT            NOT NULL,   -- sunucu × port satırı
    KESIK       BIT            NOT NULL DEFAULT 0,
    SONUC       VARBINARY(MAX) NOT NULL    -- gzip JSON {uyarilar, satirlar}
);
GO
