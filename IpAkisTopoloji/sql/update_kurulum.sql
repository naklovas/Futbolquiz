-- ---------------------------------------------------------------------------
-- Update raporu (Update.cs, wwwroot/update.html) · SAATLİK TABLOLAR
-- Kullanıcının envanter job'u saat başı doldurur, DeltaFlow YALNIZ OKUR (sayfadaki "Getir").
-- "Anlık veri getir" düğmesi bu tablolara bakmadan Splunk'ı doğrudan sorgular (yavaş).
-- Ad değişirse appsettings: "Update": { "KurulumTablosu": "...", "HostTablosu": "..." }
-- Yeniden çalıştırmak zararsızdır.
-- ---------------------------------------------------------------------------
IF OBJECT_ID('dbo.DF_UPDATE_KURULUM') IS NULL
CREATE TABLE dbo.DF_UPDATE_KURULUM (
    HOST         NVARCHAR(255)  NOT NULL,   -- Splunk host (FQDN ya da kısa ad; DeltaFlow nokta öncesini küçük harfle eşler)
    KB           VARCHAR(20)    NOT NULL,   -- KB5143580 biçiminde
    SON_KURULUM  DATETIME2(0)   NOT NULL,   -- bu KB'nin bu sunucuda son "Installation Successful" zamanı
    MESAJ        NVARCHAR(500)  NULL,       -- olay mesajı (.NET toplu güncellemesinin ayı / Windows sürümü buradan okunur)
    GUNCELLEME   DATETIME2(0)   NOT NULL DEFAULT SYSDATETIME(),
    CONSTRAINT PK_DF_UPDATE_KURULUM PRIMARY KEY (HOST, KB)
);
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_DF_UPDATE_KURULUM_KB' AND object_id = OBJECT_ID('dbo.DF_UPDATE_KURULUM'))
CREATE INDEX IX_DF_UPDATE_KURULUM_KB ON dbo.DF_UPDATE_KURULUM (KB, SON_KURULUM) INCLUDE (HOST);
GO
IF OBJECT_ID('dbo.DF_UPDATE_HOST') IS NULL
CREATE TABLE dbo.DF_UPDATE_HOST (
    HOST         NVARCHAR(255)  NOT NULL PRIMARY KEY,  -- Windows logu gönderen sunucu
    SON_LOG      DATETIME2(0)   NULL,
    GUNCELLEME   DATETIME2(0)   NOT NULL DEFAULT SYSDATETIME()
);
GO

-- ---------------------------------------------------------------------------
-- JOB ADIM 1 · Kurulumlar (Splunk, saat başı). Son 2 saat yeter (MERGE birikir).
-- İLK YÜKLEMEDE bir kez earliest=-90d ile çalıştırın (uzun sürebilir; gerekirse 10'ar günlük parçalarla).
--
--   index=wineventlog EventCode=19 earliest=-2h
--   | rex field=_raw max_match=5 "(?<kb>KB\d{6,8})"
--   | mvexpand kb
--   | eval mesaj=substr(coalesce(Message, _raw), 1, 500)
--   | stats max(_time) as t latest(mesaj) as mesaj by host kb
--   | eval son_kurulum=strftime(t, "%Y-%m-%d %H:%M:%S")
--   | table host kb son_kurulum mesaj
--
-- Sonucu bir ara tabloya (örnek #k: HOST, KB, SON_KURULUM, MESAJ) alıp:
--
--   MERGE dbo.DF_UPDATE_KURULUM AS h
--   USING (SELECT HOST, KB, MAX(SON_KURULUM) AS SON_KURULUM, MAX(MESAJ) AS MESAJ FROM #k GROUP BY HOST, KB) AS y
--     ON h.HOST = y.HOST AND h.KB = y.KB
--   WHEN MATCHED AND y.SON_KURULUM > h.SON_KURULUM THEN
--     UPDATE SET SON_KURULUM = y.SON_KURULUM, MESAJ = y.MESAJ, GUNCELLEME = SYSDATETIME()
--   WHEN MATCHED THEN UPDATE SET GUNCELLEME = SYSDATETIME()
--   WHEN NOT MATCHED THEN INSERT (HOST, KB, SON_KURULUM, MESAJ) VALUES (y.HOST, y.KB, y.SON_KURULUM, y.MESAJ);
--
-- Not: hiç yeni kurulum yoksa da "son yükleme" saatinin ilerlemesi için job sonunda
--   UPDATE TOP (1) dbo.DF_UPDATE_HOST SET GUNCELLEME = SYSDATETIME();  (ADIM 2 zaten yapar)
--
-- ---------------------------------------------------------------------------
-- GEÇMİŞ YÜKLEME (bir kez; Yama kontrol sayfası için): yalnız aylık güncellemeler, kelime süzgeciyle hızlı.
-- Ayda bir parça, geriye 6 ay (ör. earliest=-1mon@mon latest=<saatlik job'un başladığı gün>, sonra earliest=-2mon@mon latest=-1mon@mon …),
-- sonuç ADIM 1'deki MERGE ile aynı tabloya:
--
--   index=wineventlog EventCode=19 ("Cumulative Update for" OR "Quality Rollup for" OR "Quality Update for")
--   | rex field=_raw max_match=5 "(?<kb>KB\d{6,8})"
--   | mvexpand kb
--   | eval mesaj=substr(coalesce(Message, _raw), 1, 500)
--   | stats max(_time) as t latest(mesaj) as mesaj by host kb
--   | eval son_kurulum=strftime(t, "%Y-%m-%d %H:%M:%S")
--   | table host kb son_kurulum mesaj
--
-- ---------------------------------------------------------------------------
-- JOB ADIM 2 · Log gönderen sunucular (Splunk, saat başı, hızlı):
--
--   | tstats max(_time) as t where index=wineventlog earliest=-1d by host
--   | eval son_log=strftime(t, "%Y-%m-%d %H:%M:%S")
--   | table host son_log
--
-- Sonucu #h'ye (HOST, SON_LOG) alıp tabloyu değiştirin:
--
--   BEGIN TRAN;
--   DELETE dbo.DF_UPDATE_HOST;
--   INSERT dbo.DF_UPDATE_HOST (HOST, SON_LOG) SELECT HOST, MAX(SON_LOG) FROM #h GROUP BY HOST;
--   COMMIT;
-- ---------------------------------------------------------------------------
