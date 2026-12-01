-- ---------------------------------------------------------------------------
-- TEK SEFERLİK: DF_DIS_ERISIM* tablolarından, dış kaynağı aslında KURUMUN KENDİ cihazı olan (ör. Horizon UAG → VDI, genel IP'li ara cihaz)
-- eski kayıtları temizler.
-- Neden: DisErisim:IcAglar'a eklenen IP / CIDR'lar YALNIZ sonraki gece taramalarında iç sayılır; daha önce yazılmış servisler tablolarda kalır
-- (rapor tüm kümülatif servisleri gösterir). Bu betik o eski kayıtları siler.
--
-- Silinen: dış kaynak IP'lerinin HEPSİ aşağıdaki listeye düşen servisler + bunların günlük (_GUN), dış IP ayrıntısı (_DETAY, _KAYNAK) ve
-- AI risk (_AI_RISK) satırları. Listede olmayan başka bir dış IP'den de erişilmiş servislere DOKUNULMAZ (onlar gerçekten dışa açık olabilir;
-- önizlemede ayrıca sayılır). İnceleme / "sorun yok" / dışlama / işlem geçmişi kayıtları silinmez.
--
-- KULLANIM: 1) Aşağıdaki @AG listesine cihazın IP'lerini (ya da CIDR) yazın — DisErisim:IcAglar'a yazdıklarınızın aynısı.
--           2) Olduğu gibi çalıştırın (@UYGULA = 0) → yalnız ne silineceğini gösterir.
--           3) Sonuç doğruysa @UYGULA = 1 yapıp yeniden çalıştırın → tek transaction içinde siler.
-- Tablo adlarınız farklıysa (DisErisim:Tablolar:*) aşağıda değiştirin. Yalnız IPv4.
-- ---------------------------------------------------------------------------
-- Önceki çalıştırmadan aynı pencerede kalan geçici tablolar ayrı bir batch'te silinir: SQL Server batch'i derlerken var olan #K'nın ESKİ
-- kolonlarını kullanır ("Invalid column name 'TOPLAM_OTURUM'" — betiğin eski sürümü aynı pencerede çalıştırıldıysa).
IF OBJECT_ID('tempdb..#AG') IS NOT NULL DROP TABLE #AG;
IF OBJECT_ID('tempdb..#K') IS NOT NULL DROP TABLE #K;
IF OBJECT_ID('tempdb..#Z') IS NOT NULL DROP TABLE #Z;
GO
SET NOCOUNT ON;
DECLARE @UYGULA BIT = 0;          -- 0 = yalnız göster, 1 = sil

DECLARE @AG TABLE (CIDR VARCHAR(50) NOT NULL);
INSERT INTO @AG (CIDR) VALUES
    ('0.0.0.0/32');               -- ÖRNEK, SİLİN: ('a.b.c.d'), ('a.b.c.0/28') ... cihazın IP'leri / blokları

-- Excel'den yapıştırılan sekme / satır sonu / bölünmez boşluk temizlenir
UPDATE @AG SET CIDR = LTRIM(RTRIM(REPLACE(REPLACE(REPLACE(REPLACE(CIDR, CHAR(9), ''), CHAR(13), ''), CHAR(10), ''), CHAR(160), '')));
DELETE FROM @AG WHERE CIDR = '';

-- IP → sayı
IF OBJECT_ID('tempdb..#AG') IS NOT NULL DROP TABLE #AG;
WITH a AS (
    SELECT CIDR AS C,
           LEFT(CIDR, CHARINDEX('/', CIDR + '/') - 1) AS IP,
           CASE WHEN CHARINDEX('/', CIDR) > 0 THEN TRY_CAST(SUBSTRING(CIDR, CHARINDEX('/', CIDR) + 1, 3) AS INT) ELSE 32 END AS N
    FROM @AG),
b AS (
    SELECT C, N, TRY_CAST(PARSENAME(IP, 4) AS BIGINT) * 16777216 + TRY_CAST(PARSENAME(IP, 3) AS BIGINT) * 65536
              + TRY_CAST(PARSENAME(IP, 2) AS BIGINT) * 256 + TRY_CAST(PARSENAME(IP, 1) AS BIGINT) AS S,
           POWER(CAST(2 AS BIGINT), 32 - N) AS BOY
    FROM a WHERE N BETWEEN 0 AND 32)
SELECT C, S - S % BOY AS BAS, S - S % BOY + BOY - 1 AS BIT
INTO #AG FROM b WHERE S IS NOT NULL;

IF EXISTS (SELECT 1 FROM @AG a WHERE NOT EXISTS (SELECT 1 FROM #AG g WHERE g.C = a.CIDR))
    SELECT 'UYARI: okunamayan satır (geçersiz IP / CIDR), atlandı' AS ne, CIDR FROM @AG a WHERE NOT EXISTS (SELECT 1 FROM #AG g WHERE g.C = a.CIDR);

-- servis başına dış kaynak IP'leri: listede mi?
-- (DIS_IP "::ffff:a.b.c.d" biçiminde de olabilir — IPv4'e indirgenir)
IF OBJECT_ID('tempdb..#K') IS NOT NULL DROP TABLE #K;
WITH k0 AS (
    SELECT k.IP, k.PORT, k.DIS_IP, k.TOPLAM_OTURUM,
           LTRIM(RTRIM(CASE WHEN k.DIS_IP LIKE '::ffff:%' THEN SUBSTRING(k.DIS_IP, 8, 45) ELSE k.DIS_IP END)) AS V4
    FROM dbo.DF_DIS_ERISIM_KAYNAK k),
k1 AS (
    SELECT *, TRY_CAST(PARSENAME(V4, 4) AS BIGINT) * 16777216 + TRY_CAST(PARSENAME(V4, 3) AS BIGINT) * 65536
              + TRY_CAST(PARSENAME(V4, 2) AS BIGINT) * 256 + TRY_CAST(PARSENAME(V4, 1) AS BIGINT) AS S
    FROM k0)
SELECT IP, PORT, DIS_IP, TOPLAM_OTURUM,
       CASE WHEN EXISTS (SELECT 1 FROM #AG g WHERE k1.S BETWEEN g.BAS AND g.BIT) THEN 1 ELSE 0 END AS CIHAZ
INTO #K
FROM k1;

IF OBJECT_ID('tempdb..#Z') IS NOT NULL DROP TABLE #Z;
SELECT d.IP, d.PORT, d.KAYNAK, d.EXE, d.SUNUCU, d.ILK_GORULME, d.SON_GORULME, d.TOPLAM_OTURUM,
       (SELECT COUNT(*) FROM #K k WHERE k.IP = d.IP AND k.PORT = d.PORT) AS DIS_IP_SAYISI
INTO #Z
FROM dbo.DF_DIS_ERISIM d
WHERE EXISTS (SELECT 1 FROM #K k WHERE k.IP = d.IP AND k.PORT = d.PORT AND k.CIHAZ = 1)
  AND NOT EXISTS (SELECT 1 FROM #K k WHERE k.IP = d.IP AND k.PORT = d.PORT AND k.CIHAZ = 0);

-- 1) Özet
SELECT 'listede okunan IP / CIDR' AS ne, COUNT(*) AS sayi FROM #AG
UNION ALL SELECT 'listedeki IP''lerden gelen kayıt (_KAYNAK satırı) — 0 ise IP''ler tabloda hiç yok, aşağıdaki 4) tabloya bakın', COUNT(*) FROM #K WHERE CIHAZ = 1
UNION ALL SELECT 'listedeki IP''lerin görüldüğü servis (IP:port)', COUNT(*) FROM (SELECT DISTINCT IP, PORT FROM #K WHERE CIHAZ = 1) x
UNION ALL SELECT 'silinecek servis (IP:port) — dış kaynağın hepsi listedeki cihaz', COUNT(*) FROM #Z
UNION ALL SELECT 'farklı sunucu (IP)', COUNT(DISTINCT IP) FROM #Z
UNION ALL SELECT 'günlük satır (_GUN)', COUNT(*) FROM dbo.DF_DIS_ERISIM_GUN g JOIN #Z z ON z.IP = g.IP AND z.PORT = g.PORT
UNION ALL SELECT 'dış IP ayrıntısı (_DETAY)', COUNT(*) FROM dbo.DF_DIS_ERISIM_DETAY t JOIN #Z z ON z.IP = t.IP AND z.PORT = t.PORT
UNION ALL SELECT 'kümülatif dış IP (_KAYNAK)', COUNT(*) FROM dbo.DF_DIS_ERISIM_KAYNAK k JOIN #Z z ON z.IP = k.IP AND z.PORT = k.PORT
UNION ALL SELECT 'AI risk satırı (_AI_RISK)', CASE WHEN OBJECT_ID('dbo.DF_DIS_ERISIM_AI_RISK') IS NULL THEN 0
              ELSE (SELECT COUNT(*) FROM dbo.DF_DIS_ERISIM_AI_RISK r JOIN #Z z ON z.IP = r.IP AND z.PORT = r.PORT) END
UNION ALL SELECT 'DOKUNULMAYAN: cihazla birlikte başka dış IP de görülen servis',
              (SELECT COUNT(*) FROM (SELECT IP, PORT FROM #K GROUP BY IP, PORT HAVING MAX(CIHAZ) = 1 AND MIN(CIHAZ) = 0) x);

-- 2) Silinecek servislerin listesi (ilk 200)
SELECT TOP (200) IP, PORT, KAYNAK, SUNUCU, ILK_GORULME, SON_GORULME, TOPLAM_OTURUM, DIS_IP_SAYISI, EXE FROM #Z ORDER BY TOPLAM_OTURUM DESC;

-- 3) Dokunulmayan karışık servisler (ilk 100): cihaz dışındaki dış IP'ler
-- (örnek olarak en çok 20 dış IP; STRING_AGG 8000 bayt sınırına takılmasın diye NVARCHAR(MAX))
SELECT TOP (100) k.IP, k.PORT, SUM(k.CIHAZ) AS cihaz_ip, SUM(1 - k.CIHAZ) AS baska_dis_ip,
       (SELECT STRING_AGG(CAST(x.DIS_IP AS NVARCHAR(MAX)), ', ')
        FROM (SELECT TOP (20) k2.DIS_IP FROM #K k2 WHERE k2.IP = k.IP AND k2.PORT = k.PORT AND k2.CIHAZ = 0 ORDER BY k2.DIS_IP) x) AS baska_dis_ip_ornek
FROM #K k GROUP BY k.IP, k.PORT HAVING MAX(k.CIHAZ) = 1 AND MIN(k.CIHAZ) = 0 ORDER BY baska_dis_ip DESC;

-- 4) TEŞHİS: en çok servise gelen dış IP'ler (UAG / ara cihaz gibi "az IP'den çok sunucuya" gelenler en üstte). Listede değilse cihaz=0.
SELECT TOP (60) DIS_IP, COUNT(*) AS servis, COUNT(DISTINCT IP) AS sunucu, SUM(TOPLAM_OTURUM) AS oturum, MAX(CIHAZ) AS listede
FROM #K GROUP BY DIS_IP ORDER BY COUNT(DISTINCT IP) DESC, SUM(TOPLAM_OTURUM) DESC;

IF @UYGULA = 1
BEGIN
    BEGIN TRY
        BEGIN TRAN;
        DELETE g FROM dbo.DF_DIS_ERISIM_GUN g JOIN #Z z ON z.IP = g.IP AND z.PORT = g.PORT;
        DELETE t FROM dbo.DF_DIS_ERISIM_DETAY t JOIN #Z z ON z.IP = t.IP AND z.PORT = t.PORT;
        DELETE k FROM dbo.DF_DIS_ERISIM_KAYNAK k JOIN #Z z ON z.IP = k.IP AND z.PORT = k.PORT;
        IF OBJECT_ID('dbo.DF_DIS_ERISIM_AI_RISK') IS NOT NULL
            DELETE r FROM dbo.DF_DIS_ERISIM_AI_RISK r JOIN #Z z ON z.IP = r.IP AND z.PORT = r.PORT;
        DELETE d FROM dbo.DF_DIS_ERISIM d JOIN #Z z ON z.IP = d.IP AND z.PORT = d.PORT;
        COMMIT;
        SELECT 'TAMAM: ' + CAST((SELECT COUNT(*) FROM #Z) AS VARCHAR(20)) + ' servis silindi.' AS sonuc;
    END TRY
    BEGIN CATCH
        IF @@TRANCOUNT > 0 ROLLBACK;
        SELECT 'HATA, hiçbir şey silinmedi: ' + ERROR_MESSAGE() AS sonuc;
    END CATCH
END
ELSE SELECT 'ÖNİZLEME: hiçbir şey silinmedi. Silmek için @UYGULA = 1 yapıp yeniden çalıştırın.' AS sonuc;
