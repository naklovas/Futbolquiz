-- ---------------------------------------------------------------------------
-- TEK SEFERLİK: DF_DIS_ERISIM* tablolarından Zscaler (zsatunnel.exe) kaynaklı yanlış "internetten erişilen" kayıtlarını temizler.
-- Neden: Zscaler Client Connector sunucunun GİDEN trafiğini yakalayıp kendi yerel portuna yönlendiriyor; Carbon Black bunu "dışarıdan gelen" yazıyordu.
-- DisErisimServisi artık bu kayıtları almıyor (DisErisim:CbHaricSurecler); bu betik ESKİ kayıtları siler.
--
-- Silinen: KAYNAK = 'CB' (firewall kanıtı YOK) ve EXE'deki süreçlerin HEPSİ zsatunnel.exe olan servisler + bunların günlük (_GUN), dış IP ayrıntısı
-- (_DETAY, _KAYNAK) ve AI risk (_AI_RISK) satırları. Firewall'da da görülen (FW / FW+CB) servislere DOKUNULMAZ; zsatunnel'la birlikte başka süreç de
-- görülen servislere DOKUNULMAZ. İnceleme kayıtları (DF_DIS_ERISIM_INCELEME*) ve "sorun yok" kayıtları silinmez.
--
-- KULLANIM: önce olduğu gibi çalıştırın (@UYGULA = 0) → yalnız ne silineceğini gösterir, hiçbir şey silmez.
--           Sonuç doğruysa @UYGULA = 1 yapıp yeniden çalıştırın → tek transaction içinde siler.
-- Tablo adlarınız farklıysa (DisErisim:Tablolar:*) aşağıda değiştirin. SQL Server 2016+ (STRING_SPLIT).
-- ---------------------------------------------------------------------------
SET NOCOUNT ON;
DECLARE @UYGULA BIT = 0;          -- 0 = yalnız göster, 1 = sil

IF OBJECT_ID('tempdb..#Z') IS NOT NULL DROP TABLE #Z;
SELECT d.IP, d.PORT, d.EXE, d.SUNUCU, d.ILK_GORULME, d.SON_GORULME, d.TOPLAM_OTURUM
INTO #Z
FROM dbo.DF_DIS_ERISIM d
WHERE d.KAYNAK = 'CB'
  AND LOWER(d.EXE) LIKE '%zsatunnel.exe%'
  AND NOT EXISTS (SELECT 1 FROM STRING_SPLIT(REPLACE(d.EXE, ' | ', '|'), '|') s
                  WHERE LTRIM(RTRIM(s.value)) <> '' AND LOWER(LTRIM(RTRIM(s.value))) NOT LIKE '%zsatunnel.exe');

-- 1) Özet
SELECT 'silinecek servis (IP:port)' AS ne, COUNT(*) AS sayi FROM #Z
UNION ALL SELECT 'farklı sunucu (IP)', COUNT(DISTINCT IP) FROM #Z
UNION ALL SELECT 'günlük satır (_GUN)', COUNT(*) FROM dbo.DF_DIS_ERISIM_GUN g JOIN #Z z ON z.IP = g.IP AND z.PORT = g.PORT WHERE g.FW = 0
UNION ALL SELECT 'dış IP ayrıntısı (_DETAY)', COUNT(*) FROM dbo.DF_DIS_ERISIM_DETAY t JOIN #Z z ON z.IP = t.IP AND z.PORT = t.PORT WHERE t.KAYNAK = 'CB'
UNION ALL SELECT 'kümülatif dış IP (_KAYNAK)', COUNT(*) FROM dbo.DF_DIS_ERISIM_KAYNAK k JOIN #Z z ON z.IP = k.IP AND z.PORT = k.PORT
UNION ALL SELECT 'AI risk satırı (_AI_RISK)', CASE WHEN OBJECT_ID('dbo.DF_DIS_ERISIM_AI_RISK') IS NULL THEN 0
              ELSE (SELECT COUNT(*) FROM dbo.DF_DIS_ERISIM_AI_RISK r JOIN #Z z ON z.IP = r.IP AND z.PORT = r.PORT) END
UNION ALL SELECT 'DOKUNULMAYAN: zsatunnel + firewall kanıtı (FW+CB)', COUNT(*) FROM dbo.DF_DIS_ERISIM WHERE KAYNAK <> 'CB' AND LOWER(EXE) LIKE '%zsatunnel.exe%'
UNION ALL SELECT 'DOKUNULMAYAN: zsatunnel + başka süreç (yalnız CB)', COUNT(*) FROM dbo.DF_DIS_ERISIM d
              WHERE d.KAYNAK = 'CB' AND LOWER(d.EXE) LIKE '%zsatunnel.exe%' AND NOT EXISTS (SELECT 1 FROM #Z z WHERE z.IP = d.IP AND z.PORT = d.PORT);

-- 2) Silinecek servislerin listesi (ilk 200)
SELECT TOP (200) IP, PORT, SUNUCU, ILK_GORULME, SON_GORULME, TOPLAM_OTURUM, EXE FROM #Z ORDER BY TOPLAM_OTURUM DESC;

IF @UYGULA = 1
BEGIN
    BEGIN TRY
        BEGIN TRAN;
        DELETE g FROM dbo.DF_DIS_ERISIM_GUN g JOIN #Z z ON z.IP = g.IP AND z.PORT = g.PORT WHERE g.FW = 0;
        DELETE t FROM dbo.DF_DIS_ERISIM_DETAY t JOIN #Z z ON z.IP = t.IP AND z.PORT = t.PORT WHERE t.KAYNAK = 'CB';
        DELETE k FROM dbo.DF_DIS_ERISIM_KAYNAK k JOIN #Z z ON z.IP = k.IP AND z.PORT = k.PORT;
        IF OBJECT_ID('dbo.DF_DIS_ERISIM_AI_RISK') IS NOT NULL
            DELETE r FROM dbo.DF_DIS_ERISIM_AI_RISK r JOIN #Z z ON z.IP = r.IP AND z.PORT = r.PORT;
        DELETE d FROM dbo.DF_DIS_ERISIM d JOIN #Z z ON z.IP = d.IP AND z.PORT = d.PORT;
        COMMIT;
        SELECT 'TAMAM: ' + CAST((SELECT COUNT(*) FROM #Z) AS VARCHAR(20)) + ' zsatunnel servisi silindi.' AS sonuc;
    END TRY
    BEGIN CATCH
        IF @@TRANCOUNT > 0 ROLLBACK;
        SELECT 'HATA, hiçbir şey silinmedi: ' + ERROR_MESSAGE() AS sonuc;
    END CATCH
END
ELSE SELECT 'ÖNİZLEME: hiçbir şey silinmedi. Silmek için @UYGULA = 1 yapıp yeniden çalıştırın.' AS sonuc;
