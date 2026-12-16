-- 033_circuit_name_and_remote_site.sql
--
-- Hat kayitlarina devre adi ve karsi uc alanlarini ekler.
--
-- NEDEN:
-- Bir hatti tekil olarak adlandiracak alan yoktu; ayni tipte iki MPLS hatti
-- birbirinden ayirt edilemiyordu. Saglayiciya ariza kaydi acarken ilk
-- sorulan sey devre numarasidir ve envanterde durmasi gereken yer burasi.
--
-- RemoteSite: hattin diger ucu (veri merkezi, baska sube, saglayicinin
-- POP'u). Branch alani zaten yerel ucu tasiyor; noktadan noktaya hatlarda
-- tek basina yerel uc hattin nereye gittigini soylemiyordu.
--
-- Ikisi de istege baglidir (NULL kabul eder), mevcut kayitlar bos kalir ve
-- dogrulama onlari zorunlu tutmaz.
--
-- Idempotenttir.

SET NOCOUNT ON;

IF NOT EXISTS (SELECT 1 FROM sys.columns
               WHERE object_id = OBJECT_ID('dbo.Circuits') AND name = 'CircuitName')
BEGIN
    ALTER TABLE dbo.Circuits ADD CircuitName nvarchar(150) NULL;
    PRINT 'Circuits.CircuitName eklendi.';
END
ELSE
    PRINT 'Circuits.CircuitName zaten var.';
GO

IF NOT EXISTS (SELECT 1 FROM sys.columns
               WHERE object_id = OBJECT_ID('dbo.Circuits') AND name = 'RemoteSite')
BEGIN
    ALTER TABLE dbo.Circuits ADD RemoteSite nvarchar(255) NULL;
    PRINT 'Circuits.RemoteSite eklendi.';
END
ELSE
    PRINT 'Circuits.RemoteSite zaten var.';
GO

-- Kontrol.
SELECT TOP 20 Id, CircuitName, CircuitType, Branch, Location, RemoteSite
FROM dbo.Circuits
ORDER BY Id;
GO
