-- IP → ASN toplu verisi (iptoasn.com ip2asn-v4.tsv.gz). Dış erişim servisi günde bir kez TRUNCATE + yükler (DisErisimServisi/IpAsn.cs); DeltaFlow yalnız okur.
-- BAS / BIT IPv4'ün sayı karşılığı; aralıklar çakışmaz, arama: BAS <= ip ORDER BY BAS DESC (TOP 1) ve BIT >= ip.
IF OBJECT_ID('dbo.DF_IP_ASN') IS NULL
CREATE TABLE dbo.DF_IP_ASN (
  BAS     BIGINT        NOT NULL,
  BIT     BIGINT        NOT NULL,
  ASN     INT           NOT NULL,
  ULKE    NVARCHAR(10)  NULL,
  AD      NVARCHAR(300) NULL,
  YUKLEME DATETIME2(0)  NOT NULL,
  CONSTRAINT PK_DF_IP_ASN PRIMARY KEY (BAS)
);
