# ZFG Inventory — Teknik Rehber

Bu belge sistemi **kuran, yayına alan ve geliştiren** ekip içindir. Ülke
kullanıcılarına yönelik kullanım kılavuzu ayrıdır (ZFG Inventory User Guide).

İçindekiler:

1. [Sistem neyden oluşuyor](#1-sistem-neyden-olusuyor)
2. [Gereksinimler ve derleme](#2-gereksinimler-ve-derleme)
3. [Yapılandırma](#3-yapilandirma)
4. [Veritabanı ve şema değişiklikleri](#4-veritabani-ve-sema-degisiklikleri)
5. [Kimlik doğrulama, roller, ülke kapsamı](#5-kimlik-dogrulama-roller-ulke-kapsami)
6. [Entegrasyonlar](#6-entegrasyonlar)
7. [Veri modelinde bilinmesi gereken kararlar](#7-veri-modelinde-bilinmesi-gereken-kararlar)
8. [Dağıtım](#8-dagitim)
9. [Sorun giderme](#9-sorun-giderme)
10. [Güvenlik kuralları](#10-guvenlik-kurallari)
11. [Dosya haritası](#11-dosya-haritasi)

---

## 1. Sistem neyden oluşuyor

Çözüm (`ITInventory.sln`) dört projeden oluşur:

| Proje | Ne yapar |
|---|---|
| `src/ITInventory.Web` | ASP.NET Core 9 MVC uygulaması. Tüm ekranlar, kimlik doğrulama, entegrasyonlar. |
| `src/ITInventory.Data` | EF Core modelleri, `ITInventoryDbContext`, entity yapılandırmaları, seed verisi. |
| `src/ITInventory.ExpirationNotifier` | Lisans/destek bitiş tarihleri için e-posta bildirimi. Windows Service olarak da, konsol uygulaması olarak da çalışır. |
| `src/ITInventory.MailTemplatePreview` | Bildirim e-postasının şablonunu tarayıcıda görmek için geliştirme aracı. Yayına alınmaz. |

Arayüz: Razor view + Tailwind (CDN) + sade JavaScript. SPA çatısı, build adımı,
npm bağımlılığı **yok** — `dotnet build` yeterlidir.

## 2. Gereksinimler ve derleme

- .NET 9 SDK
- SQL Server (uygulama tabloyu kendisi oluşturmaz, bkz. bölüm 4)
- AD/LDAP erişimi (giriş için), vROps/Aria erişimi (Aria Pool ekranı için)

```
dotnet build
dotnet run --project src/ITInventory.Web
```

**Razor dosyaları derleme anında DLL'e gömülür.** Bir `.cshtml` değiştirdiyseniz
yayındaki uygulamada görmek için **yeniden derleyip uygulamayı yeniden
başlatmanız** gerekir; dosyayı sunucuda değiştirmek hiçbir şey yapmaz. Bu, "pull
yaptım ama ekran aynı geldi" şikâyetinin en sık sebebidir.

## 3. Yapılandırma

Tüm ayarlar `src/ITInventory.Web/appsettings.json` içindedir; **sırlar oraya
yazılmaz** (bkz. bölüm 10). Ortam değişkeniyle geçersiz kılma .NET'in standart
kuralıyla çalışır: `Bölüm__Alan`, örneğin `Vrops__Password`.

### Veritabanı bağlantısı

```json
"ConnectionStrings": {
  "ITInventory": "Server=...;Database=ITInventory;Trusted_Connection=True;"
}
```

Dizede `Encrypt=True;TrustServerCertificate=False;` de bulunmalıdır — SQL
sunucusunun sertifikası doğrulanmadan şifreli bağlanmak, şifrelememekten çok
daha iyi değildir.

İki seçenek:

- **Windows kimlik doğrulaması** (yukarıdaki gibi): IIS'te Application Pool
  kimliğine SQL'de yetki verin. Parola hiçbir yerde durmaz, tercih edilen yol budur.
- **SQL kimlik doğrulaması**: bağlantı dizesinin tamamını
  `ConnectionStrings__ITInventory` ortam değişkeniyle verin. Parolayı
  `appsettings.json`'a yazmayın.

> IIS'te **makine seviyesi** ortam değişkenine güvenmeyin — servis yöneticisi
> ortamı açılışta önbelleğe alır. **Application Pool** ortam değişkenini kullanın.

### LDAP (`Ldap`)

Tek domain (eski biçim, hâlâ çalışır):

```json
"Ldap": {
  "Domain": "fintek.local",
  "Servers": [ "fintek.local" ],
  "Port": 636,
  "UseSsl": true
}
```

Birden fazla domain (`Domains` doluysa tekil alanlar yok sayılır):

```json
"Ldap": {
  "Domains": [
    {
      "Name": "fintek.local",
      "Servers": [ "fintek.local" ],
      "Port": 636, "UseSsl": true,
      "AuthType": "Negotiate"
    },
    {
      "Name": "ZFGISTIRAK",
      "Servers": [ "dc01.zfgistirak.local" ],
      "Port": 636, "UseSsl": true,
      "AuthType": "Ntlm"
    }
  ]
}
```

- **Sıra önemlidir.** Kullanıcı adını domainsiz yazdığında domainler bu sırayla
  denenir, ilk kabul eden kazanır. Ana domaini başa koyun.
- `AuthType` neden gerekiyor: ormanlar arası güven varken `Negotiate` önce
  Kerberos'u dener ve Kerberos'ta **istemci** karşı ormanın KDC'sine kendi
  ulaşmak zorundadır (port 88). O yol kapalıysa trust'a rağmen doğrulama
  başarısız olur. `Ntlm`'de doğrulamayı kendi domain controller'ımız güven
  kanalı üzerinden iletir; uygulama sunucusunun karşı ormana erişimi gerekmez.
  **Erişilemeyen ama güven ilişkisi olan domain için doğru seçim `Ntlm`'dir.**
- `Servers` boşsa `Name` DNS üzerinden çözülür. Erişilemeyen bir DC listedeyse
  giriş gecikir — ulaşılabilir DC'yi yazın.

İlgili kod: `Configuration/LdapSettings.cs`, `Services/LdapAuthenticationService.cs`.

### vROps / Aria (`Vrops`)

```json
"Vrops": {
  "Host": "aria.example.local",
  "AuthSource": "",
  "SkipCertificateValidation": false,
  "CacheMinutes": 5,
  "DetailLimit": 400
}
```

Kullanıcı adı ve parola **yalnızca** ortam değişkeninden:
`Vrops__Username`, `Vrops__Password`.

- **`AuthSource` boş bırakılır.** Bu kurulumda yerel hesaplar, `authSource`
  alanı istek gövdesine **hiç konulmadığında** kabul ediliyor; `"Local"` yazmak
  HTTP 401 döndürüyor. Boş string de yetmez, alanın tamamen yok olması gerekir —
  bunu `VropsService.TokenAlAsync` hallediyor. Yalnızca vROps'ta tanımlı bir AD
  kaynağı kullanacaksanız o kaynağın adını yazın.
- `SkipCertificateValidation` **varsayılan false ve öyle kalmalı.** vROps
  self-signed sertifika kullanıyorsa doğru çözüm o sertifikayı uygulama
  sunucusunun güvenilen köklerine eklemektir; bu bayrak araya giren birinin
  bağlantıyı dinleyebilmesi demektir.
- `DetailLimit`: IP / işletim sistemi / model gibi alanlar **kaynak başına bir
  istek** gerektiriyor. Bu sınırın üzerindeki listelerde o alanlar çekilmez ve
  ekran sebebini yazar (1678 VM = 1678 istek, ekran kullanılamaz hale gelir).

### Data Protection anahtarları (`DataProtection:KeyPath`)

```json
"DataProtection": { "KeyPath": "D:\\ITInventory\\keys" }
```

Antiforgery token'ı ve kimlik çerezi bu anahtarla şifrelenir. **Üretimde
doldurulması zorunludur.** Boş bırakılırsa .NET'in varsayılan davranışı geçerli
olur ve iki şekilde bozulur:

- IIS'te app pool kimliğinin profili yüklü değilse anahtar **yalnızca bellekte**
  tutulur. Uygulama her yeniden başlatıldığında yeni anahtar üretilir,
  tarayıcıdaki eski token çözülemez ve log'a
  `The key {...} was not found in the key ring` düşer. Kullanıcı giriş
  ekranından ileri gidemez.
- Birden fazla örnek (pod/sunucu) çalışıyorsa her örnek kendi anahtarını üretir.
  İstek hangi örneğe düşerse orada çözülemez; hata **aralıklı** görünür, bu
  yüzden teşhisi zordur.

Kurallar: klasöre uygulamanın **yazma** yetkisi olmalı, klasör yeniden
başlatmalardan sağ çıkmalı ve birden fazla örnek **aynı** klasörü görmelidir.
OpenShift'te değer `/app/keys`'tir ve `pvc-dataprotection-keys.yaml` ile gelen
kalıcı diske bağlanır (`configmap-web.yaml` içinde ayarlı).

### Geliştirme girişi (`DevLogin`)

```json
"DevLogin": { "Enabled": true }
```

AD/LDAP doğrulamasını **tamamen** atlar: `dbo.YDUsers` içindeki herhangi bir
kullanıcı adı, parola kontrolü olmadan giriş yapar. Yalnızca
`appsettings.Development.json` içinde bulunmalıdır. Ortam `Development`
değilken bayrak açıksa **uygulama hiç başlamaz** (`Program.cs`) — unutulmaya
bırakılmamıştır.

### E-posta (Notifier, `Smtp`)

`Smtp:Enabled` false ya da `Smtp:Host` boş/`CHANGE_ME` ise servis gerçek mail
göndermez, göndereceği maili **loglar**. Relay bilgileri girilip `Enabled` true
yapıldığında kod değişikliği gerekmeden gerçek gönderime geçer.

## 4. Veritabanı ve şema değişiklikleri

**Bu bölümü atlamayın.**

Uygulama açılışta `Database.Migrate()` **çağırmaz**. Şema, `sql/` altındaki
numaralı betiklerle **elle** uygulanır. EF Core migration'ları
`20260814110131_AddSiteRoleAndCountryTopology` tarihinde durmuştur; o tarihten
sonraki değişiklikler (`sql/024` ve sonrası) elle yazılmış, idempotent
betiklerdir. Dolayısıyla:

- `dotnet ef database update` **kullanmayın** — modeldeki son değişiklikleri
  içermez, eksik şema üretir.
- Yeni bir ortam kurarken betikleri **numara sırasıyla** çalıştırın.
- Betiklerin tamamı idempotenttir; ikinci kez çalıştırmak zarar vermez.
- Model değiştirip `dotnet ef migrations add` çalıştırırsanız 024 sonrası tüm
  farklar tek bir migration'da birikmiş görünür. Bu beklenen durumdur; üretime
  yine elle yazılmış betik gider. (Yazdığınız betiğin doğruluğunu bu şekilde
  **karşılaştırma amacıyla** kontrol etmek iyi bir pratiktir: scaffold edilen
  migration ile betiğinizin aynı şeyi yaptığını görün, sonra migration'ı silin.)

Betiklerin tam listesi ve ne yaptıkları: `sql/README.md`. En son eklenenler:

| Betik | Ne yapar |
|---|---|
| `024` | `VropsDatacenters` tablosu + Cezayir test kullanıcısı |
| `025` | `VropsDatacenters.ResourceKind` (vCenter kapsamına geçiş) |
| `026` | vCenter → ülke eşleme adayları |
| `027` | `YDUsers.Domain` + `(Username, Domain)` tekil indeksi |
| `028` | Mevcut kullanıcılara varsayılan domain yazma |
| `029` | `Licenses.IsPerpetual`, `PhysicalDevices.EndOfLifeNotAnnounced`, `PhysicalDevices.NoSupportContract` |
| `030` | `CompanyRoles` tablosu (firmada çoklu rol) + mevcut firmaların aktarımı |
| `031` | Katalog'a "Video Konferans Sistemi" profili |

### Uygulamanın oluşturmadığı tablo

`dbo.Ziraat_YD` — Nessus/Tenable senkronizasyon servisi tarafından beslenir.
Uygulama yalnızca okur. Test ortamınızda yoksa sadece **Cihaz Havuzu** modülü
çalışmaz, diğer modüller etkilenmez.

## 5. Kimlik doğrulama, roller, ülke kapsamı

Giriş iki aşamalıdır ve **ikisi de** gereklidir:

1. AD/LDAP bind (bölüm 3'teki `Ldap` ayarı).
2. Kullanıcının `dbo.YDUsers` içinde **tanımlı ve aktif** olması. Her AD
   kullanıcısı sisteme giremez.

Roller `dbo.YDRoles` / `dbo.YDUserRoles` üzerinden verilir
(`ITInventory.Data/Common/RoleNames.cs`):

| Rol | Yetki |
|---|---|
| `admin` | Tüm ülkeler, yönetim ekranları, Excel içe/dışa aktarma |
| `country_manager` | Kendi ülkesi, kayıt ekleme/düzenleme |
| `country_view_only` | Kendi ülkesi, yalnızca görüntüleme |

Kullanıcının ülkesi `YDUsers.RepositoryName` alanından gelir ve **admin hariç**
tüm veri sorguları buna göre filtrelenir.

**Çoklu domain notu:** `YDUsers` üzerindeki tekil indeks artık
`(Username, Domain)` şeklindedir. `Domain` kolonu boş olan eski kayıtlar
listedeki **ilk** domaine ait sayılır. Bu ayrım bir yetki meselesidir:
`ali@fintek.local` ile `ali@ZFGISTIRAK` farklı kişilerdir ve tek kayda
düşmemelidirler.

**Excel içe/dışa aktarma yalnızca admin'e açıktır.** Tek bir dosya yüzlerce
kaydı bir anda oluşturup değiştirebildiği için bilinçli olarak merkezde
tutulmuştur; ülke kullanıcısı bu düğmeleri hiç görmez.

## 6. Entegrasyonlar

### 6.1 Aria Operations (vROps) — "Aria Pool" ekranı

Canlı REST API'den okur, veritabanına kopyalamaz. Kullanılan uç noktalar:

```
POST /suite-api/api/auth/token/acquire      → token
GET  /suite-api/api/resources?resourceKind= → kaynak listesi
GET  /suite-api/api/resources/{id}/relationships?relationshipType=PARENT|CHILD
GET  /suite-api/api/resources/{id}/properties
GET  /suite-api/api/adapters                → vCenter örnekleri
```

Yetkilendirme başlığı: `Authorization: vRealizeOpsToken <token>`.

Bilinmesi gerekenler:

- **`relationshipType=DESCENDANT` bu sürümde desteklenmiyor** (HTTP 400). Host
  bulma işi `HostSystem`'e varana kadar `CHILD` ilişkisinde sınırlı derinlikte
  (`EnFazlaDerinlik = 6`) dolaşarak yapılıyor; döngülere karşı görülen kaynaklar
  bir kümede tutuluyor.
- **Ülke ayrımı vCenter üzerindendir**, datacenter üzerinden değil. Eşleme
  `dbo.VropsDatacenters` tablosundadır. *Tablo adı yanıltıcıdır* — `025`'ten
  beri vCenter adı ve `ResourceKind` tutar; yeniden adlandırılması bekleyen bir
  iştir.
- VMware Tools kurulu değilse `summary|guest|*` özellikleri **`"none"` metnini**
  döndürür (boş değil). `config|guestFullName` yine de gelir. Alan okuma kodu
  `"none"`, `"unknown"`, `"n/a"` gibi değerleri boş sayar.
- Bir alanda birden fazla IP gelebilir; ilk kullanılabilir IPv4 seçilir,
  `169.254.*` ve `127.*` elenir.
- Kimlik hatası (401/403) **5 dakika önbelleğe alınır**, böylece yanlış parola
  her sayfa açılışında hesabı kilitlemeye çalışmaz. Başarılı girişte temizlenir.
- **Teşhis ekranı:** `Aria Pool → Aria Fields` (yalnızca admin). vROps'un ham
  alan adlarını örnek kaynaklar üzerinden gösterir. Sürümler arasında alan
  adları değiştiği için, form eşlemesi yaparken tahmin yerine buraya bakın.

İlgili kod: `Services/VropsService.cs`, `Controllers/VropsPoolController.cs`.

### 6.2 Nessus/Tenable — "Cihaz Havuzu" ekranı

`dbo.Ziraat_YD` tablosundaki tarama sonuçlarını ülkeye göre listeler ve tek
tıkla envantere aktarır. Aktarımda cihazın kategorisi
`dbo.DeviceProfileCatalog` üzerinden belirlenir: taramanın bildirdiği
`DeviceProfile` metni, katalogdaki `ProfileName` ile **birebir** eşleşmelidir.

- Katalogda karşılığı olmayan bir profil adı hiçbir kategoriye eşlenemez;
  o cihazlar havuzda doğru kategoriye düşmez.
- `ProfileName` **değiştirilmemelidir** (kaynak sistemin değeri).
  `DisplayName` yalnızca ekranda görünen etikettir.
- Kategori eşlemesi: `Yönetim → Cihaz Profilleri` (admin).

## 7. Veri modelinde bilinmesi gereken kararlar

Bu başlıklar "neden böyle" sorusunu önceden cevaplar:

- **Firma rolleri.** `Companies.CompanyType` tek değer tutar ve
  `(Name, CountryId)` tekildir — aynı firmayı her rol için ayrı kayıt olarak
  açmak mümkün değildir. Roller `dbo.CompanyRoles` tablosundadır; `CompanyType`
  kolonu **silinmedi**, rol kümesinin ilk değerini tutmaya devam ediyor (eski
  raporlar o kolona bakıyor). `Roles` boş gelirse kod `CompanyType`'a düşer,
  yani betik çalıştırılmadan da ekran bozulmaz.
- **Şube (Branch) ve Lokasyon (Location).** `Branch` yöneticinin tanımladığı
  `dbo.Locations` listesinden gelen açılır listedir; `Location` o şubenin
  içindeki yeri anlatan serbest metindir. Felaket kurtarma ayrımı bu ikisiyle
  değil **`SiteRole`** (`Primary` / `DisasterRecovery`) ile yapılır.
  `LocationCategory = Turkiye` seçilince `Branch` otomatik "Esenyurt Veri
  Merkezi" olur ve kilitlenir; `Cloud` seçilince boşalır ve zorunlu olmaktan
  çıkar.
- **Karşılığı olmayan zorunlu tarihler.** Dört tarih alanı da zorunluydu; ama
  yeni çıkmış bir cihazın yayımlanmış EOL tarihi, süresiz bir lisansın bitiş
  tarihi, ayrı bakım anlaşması olmayan donanımın destek tarihleri **yoktur**.
  Alanı sadece opsiyonel yapmak yetmezdi, çünkü boş tarih "henüz girilmedi" ile
  "hiç yok" arasını ayırt ettirmez. Bu yüzden üç bayrak var: `IsPerpetual`,
  `EndOfLifeNotAnnounced`, `NoSupportContract`. Bayrak ile tarihin birlikte
  dolu olması da reddedilir — kayıt kendi kendisiyle çelişemez.
- **Cihaz profili.** Kategoriden daha dar bir ifadedir ("Video Conference
  System" → Audio/Video). Formda kategoriye göre süzülür, opsiyoneldir ve
  kategoriyle çelişen bir profil sunucu tarafında reddedilir.
- **Birden çok alanı ilgilendiren kurallar** `IValidatableObject.Validate()`
  içinde durur, controller'da değil. ASP.NET Core bu doğrulamayı alan bazlı
  doğrulama başarısızsa **atlar**; kayıt yalnızca `ModelState.IsValid` iken
  yazıldığı için bu güvenlidir, ama yeni kural eklerken bilin.

## 8. Dağıtım

### IIS (Windows)

1. `dotnet publish -c Release`
2. Siteyi publish çıktısına yöneltin, **ASP.NET Core Hosting Bundle** kurulu olmalı.
3. Application Pool: .NET CLR sürümü **No Managed Code**, kimliği SQL'de yetkili
   bir hesap (Windows kimlik doğrulaması kullanıyorsanız).
4. Ortam değişkenlerini **Application Pool** seviyesinde verin.

`HTTP Error 403.14 - Forbidden` alıyorsanız site publish çıktısına değil, proje
klasörüne bakıyordur ya da Hosting Bundle kurulu değildir.

### OpenShift — KULLANILMIYOR

`openshift/` klasörü ve kökteki `Dockerfile` Ağustos 2026'da, konteyner
dağıtımı gündemdeyken eklendi (`3ac2463`). **Plan ertesi gün iptal edildi**
ve uygulama kodundaki karşılıkları geri alındı (`f34c979`): health check uç
noktaları, forwarded-headers desteği ve Data Protection anahtar kalıcılığı.
Manifest dosyaları "kodu etkilemiyor" gerekçesiyle repoda bırakıldı.

Sonuç: **bu klasör olduğu gibi çalışmaz.** `deployment-web.yaml` içindeki
probe'lar `/healthz/ready` ve `/healthz/live` adreslerine bakıyor, uygulamada
böyle uç noktalar yok; pod hazır duruma geçmez. Sistem bugün **IIS üzerinde**
çalışıyor ve desteklenen yol budur.

OpenShift bir gün yeniden gündeme gelirse geri getirilmesi gerekenler:

1. Health check uç noktaları (`f34c979` commit'i silinen `DatabaseHealthCheck`
   sınıfını içerir, oradan geri alınabilir).
2. `UseForwardedHeaders` — route/ingress arkasında şema ve istemci IP'si doğru
   görünsün diye.
3. Data Protection yolu — bu madde **geri getirildi**, çünkü OpenShift'e özgü
   değildi (bkz. bölüm 3; `configmap-web.yaml` içinde `/app/keys` olarak ayarlı).

O iptalin bıraktığı iz, bugün IIS'te `The key {...} was not found in the key
ring` hatası olarak geri döndü: anahtar kalıcılığı OpenShift işinin parçası
sanılıp silinmişti, oysa her ortamda gerekliydi. Konteyner planı tekrar iptal
edilirse klasörü silmek, yanıltıcı biçimde bırakmaktan iyidir.

### Güvenlik başlıkları

`Program.cs` her yanıta `X-Content-Type-Options`, `Referrer-Policy` ve
`X-Frame-Options` ekler. `X-Frame-Options: DENY` **aynı kaynaktan** çerçevelemeyi
de engeller; topoloji ekranı yüklenen PDF'i kendi sayfasında `<iframe>` ile
gösterdiği için **yalnızca** `/CountryTopology/Preview` yolunda `SAMEORIGIN`
dönülür. Yeni bir önizleme ekranı eklerseniz aynı istisnayı yazmanız gerekir,
yoksa çerçeve boş görünür.

Content-Security-Policy **bilerek yok**: view'lar baştan sona satır içi
`<script>` kullanıyor, anlamlı sıkılıkta bir CSP sayfa başına nonce ister. Bu
ayrı ve daha büyük bir iştir.

## 9. Sorun giderme

| Belirti | Sebep / çözüm |
|---|---|
| Pull yaptım, ekran değişmedi | `.cshtml` derlemeye gömülür → yeniden derleyin **ve** uygulamayı yeniden başlatın |
| `HTTP Error 403.14` | IIS yanlış klasöre bakıyor ya da Hosting Bundle yok |
| Girişte "Unable to reach the authentication server" | DC'ye 636 kapalı. Önce `Test-NetConnection <dc> -Port 636` ile doğrulayın; DNS ve ICMP çalışırken TCP 636 kapalı olabilir |
| Trust var ama karşı domain doğrulanmıyor | `AuthType: "Ntlm"` yapın ve `Servers` listesine **ulaşılabilir** DC'yi yazın (bölüm 3) |
| vROps `HTTP 401` | `Vrops__Username` / `Vrops__Password` ortam değişkeni okunmamış olabilir; `AuthSource` doluysa boşaltın |
| vROps `HTTP 400 ... DESCENDANT ... invalid` | Eski derleme çalışıyor. Durdurun, `dotnet clean`, derleyin, yeniden başlatın |
| Aria listesinde IP/OS boş | `DetailLimit` aşılmış olabilir — ekran sebebini yazar; sınırı artırın ya da filtreleyin |
| Sertifika hatası (vROps) | Sertifikayı sunucunun güvenilen köklerine ekleyin. `SkipCertificateValidation` son çaredir |
| Aria'dan aktarılan sunucu "Not added" kalıyor | 2026-11 öncesi sürümde VM adı ile konuk adı karışıyordu; güncel sürümde düzeltildi |
| Topoloji PDF'i boş görünüyor | `X-Frame-Options` istisnası (bölüm 8). Visio/draw.io dosyaları hiçbir tarayıcıda önizlenemez, bu normaldir |
| `The key {...} was not found in the key ring` | `DataProtection:KeyPath` boş. Anında çözüm: tarayıcıda sitenin çerezlerini silin. Kalıcı çözüm: bölüm 3'teki ayarı doldurun |
| Sayfa dışarıdan `ERR_CONNECTION_RESET`, sunucu içinden çalışıyor | Kestrel yalnızca loopback'e bağlanmış (`localhost`/`127.0.0.1`) ya da HTTP/HTTPS uyuşmazlığı. Bölüm 9.1 |
| SQL'de "kolon yok" hatası | `sql/` betiklerinden biri çalıştırılmamış. Sırayla uygulayın (bölüm 4) |

### 9.1 Sunucu içinden çalışıyor, dışarıdan açılmıyor

Sırayla kontrol edin:

1. **Kestrel neyi dinliyor?** Sunucuda `netstat -ano | findstr :<port>`.
   `127.0.0.1:<port>` yazıyorsa yalnızca loopback dinleniyordur, dışarıdan
   erişilemez. `0.0.0.0:<port>` olmalı. `dotnet run` ile çalıştırıyorsanız
   `--urls http://0.0.0.0:<port>` verin ya da `ASPNETCORE_URLS` ayarlayın.
   IIS arkasında bu sorun oluşmaz.
2. **Şema uyuşuyor mu? (en sık sebep)** Uygulama `UseHttpsRedirection()` ve
   (Development dışında) `UseHsts()` kullanıyor. `http://sunucu:5000/...`
   isteği `302` ile `https://sunucu/...` adresine yönlendirilir — **port
   düşer, 443'e gidilir**. 443'te dinleyen yoksa tarayıcı bağlantıyı
   kurulmamış/sıfırlanmış görür. Ölçülmüş davranış:

   ```
   $ curl -i http://127.0.0.1:5095/Account/Login
   HTTP/1.1 302 Found
   Location: https://127.0.0.1/Account/Login
   ```

   Çözüm: ya sunucuya HTTPS dinleyicisi koyun (önerilen; IIS/reverse proxy
   üzerinde sertifika), ya da düz HTTP ile test edecekseniz uygulamayı
   `ASPNETCORE_ENVIRONMENT=Development` ile çalıştırın. Bir kez HSTS gören tarayıcı `http://` yazsanız
   bile kendiliğinden `https://` dener — bu durumda sorun sunucuda değil
   tarayıcının hafızasındadır. Test için **gizli pencere** kullanın.
   Düz HTTP portuna `https://` ile bağlanmak da aynı hatayı verir.
3. **Güvenlik duvarı.** Sunucuda porta gelen bağlantıya izin verin
   (`New-NetFirewallRule -DisplayName "ZFG Inventory" -Direction Inbound
   -LocalPort <port> -Protocol TCP -Action Allow`). Başka bir makineden
   `Test-NetConnection <sunucu> -Port <port>` ile doğrulayın: `TcpTestSucceeded`
   False ise sorun ağdadır, uygulamada değil.
4. **Araya giren cihaz.** Kurum içi proxy/IPS kurulmuş bağlantıyı RST ile
   kapatabilir. Yukarıdaki üç madde temizse ağ ekibine `TcpTestSucceeded`
   çıktısıyla gidin.

## 10. Güvenlik kuralları

Bu kurallar kod taramasından (Fortify) geçmek için konuldu, kozmetik değiller:

- **Ülke kapsamı sorgunun İÇİNDE olacak.** `FindAsync` ile kaydı çekip sonra
  yetki bakmak yetmez; `FirstOrDefaultAsync(x => x.Id == id && (isAdmin || x.CountryId == scopedCountryId))`
  deseni kullanılır. Statik analiz dataflow kuralı bunu arar.
- **Formdan gelen foreign key doğrudan INSERT/UPDATE'e gitmez.** Varlık kontrolü
  (`AnyAsync`) yetmez, çünkü `AnyAsync` bool döner — yazılacak id, yetkili
  sorgunun **döndürdüğü satırdan** alınır (`country.Id`).
- **Sır `appsettings.json`'a yazılmaz.** Dosya kaynak kontrolüne, yedeklere ve
  publish çıktısına gider; tarama bunu "Hardcoded Password" olarak raporlar ve
  haklıdır. Parolalar ortam değişkeninde (bölüm 3).
- **`DevLogin` üretime gitmez** — ortam Development değilken uygulama başlamaz.
- Chat/mail yoluyla paylaşılmış bir servis parolası **değiştirilmiş sayılmaz**;
  rotasyon isteyin.

## 11. Dosya haritası

| Ne arıyorsunuz | Nerede |
|---|---|
| Giriş / LDAP | `Web/Controllers/AccountController.cs`, `Web/Services/LdapAuthenticationService.cs` |
| Ülke kapsamı yardımcıları | `Web/Common/PrincipalScope.cs` |
| Aria/vROps | `Web/Services/VropsService.cs`, `Web/Controllers/VropsPoolController.cs` |
| Cihaz havuzu (Nessus) | `Web/Services/DevicePoolService.cs`, `Web/Controllers/DevicePoolController.cs` |
| Excel içe/dışa aktarma | `Web/Services/Import/ExcelImportHelpers.cs` + ilgili controller'ın `Export`/`Import` metodları |
| Form kuralları | `Web/Models/<Modül>/...FormViewModel.cs` (`Validate()`) |
| Ortak JavaScript | `Web/wwwroot/js/site.js` (combobox, kategori/şube kilidi, profil süzgeci, kolon seçici) |
| Entity ve indeksler | `Data/Entities/`, `Data/Configurations/` |
| Seed verisi | `Data/Configurations/SeedData.cs` |
| Şema betikleri | `sql/` + `sql/README.md` |
| Dağıtım | `Dockerfile`, `openshift/` |
| vROps teşhis betikleri | `tools/` (PowerShell) |
