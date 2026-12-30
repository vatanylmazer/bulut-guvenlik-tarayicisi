# Bulut Yapılandırma Güvenlik Tarayıcısı

## Problem Tanımı

Bulut altyapılarında yapılan yanlış yapılandırmalar (herkese açık depolama birimleri, çok faktörlü kimlik doğrulama eksikliği, şifrelenmemiş diskler, aşırı geniş IAM yetkileri, zayıf parola politikaları ve kapalı erişim kayıtları) veri sızıntılarına ve yetkisiz erişimlere yol açmaktadır. Bu proje, bulut ortamı yapılandırma ayarlarını temsil eden bir JSON dosyasını belirlenmiş 6 güvenlik kuralına göre statik olarak tarayan, riskleri önem derecelerine (`Critical`, `High`, `Medium`, `Low`) göre sınıflandıran ve KVKK açısından kişisel veri riskini raporlayan sade bir güvenlik tarama aracıdır.

## Veri Kaynağı ve Bağlantı

Bu projede gerçek bir bulut hesabına, API anahtarına veya canlı altyapıya bağlanılmamaktadır. Tarama girdisi olarak tamamen kurgusal ve sentetik verilerden oluşan yerel JSON dosyası kullanılmaktadır:

- Sentetik yapılandırma dosyası: [ornek_bulut_config.json](ornek_bulut_config.json)
- Yasal değerlendirme dayanağı (KVKK resmi mevzuat sayfası): [6698 Sayılı Kişisel Verilerin Korunması Kanunu (Mevzuat)](https://www.mevzuat.gov.tr/mevzuat?MevzuatNo=6698&MevzuatTur=1&MevzuatTertip=5) ve [KVKK Resmi Web Sitesi](https://www.kvkk.gov.tr/)

## Kurulum ve Windows Çalıştırma Adımları

1. Proje klasörüne gidin ve gerekli kütüphaneyi yükleyin:

```powershell
pip install -r requirements.txt
```

2. Tarayıcıyı çalıştırın (Windows'ta `py` başlatıcısı veya PATH üzerindeki `python` ile):

```powershell
py tarayici.py
```

veya:

```powershell
python tarayici.py
```

Bu proje yalnızca yerel Python (veya Google Colab) üzerinde çalışır; Docker, sanal makine (VM) veya kredi kartı gerektirmez.

3. Çalıştırma sonrasında terminalde özet çıktı görüntülenir ve `outputs/` klasöründe aşağıdaki 4 dosya otomatik oluşturulur:
   - `outputs/guvenlik_raporu.json`
   - `outputs/guvenlik_ozeti.csv`
   - `outputs/kvkk_degerlendirme.md`
   - `outputs/severity_grafigi.png`

## Sonuç Tablosu ve Grafik

Örnek kurgusal yapılandırma dosyası (`ornek_bulut_config.json`) tarandığında toplam **6 bulgu** tespit edilmiştir (Critical: 2, High: 2, Medium: 1, Low: 1):

| Kural ID | Başlık | Kaynak | Severity | Öneri | KVKK Riski |
| :--- | :--- | :--- | :--- | :--- | :--- |
| K1 | Herkese Açık Bucket | `kurgusal-musteri-yedek-bucket` | Critical | Bucket erişim ayarını kapatarak `public_access` değerini `false` yapın. | Yüksek - Kişisel verilerin internete açık sızıntı riski (KVKK Md. 12) |
| K2 | MFA Kapalı Hesap | `ornek_yonetici_1` | Critical | Hesap için MFA doğrulamasını zorunlu hale getirin. | Yüksek - Yetkisiz hesap ele geçirme ve veri erişim riski (KVKK Md. 12) |
| K3 | Şifrelemesiz Disk | `kurgusal-uygulama-diski` | High | Disk üzerinde şifrelemeyi etkinleştirin. | Yüksek - Şifresiz depolamada kişisel veri ifşası riski (KVKK Md. 12) |
| K4 | Gereğinden Geniş Yetki | `genis-yetki-politikasi` | High | Joker karakter yetkisini kaldırıp yalnızca gerekli izinleri tanımlayın. | Yüksek - Aşırı yetki ile tüm kişisel verilere erişim riski (KVKK Md. 12) |
| K5 | Zayıf Parola Politikası | `password_policy` | Medium | Minimum parola uzunluğunu artırın ve sembol kullanımını zorunlu yapın. | Orta - Zayıf parola nedeniyle kimlik ihlali riski (KVKK Md. 12) |
| K6 | Erişim Loglaması Kapalı | `kurgusal-ag-gecidi` | Low | Güvenlik denetimi için `access_logging` ayarını `true` yapın. | Orta - İhlal tespiti ve denetim izi eksikliği riski (KVKK Md. 12) |

![Severity Dağılım Grafiği](outputs/severity_grafigi.png)

## Akış Şeması

![Algoritma Akış Şeması](docs/akis_semasi.png)

```mermaid
flowchart TD
    A["ornek_bulut_config.json Okuma (UTF-8)"] --> B["Sabit Eşiklerin Yüklenmesi"]
    B --> C["6 Güvenlik Kuralı Kontrolü (K1 - K6)"]
    C --> D["Severity Dağılımı Hesaplama"]
    D --> E["KVKK Madde 12 Risk Değerlendirmesi"]
    E --> F["outputs/ Çıktılarını Üretme (JSON, CSV, MD, PNG)"]
    F --> G["Terminal Özetini Yazdırma"]
```

## KVKK Kişisel Veri Riski Değerlendirmesi

Bulut yapılandırma taramasında tespit edilen bulgular arasında özellikle herkese açık depolama birimi (K1), MFA koruması olmayan yönetici hesabı (K2), şifrelemesiz disk (K3) ve aşırı geniş IAM yetkisi (K4), 6698 sayılı Kişisel Verilerin Korunması Kanunu (KVKK) Madde 12 kapsamında öngörülen teknik tedbir yükümlülükleri açısından doğrudan kişisel veri sızıntısı ve yetkisiz erişim riski taşımaktadır. Herkese açık bucket ve şifrelenmemiş disk üzerinde tutulabilecek müşteri veya çalışan bilgileri üçüncü kişilerin izinsiz erişimine açık hale gelirken, MFA eksikliği ve joker karakterli (*) yetki tanımları ele geçirilen tek bir kimlik bilgisi üzerinden tüm kişisel veri depolarına erişilmesine yol açabilir. Zayıf parola politikası (K5) hesapların kaba kuvvet saldırılarıyla ele geçirilme olasılığını artırarak dolaylı veri ihlali riski doğururken, erişim loglamasının kapalı olması (K6) ise olası bir kişisel veri ihlalinin ne zaman ve kim tarafından gerçekleştiğinin tespit edilmesini ve yasal bildirim süreçlerinin yürütülmesini zorlaştırmaktadır.

## Sınırlılıklar

1. **Yalnızca Statik JSON Taraması:** Araç yalnızca yerel bir JSON yapılandırma dosyasını analiz etmektedir; canlı bulut sağlayıcı API'leri üzerinden anlık altyapı durumu sorgulanmamaktadır.
2. **Karmaşık IAM Koşullarının İncelenmemesi:** K4 kuralı yalnızca `permissions` listesi içinde doğrudan `"*"` bulunup bulunmadığını kontrol etmekte, iç içe geçmiş koşullu politika ifadelerini (`Condition`, `NotAction` vb.) değerlendirmemektedir.
3. **Sabit ve Tekil Eşik Değerleri:** Kurallar tüm kaynaklar için aynı sabit eşikleri (örneğin `MIN_PAROLA_UZUNLUGU = 12`) kullanmakta, kaynak kritikliğine veya ortama (test/üretim) göre dinamik politika istisnaları desteklenmemektedir.
4. **Ağ ve Çalışma Zamanı Katmanı Eksikliği:** Güvenlik duvarı port kuralları, şifreleme anahtarı rotasyonu veya çalışma zamanı saldırı tespiti gibi dinamik kontroller kapsam dışındadır.

## Güvenlik ve Gizlilik Notu

Bu depoda gerçek API anahtarı, parola, öğrenci numarası veya kişisel veri bulunmamaktadır. Hassas yerel ortam değişkenlerinin yanlışlıkla paylaşılmasını önlemek için `.gitignore` dosyasında `.env` engellenmiştir. Projede harici bir API anahtarı veya ücretsiz yapay zeka kotası kullanılmamaktadır.

## Kaynaklar ve Erişim Tarihi

| Kaynak | Bağlantı / Dosya | Erişim Tarihi |
| :--- | :--- | :--- |
| Sentetik Yapılandırma Verisi | [ornek_bulut_config.json](ornek_bulut_config.json) | 21 Aralık 2026 |
| Python 3 Resmi Dokümantasyonu | https://docs.python.org/3/ | 21 Aralık 2026 |
| Matplotlib Resmi Dokümantasyonu | https://matplotlib.org/stable/ | 21 Aralık 2026 |
| KVKK Resmi Web Sitesi | https://www.kvkk.gov.tr/ | 21 Aralık 2026 |
| 6698 Sayılı Kanun (Mevzuat) | https://www.mevzuat.gov.tr/mevzuat?MevzuatNo=6698&MevzuatTur=1&MevzuatTertip=5 | 21 Aralık 2026 |
