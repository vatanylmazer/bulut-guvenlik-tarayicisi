import csv
import json
import os
import matplotlib.pyplot as plt

GIRIS_DOSYASI = "ornek_bulut_config.json"
CIKTI_KLASORU = "outputs"
MIN_PAROLA_UZUNLUGU = 12
SEMBOL_ZORUNLU = True
YASAKLI_YETKI = "*"
GRAFIK_DOSYASI = "severity_grafigi.png"


def yapilandirma_oku(dosya_yolu):
    with open(dosya_yolu, "r", encoding="utf-8") as dosya:
        veri = json.load(dosya)
    return veri


def bulgu_olustur(kural_id, baslik, kaynak, severity, aciklama, oneri, kvkk_riski):
    return {
        "kural_id": kural_id,
        "baslik": baslik,
        "kaynak": kaynak,
        "severity": severity,
        "aciklama": aciklama,
        "oneri": oneri,
        "kvkk_riski": kvkk_riski
    }


def bucket_kontrol_et(yapilandirma):
    bulgular = []
    bucket_listesi = yapilandirma.get("buckets", [])
    for bucket in bucket_listesi:
        if bucket.get("public_access") is True:
            kaynak_adi = bucket.get("name", "bilinmeyen-bucket")
            bulgu = bulgu_olustur(
                "K1",
                "Herkese Açık Bucket",
                kaynak_adi,
                "Critical",
                "Depolama birimi internete herkese açık olarak yapılandırılmıştır.",
                "Bucket erişim ayarını kapatarak public_access değerini false yapın.",
                "Yüksek - Kişisel verilerin internete açık sızıntı riski (KVKK Md. 12)"
            )
            bulgular.append(bulgu)
    return bulgular


def kullanici_mfa_kontrol_et(yapilandirma):
    bulgular = []
    kullanici_listesi = yapilandirma.get("users", [])
    for kullanici in kullanici_listesi:
        if kullanici.get("mfa_enabled") is False:
            kullanici_adi = kullanici.get("username", "bilinmeyen-kullanici")
            bulgu = bulgu_olustur(
                "K2",
                "MFA Kapalı Hesap",
                kullanici_adi,
                "Critical",
                "Kullanıcı hesabında çok faktörlü kimlik doğrulama etkin değildir.",
                "Hesap için MFA doğrulamasını zorunlu hale getirin.",
                "Yüksek - Yetkisiz hesap ele geçirme ve veri erişim riski (KVKK Md. 12)"
            )
            bulgular.append(bulgu)
    return bulgular


def disk_sifreleme_kontrol_et(yapilandirma):
    bulgular = []
    disk_listesi = yapilandirma.get("disks", [])
    for disk in disk_listesi:
        if disk.get("encrypted") is False:
            disk_adi = disk.get("name", "bilinmeyen-disk")
            bulgu = bulgu_olustur(
                "K3",
                "Şifrelemesiz Disk",
                disk_adi,
                "High",
                "Disk birimi durağan veri şifrelemesi olmadan yapılandırılmıştır.",
                "Disk üzerinde şifrelemeyi etkinleştirin.",
                "Yüksek - Şifresiz depolamada kişisel veri ifşası riski (KVKK Md. 12)"
            )
            bulgular.append(bulgu)
    return bulgular


def iam_yetki_kontrol_et(yapilandirma):
    bulgular = []
    politika_listesi = yapilandirma.get("iam_policies", [])
    for politika in politika_listesi:
        yetkiler = politika.get("permissions", [])
        if YASAKLI_YETKI in yetkiler:
            politika_adi = politika.get("name", "bilinmeyen-politika")
            bulgu = bulgu_olustur(
                "K4",
                "Gereğinden Geniş Yetki",
                politika_adi,
                "High",
                "IAM politikası en az ayrıcalık ilkesine aykırı şekilde tam yetki içermektedir.",
                "Joker karakter yetkisini kaldırıp yalnızca gerekli izinleri tanımlayın.",
                "Yüksek - Aşırı yetki ile tüm kişisel verilere erişim riski (KVKK Md. 12)"
            )
            bulgular.append(bulgu)
    return bulgular


def parola_politikasi_kontrol_et(yapilandirma):
    bulgular = []
    politika = yapilandirma.get("password_policy", {})
    mevcut_uzunluk = politika.get("min_length", 0)
    sembol_var = politika.get("require_symbols", False)
    uzunluk_yetersiz = mevcut_uzunluk < MIN_PAROLA_UZUNLUGU
    sembol_eksik = SEMBOL_ZORUNLU and (sembol_var is False)
    if uzunluk_yetersiz or sembol_eksik:
        aciklama = (
            "Parola politikası en az "
            + str(MIN_PAROLA_UZUNLUGU)
            + " karakter veya sembol zorunluluğu şartını karşılamıyor."
        )
        bulgu = bulgu_olustur(
            "K5",
            "Zayıf Parola Politikası",
            "password_policy",
            "Medium",
            aciklama,
            "Minimum parola uzunluğunu artırın ve sembol kullanımını zorunlu yapın.",
            "Orta - Zayıf parola nedeniyle kimlik ihlali riski (KVKK Md. 12)"
        )
        bulgular.append(bulgu)
    return bulgular


def loglama_kontrol_et(yapilandirma):
    bulgular = []
    log_listesi = yapilandirma.get("logging", [])
    for kayit in log_listesi:
        if kayit.get("access_logging") is False:
            servis_adi = kayit.get("service", "bilinmeyen-servis")
            bulgu = bulgu_olustur(
                "K6",
                "Erişim Loglaması Kapalı",
                servis_adi,
                "Low",
                "Servis için erişim kayıtlarının tutulması devre dışı bırakılmıştır.",
                "Güvenlik denetimi için access_logging ayarını true yapın.",
                "Orta - İhlal tespiti ve denetim izi eksikliği riski (KVKK Md. 12)"
            )
            bulgular.append(bulgu)
    return bulgular


def tum_kurallari_calistir(yapilandirma):
    tum_bulgular = []
    tum_bulgular.extend(bucket_kontrol_et(yapilandirma))
    tum_bulgular.extend(kullanici_mfa_kontrol_et(yapilandirma))
    tum_bulgular.extend(disk_sifreleme_kontrol_et(yapilandirma))
    tum_bulgular.extend(iam_yetki_kontrol_et(yapilandirma))
    tum_bulgular.extend(parola_politikasi_kontrol_et(yapilandirma))
    tum_bulgular.extend(loglama_kontrol_et(yapilandirma))
    return tum_bulgular


def severity_ozeti_hesapla(bulgular):
    ozet = {
        "Critical": 0,
        "High": 0,
        "Medium": 0,
        "Low": 0
    }
    for bulgu in bulgular:
        seviye = bulgu.get("severity")
        if seviye in ozet:
            ozet[seviye] = ozet[seviye] + 1
    return ozet


def kvkk_degerlendirmesi_hazirla():
    return (
        "Bulut yapılandırma taramasında tespit edilen bulgular arasında özellikle herkese açık "
        "depolama birimi (K1), MFA koruması olmayan yönetici hesabı (K2), şifrelemesiz disk (K3) "
        "ve aşırı geniş IAM yetkisi (K4), 6698 sayılı Kişisel Verilerin Korunması Kanunu (KVKK) "
        "Madde 12 kapsamında öngörülen teknik tedbir yükümlülükleri açısından doğrudan kişisel "
        "veri sızıntısı ve yetkisiz erişim riski taşımaktadır. Herkese açık bucket ve şifrelenmemiş "
        "disk üzerinde tutulabilecek müşteri veya çalışan bilgileri üçüncü kişilerin izinsiz "
        "erişimine açık hale gelirken, MFA eksikliği ve joker karakterli (*) yetki tanımları ele "
        "geçirilen tek bir kimlik bilgisi üzerinden tüm kişisel veri depolarına erişilmesine yol "
        "açabilir. Zayıf parola politikası (K5) hesapların kaba kuvvet saldırılarıyla ele geçirilme "
        "olasılığını artırarak dolaylı veri ihlali riski doğururken, erişim loglamasının kapalı "
        "olması (K6) ise olası bir kişisel veri ihlalinin ne zaman ve kim tarafından gerçekleştiğinin "
        "tespit edilmesini ve yasal bildirim süreçlerinin yürütülmesini zorlaştırmaktadır."
    )


def json_rapor_yaz(cikti_klasoru, bulgular, severity_ozeti, kvkk_metni):
    rapor = {
        "toplam_bulgu_sayisi": len(bulgular),
        "severity_ozeti": severity_ozeti,
        "kvkk_degerlendirmesi": kvkk_metni,
        "bulgular": bulgular
    }
    hedef_yol = os.path.join(cikti_klasoru, "guvenlik_raporu.json")
    with open(hedef_yol, "w", encoding="utf-8") as dosya:
        json.dump(rapor, dosya, ensure_ascii=False, indent=2)


def csv_rapor_yaz(cikti_klasoru, bulgular):
    hedef_yol = os.path.join(cikti_klasoru, "guvenlik_ozeti.csv")
    sutunlar = ["kural_id", "baslik", "kaynak", "severity", "oneri", "kvkk_riski"]
    with open(hedef_yol, "w", encoding="utf-8", newline="") as dosya:
        yazici = csv.DictWriter(dosya, fieldnames=sutunlar, extrasaction="ignore")
        yazici.writeheader()
        for bulgu in bulgular:
            yazici.writerow(bulgu)


def kvkk_markdown_yaz(cikti_klasoru, kvkk_metni):
    hedef_yol = os.path.join(cikti_klasoru, "kvkk_degerlendirme.md")
    with open(hedef_yol, "w", encoding="utf-8") as dosya:
        dosya.write(kvkk_metni + "\n")


def severity_grafigi_ciz(cikti_klasoru, severity_ozeti):
    seviyeler = ["Critical", "High", "Medium", "Low"]
    sayilar = []
    for seviye in seviyeler:
        sayilar.append(severity_ozeti.get(seviye, 0))
    renkler = ["crimson", "darkorange", "gold", "seagreen"]
    plt.figure(figsize=(8, 5))
    cubuklar = plt.bar(seviyeler, sayilar, color=renkler)
    plt.title("Bulut Güvenlik Bulguları Severity Dağılımı")
    plt.xlabel("Severity Seviyesi")
    plt.ylabel("Bulgu Sayısı")
    en_yuksek = max(sayilar)
    plt.ylim(0, en_yuksek + 1)
    plt.yticks(range(0, en_yuksek + 2))
    for cubuk in cubuklar:
        yukseklik = cubuk.get_height()
        x_konum = cubuk.get_x() + cubuk.get_width() / 2
        plt.text(x_konum, yukseklik + 0.08, str(int(yukseklik)), ha="center", va="bottom")
    plt.tight_layout()
    hedef_yol = os.path.join(cikti_klasoru, GRAFIK_DOSYASI)
    plt.savefig(hedef_yol, dpi=150)
    plt.close()


def ozet_yazdir(bulgular, severity_ozeti):
    print("Tarama Tamamlandı.")
    print("Toplam Bulgu Sayısı:", len(bulgular))
    print("Severity Dağılımı:")
    for seviye in ["Critical", "High", "Medium", "Low"]:
        print(" -", seviye + ":", severity_ozeti.get(seviye, 0))


def ana_program():
    os.makedirs(CIKTI_KLASORU, exist_ok=True)
    yapilandirma = yapilandirma_oku(GIRIS_DOSYASI)
    bulgular = tum_kurallari_calistir(yapilandirma)
    severity_ozeti = severity_ozeti_hesapla(bulgular)
    kvkk_metni = kvkk_degerlendirmesi_hazirla()
    json_rapor_yaz(CIKTI_KLASORU, bulgular, severity_ozeti, kvkk_metni)
    csv_rapor_yaz(CIKTI_KLASORU, bulgular)
    kvkk_markdown_yaz(CIKTI_KLASORU, kvkk_metni)
    severity_grafigi_ciz(CIKTI_KLASORU, severity_ozeti)
    ozet_yazdir(bulgular, severity_ozeti)


if __name__ == "__main__":
    ana_program()
