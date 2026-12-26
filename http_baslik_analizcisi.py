import argparse
import json
import sys
from datetime import datetime, timezone

import requests

ZAMAN_ASIMI = 10
BIR_YIL = 31536000
RISKLI_KAYNAKLAR = ["'unsafe-inline'", "'unsafe-eval'", "*", "data:"]
NONCE_HASH = ("'nonce-", "'sha256-", "'sha384-", "'sha512-")
GENIS_CERCEVE = ["*", "http:", "https:"]


def bulgu_olustur(baslik, deger, durum, severity, aciklama, oneri):
    return {
        "başlık": baslik,
        "değer": deger,
        "durum": durum,
        "severity": severity,
        "açıklama": aciklama,
        "öneri": oneri,
    }


def csp_ayristir(deger):
    direktifler = {}
    for parca in (deger or "").lower().split(";"):
        kelimeler = parca.split()
        if kelimeler and kelimeler[0] not in direktifler:
            direktifler[kelimeler[0]] = kelimeler[1:]
    return direktifler


def csp_incele(basliklar):
    ad = "Content-Security-Policy"
    deger = basliklar.get(ad)
    if not deger:
        return bulgu_olustur(
            ad, None, "eksik", "MEDIUM",
            "Tarayıcıya hangi kaynaktan script çalıştırabileceği söylenmiyor; olası bir XSS açığının etkisi sınırlanmaz.",
            "Content-Security-Policy: default-src 'self'; object-src 'none'; frame-ancestors 'none' ile başlayın.",
        )
    direktifler = csp_ayristir(deger)
    kaynaklar = direktifler.get("script-src", direktifler.get("default-src"))
    if kaynaklar is None:
        return bulgu_olustur(
            ad, deger, "zayıf", "MEDIUM",
            "script-src ve default-src tanımlı değil; script kaynakları kısıtlanmıyor.",
            "Politikaya default-src 'self' veya script-src 'self' ekleyin.",
        )
    riskli = [k for k in kaynaklar if k in RISKLI_KAYNAKLAR]
    if any(k.startswith(NONCE_HASH) for k in kaynaklar):
        riskli = [k for k in riskli if k != "'unsafe-inline'"]
    if riskli:
        return bulgu_olustur(
            ad, deger, "zayıf", "MEDIUM",
            "Script politikası riskli kaynaklara izin veriyor: " + ", ".join(riskli),
            "Bu kaynakları kaldırın; satır içi scriptler için nonce veya hash kullanın.",
        )
    return bulgu_olustur(
        ad, deger, "uygun", "INFO",
        "Script kaynakları kısıtlanmış.",
        "İşlem gerekmiyor; politikayı uygulama değiştikçe gözden geçirin.",
    )


def xfo_incele(basliklar):
    ad = "X-Frame-Options"
    deger = basliklar.get(ad)
    ata = csp_ayristir(basliklar.get("Content-Security-Policy")).get("frame-ancestors")
    if ata is not None and any(k in GENIS_CERCEVE for k in ata):
        return bulgu_olustur(
            ad, deger, "zayıf", "MEDIUM",
            "CSP frame-ancestors tüm sitelere izin veriyor ve modern tarayıcılarda X-Frame-Options'ın yerine geçiyor.",
            "frame-ancestors değerini 'none' veya 'self' yapın.",
        )
    if deger and deger.strip().upper() in ("DENY", "SAMEORIGIN"):
        return bulgu_olustur(
            ad, deger, "uygun", "INFO",
            "Sayfanın başka sitelerde çerçeve içine alınması engelleniyor.",
            "İşlem gerekmiyor.",
        )
    durum = "zayıf" if deger else "eksik"
    if ata is not None:
        return bulgu_olustur(
            ad, deger, durum, "LOW",
            "Başlık geçerli değil ama CSP frame-ancestors modern tarayıcılarda clickjacking koruması sağlıyor.",
            "Eski tarayıcılar için X-Frame-Options: DENY veya SAMEORIGIN ekleyin.",
        )
    return bulgu_olustur(
        ad, deger, durum, "MEDIUM",
        "Sayfa başka bir sitede iframe içine alınabilir; clickjacking riski oluşur.",
        "X-Frame-Options: DENY ve CSP frame-ancestors 'none' ekleyin.",
    )


def hsts_incele(basliklar, https_mi):
    ad = "Strict-Transport-Security"
    deger = basliklar.get(ad)
    if not https_mi:
        return bulgu_olustur(
            ad, deger, "etkisiz" if deger else "eksik", "MEDIUM",
            "Sayfa HTTP üzerinden sunuluyor; trafik şifresiz ve tarayıcı HTTP'den gelen HSTS başlığını yok sayar.",
            "Önce HTTPS'e geçip HTTP'yi HTTPS'e yönlendirin, sonra HSTS başlığını HTTPS yanıtına ekleyin.",
        )
    if not deger:
        return bulgu_olustur(
            ad, None, "eksik", "LOW",
            "Tarayıcı sonraki ziyaretlerde HTTPS kullanmaya zorlanmıyor; SSL stripping riski kalır.",
            "Strict-Transport-Security: max-age=31536000; includeSubDomains ekleyin.",
        )
    sure = 0
    for parca in deger.lower().split(";"):
        isim, _, icerik = parca.partition("=")
        icerik = icerik.strip().strip('"')
        if isim.strip() == "max-age" and icerik.isdecimal():
            sure = int(icerik)
    if sure < BIR_YIL:
        return bulgu_olustur(
            ad, deger, "zayıf", "LOW",
            f"max-age {sure} saniye olarak değerlendirildi; önerilen en az {BIR_YIL} saniyedir (1 yıl).",
            "max-age değerini en az 31536000 yapın.",
        )
    return bulgu_olustur(
        ad, deger, "uygun", "INFO",
        "Tarayıcı en az bir yıl boyunca yalnızca HTTPS kullanır.",
        "İşlem gerekmiyor.",
    )


def rapor_olustur(url):
    yanit = requests.get(url, timeout=ZAMAN_ASIMI)
    bulgular = [
        csp_incele(yanit.headers),
        xfo_incele(yanit.headers),
        hsts_incele(yanit.headers, yanit.url.startswith("https://")),
    ]
    ozet = {"MEDIUM": 0, "LOW": 0, "INFO": 0}
    for bulgu in bulgular:
        ozet[bulgu["severity"]] += 1
    return {
        "hedef_url": url,
        "son_url": yanit.url,
        "yönlendirmeler": [r.url for r in yanit.history],
        "http_durum_kodu": yanit.status_code,
        "tarama_zamanı": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "özet": ozet,
        "eksik_başlıklar": [b["başlık"] for b in bulgular if b["durum"] == "eksik"],
        "bulgular": bulgular,
    }


def main():
    secenekler = argparse.ArgumentParser(description="HTTP Güvenlik Başlığı Analizcisi")
    secenekler.add_argument("url")
    secenekler.add_argument("-o", "--cikti", default="rapor.json")
    girdi = secenekler.parse_args()
    try:
        rapor = rapor_olustur(girdi.url)
    except requests.RequestException as hata:
        print(f"Hata ({type(hata).__name__}): {hata}", file=sys.stderr)
        return 1
    metin = json.dumps(rapor, ensure_ascii=False, indent=2)
    with open(girdi.cikti, "w", encoding="utf-8") as dosya:
        dosya.write(metin)
    print(metin)
    return 0


if __name__ == "__main__":
    sys.exit(main())
