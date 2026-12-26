# HTTP_guvenlik_basligi_analizcisi

Verilen bir URL'ye GET isteği gönderen, yanıttaki üç güvenlik başlığını denetleyen ve sonucu JSON raporu olarak kaydeden Python aracı.

OSTİM Teknik Üniversitesi, Bilgisayar Teknolojisi Dersi final projesi. Hazırlayan: Sılanaz Tanrıverdi

İncelenen başlıklar
Başlık	Azalttığı risk
Content-Security-Policy (CSP)	XSS: sayfaya yabancı script sokulması
X-Frame-Options (XFO)	Clickjacking: görünmez iframe üzerinden tıklatma
Strict-Transport-Security (HSTS)	SSL stripping: bağlantının HTTP'ye düşürülmesi

Araç yalnızca başlığın var olup olmadığına değil, değerinin gerçekten koruma sağlayıp sağlamadığına da bakar.

Kurulum

Python 3 ve requests kütüphanesi gerekir.

bash
pip install requests
Kullanım

Önce yerel test sunucusunu başlatın:

bash
python3 test_sunucusu.py

İkinci bir terminalde aracı çalıştırın:

bash
python3 http_baslik_analizcisi.py http://127.0.0.1:8000/eksik -o eksik.json

-o verilmezse rapor rapor.json adıyla kaydedilir. Windows'ta python3 yerine python yazın.

Örnek bulgu
json
{
  "başlık": "X-Frame-Options",
  "değer": null,
  "durum": "eksik",
  "severity": "LOW",
  "açıklama": "Başlık geçerli değil ama CSP frame-ancestors modern tarayıcılarda clickjacking koruması sağlıyor.",
  "öneri": "Eski tarayıcılar için X-Frame-Options: DENY veya SAMEORIGIN ekleyin."
}
Severity kuralları
Koşul	Severity
CSP yok, script kısıtı yok veya riskli kaynak var	MEDIUM
XFO yok, CSP frame-ancestors da yok	MEDIUM
XFO yok, kısıtlayıcı frame-ancestors var	LOW
Sayfa HTTP üzerinden sunuluyor	MEDIUM
HTTPS var, HSTS yok veya süresi 1 yıldan kısa	LOW
Başlık var ve değeri uygun	INFO

Düzeyler OWASP ZAP uyarı listesi esas alınarak seçildi. frame-ancestors için LOW ve bir yıllık alt sınır bu projenin tasarım tercihleridir.

Test sonuçları

Testler yerel sunucuda, HTTP üzerinden yapıldı.

Test adresi	CSP	XFO	HSTS
/eksik	eksik, MEDIUM	eksik, MEDIUM	eksik, MEDIUM
/zayif	zayıf, MEDIUM	zayıf, MEDIUM	etkisiz, MEDIUM
/sadece-csp	uygun, INFO	eksik, LOW	eksik, MEDIUM
/guvenli	uygun, INFO	uygun, INFO	etkisiz, MEDIUM
/sadece-csp testinde XFO yok, ancak CSP içindeki frame-ancestors aynı korumayı sağladığı için severity LOW.
/guvenli testinde HSTS başlığı doğru, ancak tarayıcılar HTTP üzerinden gelen HSTS başlığını yok saydığı için etkisiz.

Kaynaklar
RFC 6797: HTTP Strict Transport Security
RFC 7034: X-Frame-Options
W3C Content Security Policy Level 3
OWASP HTTP Headers Cheat Sheet
ZAP uyarı listesi
