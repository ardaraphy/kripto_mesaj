# Kripto Mesaj

Üç kullanıcının ikili sohbet edebildiği, üçüncü kişinin mesajları yalnızca şifreli gördüğü masaüstü uygulaması.
Arayüz PyQt5, arka uç Python, veritabanı PostgreSQL. AES, RSA, SHA-256, HMAC ve PBKDF2 hazır kütüphane olmadan kodlanmıştır.

## Kurulum

1. Python 3.10 veya üstünü ve PostgreSQL'i kurun.
2. Windows'ta `calistir.bat` dosyasına çift tıklayın. İlk çalıştırmada paketleri kurar, PostgreSQL'in
   `postgres` parolasını sorar, veritabanlarını ve `ayarlar.ini` dosyasını oluşturur, sonra uygulamayı açar.

Aynı adımlar elle de yapılabilir:

    python -m pip install -r requirements.txt
    python kurulum.py
    python main.py

`ayarlar.ini` veritabanı parolasını içerir; GitHub'a yüklenmemelidir.

## Üç kullanıcı gösterimi

1. Giriş penceresinde A, B ve C için birer hesap açın (ad en az 2, parola en az 8 karakter). Kayıt ve giriş birkaç saniye sürer.
2. Üçüne de giriş yapın; her biri ayrı pencerede açılır.
3. A ve B pencerelerinde A - B sohbetini seçip mesajlaşın.
4. C penceresinde aynı sohbeti seçin: mesajlar şifreli görünür, yazma alanı kapalıdır.
5. Aynı denemeyi A - C ve B - C için tekrarlayın.

Veritabanındaki şifreli kayıtları görmek için: `SELECT * FROM mesajlar;`
Backend günlüğü: `loglar/backend.log`

## Testler

    python -m unittest discover -s testler -t .

Servis testleri `kripto_test` veritabanındaki tabloları silip yeniden kurar; asıl veritabanına dokunmaz.

## Klasörler

| Klasör | Görevi |
|---|---|
| `kripto/` | Şifreleme algoritmaları |
| `modeller/` | Veri sınıfları |
| `veri/` | SQL şeması, bağlantı, sorgular |
| `servisler/` | Kayıt, giriş, mesajlaşma, günlük |
| `arayuz/` | PyQt5 pencereleri |
| `testler/` | Birim ve uçtan uca testler |

Bu kod eğitim amaçlıdır; gerçek verileri korumak için kullanılmamalıdır.
