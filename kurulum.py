"""
Tek seferlik kurulum: PostgreSQL'de kullanıcıyı ve veritabanlarını oluşturur, ayarlar.ini dosyasını yazar.
Yeniden çalıştırılabilir; var olan veritabanları silinmez, yalnızca kripto kullanıcısının parolası yenilenir.
"""
import configparser
import secrets
import sys
from getpass import getpass
from pathlib import Path

import psycopg2

KULLANICI = "kripto"
VERITABANLARI = ("kripto_mesaj", "kripto_test")


def kur(yonetici_parolasi, port):
    """Veritabanlarını oluşturur ve uygulamanın bağlantı ayarlarını döndürür."""
    baglanti = psycopg2.connect(host="localhost", port=port, dbname="postgres",
                                user="postgres", password=yonetici_parolasi)
    baglanti.autocommit = True      # CREATE DATABASE bir işlem (transaction) içinde çalışmaz
    parola = secrets.token_hex(16)  # Yalnızca 0-9 ve a-f içerdiği için SQL metnine güvenle eklenir
    try:
        with baglanti.cursor() as im:
            im.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (KULLANICI,))
            komut = "ALTER" if im.fetchone() else "CREATE"
            im.execute(f"{komut} ROLE {KULLANICI} LOGIN PASSWORD '{parola}'")
            for ad in VERITABANLARI:
                im.execute("SELECT 1 FROM pg_database WHERE datname = %s", (ad,))
                if im.fetchone() is None:
                    im.execute(f"CREATE DATABASE {ad} OWNER {KULLANICI}")
    finally:
        baglanti.close()
    return {"host": "localhost", "port": port, "dbname": VERITABANLARI[0],
            "user": KULLANICI, "password": parola}


def main():
    print("PostgreSQL kurulurken belirlenen 'postgres' parolası gerekiyor.")
    parola = getpass("Parola (yazarken görünmez): ")
    port = input("Port [5432]: ").strip() or "5432"
    try:
        ayarlar = kur(parola, port)
    except (psycopg2.Error, UnicodeDecodeError) as hata:
        print("\nKurulum yapılamadı. PostgreSQL çalışıyor mu, parola ve port doğru mu?")
        print("Ayrıntı:", hata)
        return 1
    dosya = configparser.ConfigParser(interpolation=None)
    dosya["veritabani"] = ayarlar
    with open(Path(__file__).parent / "ayarlar.ini", "w", encoding="utf-8") as f:
        dosya.write(f)
    print("\nKurulum tamamlandı. Uygulama: python main.py")
    return 0


if __name__ == "__main__":
    sys.exit(main())
