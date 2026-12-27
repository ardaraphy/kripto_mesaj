"""Uygulamanın başlangıç noktası: katmanları oluşturur ve birbirine bağlar."""
import configparser
import sys
from pathlib import Path

import psycopg2
from PyQt5.QtWidgets import QApplication, QMessageBox

from arayuz.giris_penceresi import GirisPenceresi
from arayuz.sohbet_penceresi import SohbetPenceresi
from servisler.gunluk import gunluk_kur
from servisler.kimlik_servisi import KimlikServisi
from servisler.sohbet_servisi import SohbetServisi
from veri.depolar import KullaniciDeposu, MesajDeposu, SohbetDeposu
from veri.veritabani import Veritabani

KLASOR = Path(__file__).parent


def ayarlari_oku():
    dosya = KLASOR / "ayarlar.ini"
    # interpolation=None: paroladaki % işareti sorun çıkarmasın
    okuyucu = configparser.ConfigParser(interpolation=None)
    if not okuyucu.read(dosya, encoding="utf-8"):
        raise FileNotFoundError("ayarlar.ini bulunamadı. Önce kurulum.py dosyasını çalıştırın.")
    return dict(okuyucu["veritabani"])


def main():
    uygulama = QApplication(sys.argv)
    gunluk_kur(KLASOR / "loglar")
    try:
        vt = Veritabani(ayarlari_oku())
        vt.semayi_kur()
    except (FileNotFoundError, KeyError) as hata:
        QMessageBox.critical(None, "Başlatılamadı", str(hata))
        return 1
    except (psycopg2.Error, UnicodeDecodeError):
        # UnicodeDecodeError: Türkçe Windows'ta sunucunun hata metni çözülemeyebilir
        QMessageBox.critical(None, "Başlatılamadı", "Veritabanına bağlanılamadı. PostgreSQL çalışıyor "
                             "mu ve ayarlar.ini doğru mu, denetleyin.")
        return 1

    kullanicilar, sohbetler, mesajlar = KullaniciDeposu(vt), SohbetDeposu(vt), MesajDeposu(vt)
    pencereler = []      # Referans tutulmazsa Qt pencereleri kapatır

    def oturum_acildi(oturum):
        servis = SohbetServisi(oturum, kullanicilar, sohbetler, mesajlar)
        pencere = SohbetPenceresi(oturum.kullanici.ad, servis)
        pencereler.append(pencere)
        pencere.show()

    giris = GirisPenceresi(KimlikServisi(kullanicilar), oturum_acildi)
    giris.show()
    kod = uygulama.exec_()
    vt.kapat()
    return kod


if __name__ == "__main__":
    sys.exit(main())
