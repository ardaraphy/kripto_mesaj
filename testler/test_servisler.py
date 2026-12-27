"""
A, B, C senaryosunu gerçek PostgreSQL üzerinde uçtan uca sınar.
ayarlar.ini içindeki sunucuda, testler için AYRI bir veritabanı gerekir: kripto_test
Bu veritabanındaki tablolar her çalıştırmada silinir.
"""
import configparser
import unittest
from pathlib import Path

from kripto import rsa
from servisler.gunluk import gunluk_kur
from servisler.kimlik_servisi import KimlikHatasi, KimlikServisi
from servisler.sohbet_servisi import SohbetHatasi, SohbetServisi

KLASOR = Path(__file__).parent.parent
AYAR = KLASOR / "ayarlar.ini"


@unittest.skipUnless(AYAR.exists(), "ayarlar.ini yok")
class UcKullaniciTesti(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from veri.depolar import KullaniciDeposu, MesajDeposu, SohbetDeposu
        from veri.veritabani import Veritabani
        okuyucu = configparser.ConfigParser(interpolation=None)
        okuyucu.read(AYAR, encoding="utf-8")
        cls.vt = Veritabani({**okuyucu["veritabani"], "dbname": "kripto_test"})
        with cls.vt.imlec() as im:
            im.execute("DROP TABLE IF EXISTS mesajlar, sohbet_anahtarlari, sohbetler, kullanicilar")
        cls.vt.semayi_kur()
        gunluk_kur(KLASOR / "loglar")
        cls.depolar = KullaniciDeposu(cls.vt), SohbetDeposu(cls.vt), MesajDeposu(cls.vt)
        cls.kimlik = KimlikServisi(cls.depolar[0])
        cls.servis = {}
        for ad in ("Ayse", "Burak", "Can"):
            cls.kimlik.kayit_ol(ad, f"{ad}-parola1")
            cls.servis[ad] = SohbetServisi(cls.kimlik.giris_yap(ad, f"{ad}-parola1"), *cls.depolar)

    @classmethod
    def tearDownClass(cls):
        cls.vt.kapat()

    def sohbet(self, kim, a, b):
        return next(s for s, ad, _ in self.servis[kim].sohbetleri_listele() if ad == f"{a} - {b}")

    def test_her_ikilide_ucuncu_kisi_sifreli_gorur(self):
        for a, b, c in (("Ayse", "Burak", "Can"), ("Ayse", "Can", "Burak"), ("Burak", "Can", "Ayse")):
            gizli = f"{a} ile {b} arasında gizli ğüşiöç"
            s = self.sohbet(a, a, b)
            self.servis[a].gonder(s, gizli)
            self.assertEqual(self.servis[b].oku(s)[0][-1].metin, gizli)
            goren = self.servis[c].oku(s)[0][-1]
            self.assertFalse(goren.cozuldu)
            self.assertNotIn("gizli", goren.metin)
            with self.assertRaises(SohbetHatasi):
                self.servis[c].gonder(s, "izinsiz")

    def test_sarili_anahtar_baskasina_acilmaz(self):
        s = self.sohbet("Ayse", "Ayse", "Burak")
        self.servis["Ayse"].gonder(s, "deneme")
        id_ayse = self.depolar[0].ada_gore_bul("Ayse").id
        id_can = self.depolar[0].ada_gore_bul("Can").id
        self.assertIsNone(self.depolar[1].sarili_anahtar(s.id, id_can))
        sarili = self.depolar[1].sarili_anahtar(s.id, id_ayse)
        with self.assertRaises(rsa.RsaHatasi):
            rsa.coz(self.kimlik.giris_yap("Can", "Can-parola1").ozel_anahtar, sarili)

    def test_ikililerin_anahtarlari_farkli(self):
        anahtarlar = set()
        for a, b in (("Ayse", "Burak"), ("Ayse", "Can"), ("Burak", "Can")):
            s = self.sohbet(a, a, b)
            anahtarlar.add(self.servis[a]._anahtar_getir(s, olustur=True))
        self.assertEqual(len(anahtarlar), 3)

    def test_veritabani_ve_gunlukte_duz_metin_yok(self):
        self.servis["Ayse"].gonder(self.sohbet("Ayse", "Ayse", "Burak"), "COKGIZLIMETIN")
        with self.vt.imlec() as im:
            im.execute("SELECT count(*) FROM mesajlar WHERE position(%s::bytea in sifreli_metin) > 0",
                       (b"COKGIZLIMETIN",))
            self.assertEqual(im.fetchone()[0], 0)
        self.assertNotIn("COKGIZLIMETIN",
                         (KLASOR / "loglar" / "backend.log").read_text(encoding="utf-8"))

    def test_degistirilen_mesaj_yakalanir(self):
        s = self.sohbet("Burak", "Burak", "Can")
        self.servis["Burak"].gonder(s, "100 TL gönder")
        with self.vt.imlec() as im:
            im.execute("UPDATE mesajlar SET sifreli_metin = set_byte(sifreli_metin, 0, "
                       "get_byte(sifreli_metin, 0) # 1) WHERE id = (SELECT max(id) FROM mesajlar)")
        son = self.servis["Can"].oku(s)[0][-1]
        self.assertFalse(son.cozuldu)
        self.assertIn("bütünlüğü bozulmuş", son.metin)
        with self.vt.imlec() as im:      # Diğer testleri etkilemesin
            im.execute("DELETE FROM mesajlar WHERE id = (SELECT max(id) FROM mesajlar)")

    def test_giris_denetimleri(self):
        for ad, parola in (("Ayse", "yanlis-parola"), ("yok", "yanlis-parola")):
            with self.assertRaises(KimlikHatasi):
                self.kimlik.giris_yap(ad, parola)
        with self.assertRaises(KimlikHatasi):
            self.kimlik.kayit_ol("Ayse", "baskaparola")
        with self.assertRaises(KimlikHatasi):
            self.kimlik.kayit_ol("Deniz", "kisa")


if __name__ == "__main__":
    unittest.main()
