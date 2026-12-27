"""
Veri erişim sınıfları (repository). SQL yalnızca bu dosyada bulunur.
Tüm değerler %s ile parametre olarak verilir; bu, SQL enjeksiyonunu önler.
"""
from kripto.hibrit import SifreliPaket
from kripto.rsa import AcikAnahtar
from modeller.varliklar import Kullanici, SifreliMesaj, Sohbet


class KullaniciDeposu:
    _SUTUNLAR = ("id, ad, tuz, dogrulayici, yineleme, rsa_n, rsa_e, "
                 "ozel_iv, ozel_sifreli, ozel_hmac")

    def __init__(self, vt):
        self._vt = vt

    @staticmethod
    def _nesneye_cevir(s):
        return Kullanici(s[0], s[1], bytes(s[2]), bytes(s[3]), s[4],
                         AcikAnahtar(int(s[5], 16), s[6]),
                         SifreliPaket(bytes(s[7]), bytes(s[8]), bytes(s[9])))

    def ekle(self, ad, tuz, dogrulayici, yineleme, acik, ozel_paket):
        """Kullanıcıyı ekler; ad daha önce alınmışsa False döndürür."""
        with self._vt.imlec() as im:
            im.execute(
                "INSERT INTO kullanicilar (ad, tuz, dogrulayici, yineleme, rsa_n, rsa_e, "
                "ozel_iv, ozel_sifreli, ozel_hmac) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s) "
                "ON CONFLICT (ad) DO NOTHING RETURNING id",
                (ad, tuz, dogrulayici, yineleme, format(acik.n, "x"), acik.e,
                 ozel_paket.iv, ozel_paket.sifreli_metin, ozel_paket.hmac))
            return im.fetchone() is not None

    def ada_gore_bul(self, ad):
        with self._vt.imlec() as im:
            im.execute(f"SELECT {self._SUTUNLAR} FROM kullanicilar WHERE ad = %s", (ad,))
            satir = im.fetchone()
        return self._nesneye_cevir(satir) if satir else None

    def tumu(self):
        with self._vt.imlec() as im:
            im.execute(f"SELECT {self._SUTUNLAR} FROM kullanicilar ORDER BY id")
            return [self._nesneye_cevir(s) for s in im.fetchall()]


class SohbetDeposu:
    def __init__(self, vt):
        self._vt = vt

    def bul_veya_olustur(self, kisi1_id, kisi2_id):
        k1, k2 = sorted((kisi1_id, kisi2_id))
        with self._vt.imlec() as im:
            sorgu = "SELECT id FROM sohbetler WHERE kisi1_id = %s AND kisi2_id = %s"
            im.execute(sorgu, (k1, k2))
            satir = im.fetchone()
            if satir is None:
                # ON CONFLICT: iki istemci aynı anda oluşturmaya çalışırsa hata vermez
                im.execute("INSERT INTO sohbetler (kisi1_id, kisi2_id) VALUES (%s, %s) "
                           "ON CONFLICT DO NOTHING", (k1, k2))
                im.execute(sorgu, (k1, k2))
                satir = im.fetchone()
            return Sohbet(satir[0], k1, k2)

    def anahtarlari_ekle(self, sohbet_id, sarili_anahtarlar):
        """
        sarili_anahtarlar: {kullanici_id: bayt}. İki satır tek işlemde yazılır.
        Karşı taraf aynı anda anahtar ürettiyse ilk yazılan geçerli kalır.
        """
        with self._vt.imlec() as im:
            # Aynı sohbet için iki istemcinin anahtarlarının karışmaması için satır kilitlenir
            im.execute("SELECT id FROM sohbetler WHERE id = %s FOR UPDATE", (sohbet_id,))
            im.execute("SELECT count(*) FROM sohbet_anahtarlari WHERE sohbet_id = %s", (sohbet_id,))
            if im.fetchone()[0] == 0:
                for kullanici_id, sarili in sarili_anahtarlar.items():
                    im.execute("INSERT INTO sohbet_anahtarlari VALUES (%s, %s, %s)",
                               (sohbet_id, kullanici_id, sarili))

    def sarili_anahtar(self, sohbet_id, kullanici_id):
        with self._vt.imlec() as im:
            im.execute("SELECT sarili_anahtar FROM sohbet_anahtarlari "
                       "WHERE sohbet_id = %s AND kullanici_id = %s", (sohbet_id, kullanici_id))
            satir = im.fetchone()
        return bytes(satir[0]) if satir else None


class MesajDeposu:
    def __init__(self, vt):
        self._vt = vt

    def ekle(self, sohbet_id, gonderen_id, paket):
        with self._vt.imlec() as im:
            im.execute("INSERT INTO mesajlar (sohbet_id, gonderen_id, iv, sifreli_metin, hmac) "
                       "VALUES (%s, %s, %s, %s, %s)",
                       (sohbet_id, gonderen_id, paket.iv, paket.sifreli_metin, paket.hmac))

    def sohbetin_mesajlari(self, sohbet_id, son_id=0):
        """son_id'den sonra gelen mesajları eskiden yeniye doğru döndürür."""
        with self._vt.imlec() as im:
            im.execute("SELECT id, sohbet_id, gonderen_id, iv, sifreli_metin, hmac, zaman "
                       "FROM mesajlar WHERE sohbet_id = %s AND id > %s ORDER BY id",
                       (sohbet_id, son_id))
            return [SifreliMesaj(s[0], s[1], s[2],
                                 SifreliPaket(bytes(s[3]), bytes(s[4]), bytes(s[5])), s[6])
                    for s in im.fetchall()]
