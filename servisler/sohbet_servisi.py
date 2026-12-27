"""Mesaj gönderme ve okuma. Şifreleme ve çözme bu katmanda başlatılır."""
import base64
import logging

from kripto import aes, hibrit
from modeller.varliklar import GorunenMesaj

gunluk = logging.getLogger("kripto_mesaj")
EN_UZUN_MESAJ = 2000


class SohbetHatasi(Exception):
    """Mesajı doğrudan kullanıcıya gösterilebilir."""


def _b64(veri):
    return base64.b64encode(veri).decode("ascii")


class SohbetServisi:
    """Bir oturuma ait sohbet işlemleri."""

    def __init__(self, oturum, kullanici_deposu, sohbet_deposu, mesaj_deposu):
        self._oturum = oturum
        self._kullanicilar = kullanici_deposu
        self._sohbetler = sohbet_deposu
        self._mesajlar = mesaj_deposu
        self._anahtar_onbellek = {}      # sohbet_id -> SohbetAnahtari (yalnızca bellekte)

    def sohbetleri_listele(self):
        """
        Tüm ikili sohbetleri [(Sohbet, "A - B", katılımcı mı)] olarak döndürür.
        Kullanıcının yer almadığı sohbetler de listelenir; içerikleri şifreli görünür.
        """
        kisiler = self._kullanicilar.tumu()
        liste = []
        for i, a in enumerate(kisiler):
            for b in kisiler[i + 1:]:
                s = self._sohbetler.bul_veya_olustur(a.id, b.id)
                liste.append((s, f"{a.ad} - {b.ad}", s.katilimci_mi(self._oturum.kullanici.id)))
        # Kullanıcının kendi sohbetleri üstte yer alır
        return sorted(liste, key=lambda x: not x[2])

    def _anahtar_getir(self, sohbet, olustur=False):
        """Sohbet anahtarını RSA özel anahtarıyla açar. Anahtar yoksa None döndürür."""
        if sohbet.id in self._anahtar_onbellek:
            return self._anahtar_onbellek[sohbet.id]
        ben = self._oturum.kullanici.id
        sarili = self._sohbetler.sarili_anahtar(sohbet.id, ben)
        if sarili is None and olustur:
            # İlk mesajda ikiliye özel anahtar üretilir, iki kişinin açık anahtarıyla ayrı ayrı sarılır
            yeni = hibrit.SohbetAnahtari.uret()
            sarililar = {k.id: yeni.sar(k.acik_anahtar) for k in self._kullanicilar.tumu()
                         if sohbet.katilimci_mi(k.id)}
            self._sohbetler.anahtarlari_ekle(sohbet.id, sarililar)
            gunluk.info("ANAHTAR uretildi sohbet=%d", sohbet.id)
            # Karşı taraf bizden önce yazmış olabilir; geçerli olan tekrar okunur
            sarili = self._sohbetler.sarili_anahtar(sohbet.id, ben)
        if sarili is None:
            return None
        anahtar = hibrit.SohbetAnahtari.ac(self._oturum.ozel_anahtar, sarili)
        self._anahtar_onbellek[sohbet.id] = anahtar
        return anahtar

    @staticmethod
    def _baglam(sohbet_id, gonderen_id):
        # HMAC'e girer: mesajın sohbeti ya da göndereni değiştirilirse doğrulama bozulur
        return f"mesaj|{sohbet_id}|{gonderen_id}".encode("ascii")

    def gonder(self, sohbet, metin):
        ben = self._oturum.kullanici.id
        metin = metin.strip()
        if not sohbet.katilimci_mi(ben):
            raise SohbetHatasi("Bu sohbetin katılımcısı değilsiniz.")
        if not metin:
            raise SohbetHatasi("Boş mesaj gönderilemez.")
        if len(metin) > EN_UZUN_MESAJ:
            raise SohbetHatasi(f"Mesaj en fazla {EN_UZUN_MESAJ} karakter olabilir.")
        anahtar = self._anahtar_getir(sohbet, olustur=True)
        paket = hibrit.paketle(anahtar, metin.encode("utf-8"), self._baglam(sohbet.id, ben))
        self._mesajlar.ekle(sohbet.id, ben, paket)
        # Günlüğe yalnızca şifreli hali yazılır
        gunluk.info("MESAJ sohbet=%d gonderen=%d iv=%s sifreli=%s hmac=%s", sohbet.id, ben,
                    _b64(paket.iv), _b64(paket.sifreli_metin), _b64(paket.hmac))

    def oku(self, sohbet, son_id=0):
        """
        (GorunenMesaj listesi, son mesaj id) döndürür.
        Katılımcı olmayan kullanıcıya şifreli metin Base64 olarak gösterilir.
        """
        ben = self._oturum.kullanici.id
        adlar = {k.id: k.ad for k in self._kullanicilar.tumu()}
        anahtar = self._anahtar_getir(sohbet)
        sonuc = []
        for m in self._mesajlar.sohbetin_mesajlari(sohbet.id, son_id):
            metin, cozuldu = _b64(m.paket.sifreli_metin), False
            if anahtar is not None:
                try:
                    metin = hibrit.paketi_ac(anahtar, m.paket,
                                             self._baglam(m.sohbet_id, m.gonderen_id)).decode("utf-8")
                    cozuldu = True
                except (hibrit.ButunlukHatasi, aes.SifreCozmeHatasi):
                    metin = "[Mesajın bütünlüğü bozulmuş]"
                    gunluk.warning("BUTUNLUK hatasi mesaj=%d", m.id)
            sonuc.append(GorunenMesaj(adlar[m.gonderen_id], metin, m.zaman, cozuldu,
                                      m.gonderen_id == ben))
            son_id = m.id
        return sonuc, son_id
