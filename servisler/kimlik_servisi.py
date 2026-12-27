"""Kayıt ve giriş işlemleri."""
import logging
import re
import secrets

from kripto import hibrit, rsa
from kripto.hmac_kdf import esit_mi
from modeller.varliklar import Oturum

gunluk = logging.getLogger("kripto_mesaj")


class KimlikHatasi(Exception):
    """Mesajı doğrudan kullanıcıya gösterilebilir."""


class KimlikServisi:
    def __init__(self, kullanici_deposu):
        self._kullanicilar = kullanici_deposu

    @staticmethod
    def _baglam(ad):
        # Şifreli özel anahtarı kullanıcı adına bağlar; başka kullanıcıya kopyalanamaz
        return b"ozel-anahtar|" + ad.encode("utf-8")

    def kayit_ol(self, ad, parola):
        ad = ad.strip()
        if not re.fullmatch(r"\w{2,30}", ad):
            raise KimlikHatasi("Kullanıcı adı 2-30 karakter olmalı; harf, rakam ve _ içerebilir.")
        if len(parola) < 8:
            raise KimlikHatasi("Parola en az 8 karakter olmalıdır.")

        tuz = secrets.token_bytes(16)       # Aynı parolalar farklı sonuç versin diye
        dogrulayici, sarma = hibrit.paroladan_turet(parola, tuz, hibrit.PBKDF2_YINELEME)
        acik, ozel = rsa.anahtar_cifti_uret()
        boy = (ozel.n.bit_length() + 7) // 8
        ozel_paket = hibrit.paketle(sarma, ozel.d.to_bytes(boy, "big"), self._baglam(ad))
        if not self._kullanicilar.ekle(ad, tuz, dogrulayici, hibrit.PBKDF2_YINELEME, acik, ozel_paket):
            raise KimlikHatasi("Bu kullanıcı adı alınmış.")
        gunluk.info("KAYIT kullanici=%s", ad)

    def giris_yap(self, ad, parola):
        """Başarılıysa Oturum döndürür."""
        ad = ad.strip()
        k = self._kullanicilar.ada_gore_bul(ad)
        if k is not None:
            dogrulayici, sarma = hibrit.paroladan_turet(parola, k.tuz, k.yineleme)
            if esit_mi(dogrulayici, k.dogrulayici):
                d = int.from_bytes(hibrit.paketi_ac(sarma, k.ozel_paket, self._baglam(ad)), "big")
                gunluk.info("GIRIS basarili kullanici_id=%d", k.id)
                return Oturum(k, rsa.OzelAnahtar(k.acik_anahtar.n, d))
        gunluk.warning("GIRIS basarisiz")
        # Hangisinin yanlış olduğu söylenmez
        raise KimlikHatasi("Kullanıcı adı veya parola hatalı.")
