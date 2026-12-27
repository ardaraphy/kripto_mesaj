"""
Hibrit şifreleme: mesajlar AES ile, AES anahtarları RSA ile korunur.

Uygulamanın geri kalanı yalnızca bu dosyadaki sınıfları kullanır;
AES, RSA ve SHA-256 ayrıntılarını bilmesi gerekmez.
"""
import secrets
from dataclasses import dataclass

from kripto import aes, rsa
from kripto.hmac_kdf import esit_mi, hmac_sha256, pbkdf2

PBKDF2_YINELEME = 5000   # Saf Python yavaş olduğu için düşük tutuldu; gerçek sistemlerde daha yüksek olmalı


class ButunlukHatasi(Exception):
    """HMAC doğrulanamadığında oluşur: veri değişmiş ya da anahtar yanlış."""


@dataclass(frozen=True)
class SifreliPaket:
    iv: bytes
    sifreli_metin: bytes
    hmac: bytes


@dataclass(frozen=True)
class SohbetAnahtari:
    """Bir ikiliye ait anahtarlar. Şifreleme ve HMAC için ayrı anahtar kullanılır."""
    aes: bytes    # 16 bayt
    hmac: bytes   # 32 bayt

    @classmethod
    def uret(cls):
        return cls(secrets.token_bytes(16), secrets.token_bytes(32))

    def sar(self, acik_anahtar):
        """Anahtarı alıcının RSA açık anahtarıyla şifreler."""
        return rsa.sifrele(acik_anahtar, self.aes + self.hmac)

    @classmethod
    def ac(cls, ozel_anahtar, sarili):
        ham = rsa.coz(ozel_anahtar, sarili)
        return cls(ham[:16], ham[16:])


def _hmac_girdisi(baglam, iv, sifreli):
    # Bağlamın uzunluğu başa yazılır ki alanların sınırı belirsiz kalmasın
    return len(baglam).to_bytes(4, "big") + baglam + iv + sifreli


def paketle(anahtar, veri, baglam):
    """
    Önce şifreler, sonra HMAC hesaplar (encrypt-then-MAC).
    baglam şifrelenmez ama HMAC'e girer; paket başka yere taşınırsa doğrulama bozulur.
    """
    iv = secrets.token_bytes(aes.BLOK)      # Her mesaj için yeni rastgele IV
    sifreli = aes.cbc_sifrele(anahtar.aes, iv, veri)
    return SifreliPaket(iv, sifreli, hmac_sha256(anahtar.hmac, _hmac_girdisi(baglam, iv, sifreli)))


def paketi_ac(anahtar, paket, baglam):
    """HMAC doğrulanmadan şifre çözülmez."""
    beklenen = hmac_sha256(anahtar.hmac, _hmac_girdisi(baglam, paket.iv, paket.sifreli_metin))
    if not esit_mi(beklenen, paket.hmac):
        raise ButunlukHatasi("Mesaj bütünlüğü doğrulanamadı")
    return aes.cbc_coz(anahtar.aes, paket.iv, paket.sifreli_metin)


def paroladan_turet(parola, tuz, yineleme):
    """
    Paroladan iki bağımsız değer türetir:
    - doğrulayıcı: veritabanında saklanır, girişte karşılaştırılır
    - sarma anahtarı: hiçbir yere yazılmaz, RSA özel anahtarını korur
    """
    ana = pbkdf2(parola.encode("utf-8"), tuz, yineleme)
    dogrulayici = hmac_sha256(ana, b"dogrulama")
    sarma = SohbetAnahtari(hmac_sha256(ana, b"sarma-aes")[:16], hmac_sha256(ana, b"sarma-hmac"))
    return dogrulayici, sarma
