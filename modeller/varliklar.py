"""Katmanlar arasında taşınan veri sınıfları."""
from dataclasses import dataclass
from datetime import datetime

from kripto.hibrit import SifreliPaket
from kripto.rsa import AcikAnahtar, OzelAnahtar


@dataclass(frozen=True)
class Kullanici:
    """Veritabanındaki kullanıcı kaydı. Parola ve özel anahtar açık halde bulunmaz."""
    id: int
    ad: str
    tuz: bytes
    dogrulayici: bytes
    yineleme: int
    acik_anahtar: AcikAnahtar
    ozel_paket: SifreliPaket     # Paroladan türetilen anahtarla şifrelenmiş RSA özel anahtarı


@dataclass(frozen=True)
class Oturum:
    """Giriş yapmış kullanıcı. Özel anahtar yalnızca bellekte tutulur."""
    kullanici: Kullanici
    ozel_anahtar: OzelAnahtar


@dataclass(frozen=True)
class Sohbet:
    id: int
    kisi1_id: int
    kisi2_id: int

    def katilimci_mi(self, kullanici_id):
        return kullanici_id in (self.kisi1_id, self.kisi2_id)


@dataclass(frozen=True)
class SifreliMesaj:
    """mesajlar tablosunun bir satırı."""
    id: int
    sohbet_id: int
    gonderen_id: int
    paket: SifreliPaket
    zaman: datetime


@dataclass(frozen=True)
class GorunenMesaj:
    """Ekranda gösterilecek mesaj. cozuldu False ise metin şifreli halidir."""
    gonderen: str
    metin: str
    zaman: datetime
    cozuldu: bool
    benden: bool
