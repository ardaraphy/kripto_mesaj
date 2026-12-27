"""HMAC-SHA256 (FIPS 198-1) ve PBKDF2 (RFC 8018)."""
from kripto import sha256


class HmacSha256:
    """Verilen anahtar için HMAC hesaplar."""

    def __init__(self, anahtar):
        # Blok boyundan uzun anahtar önce özetlenir, sonra sıfırla doldurulur
        if len(anahtar) > sha256.BLOK_BOYU:
            anahtar = sha256.ozetle(anahtar)
        anahtar = anahtar.ljust(sha256.BLOK_BOYU, b"\x00")
        # İç ve dış dolgu blokları bir kez işlenip saklanır (PBKDF2'yi hızlandırır)
        self._ic = sha256.sikistir(sha256.BASLANGIC, bytes(b ^ 0x36 for b in anahtar))
        self._dis = sha256.sikistir(sha256.BASLANGIC, bytes(b ^ 0x5C for b in anahtar))

    def hesapla(self, veri):
        """H((K ^ opad) || H((K ^ ipad) || veri))"""
        ic_ozet = sha256.ozetle(veri, self._ic, sha256.BLOK_BOYU)
        return sha256.ozetle(ic_ozet, self._dis, sha256.BLOK_BOYU)


def hmac_sha256(anahtar, veri):
    return HmacSha256(anahtar).hesapla(veri)


def esit_mi(a, b):
    """
    İki bayt dizisini ilk farkta durmadan karşılaştırır.
    Böylece karşılaştırma süresi farkın yerini ele vermez.
    """
    if len(a) != len(b):
        return False
    fark = 0
    for x, y in zip(a, b):
        fark |= x ^ y
    return fark == 0


def pbkdf2(parola, tuz, yineleme, uzunluk=32):
    """Paroladan, tuz ve yineleme sayısıyla anahtar türetir."""
    prf = HmacSha256(parola)
    cikti = b""
    blok_no = 1
    while len(cikti) < uzunluk:
        u = prf.hesapla(tuz + blok_no.to_bytes(4, "big"))
        toplam = int.from_bytes(u, "big")
        for _ in range(yineleme - 1):
            u = prf.hesapla(u)
            toplam ^= int.from_bytes(u, "big")
        cikti += toplam.to_bytes(sha256.OZET_BOYU, "big")
        blok_no += 1
    return cikti[:uzunluk]
