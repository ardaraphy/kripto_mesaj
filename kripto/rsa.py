"""RSA anahtar üretimi ve OAEP dolgulu şifreleme (RFC 8017). Hazır kütüphane kullanılmaz."""
import secrets  # Yalnızca işletim sisteminin güvenli rastgele sayı kaynağı için
from dataclasses import dataclass

from kripto.hmac_kdf import esit_mi
from kripto.sha256 import OZET_BOYU, ozetle

ACIK_US = 65537


class RsaHatasi(Exception):
    """Çözme işlemi başarısız olduğunda oluşur."""


@dataclass(frozen=True)
class AcikAnahtar:
    n: int
    e: int


@dataclass(frozen=True)
class OzelAnahtar:
    n: int
    d: int


def us_al_mod(taban, us, mod):
    """Kare al-ve-çarp yöntemiyle (taban ** us) % mod."""
    sonuc = 1
    taban %= mod
    while us:
        if us & 1:
            sonuc = sonuc * taban % mod
        taban = taban * taban % mod
        us >>= 1
    return sonuc


def mod_ters(a, m):
    """Genişletilmiş Öklid algoritması ile a'nın mod m'ye göre tersi."""
    r0, r1, s0, s1 = m, a % m, 0, 1
    while r1:
        bolum = r0 // r1
        r0, r1 = r1, r0 - bolum * r1
        s0, s1 = s1, s0 - bolum * s1
    if r0 != 1:
        raise ValueError("Ters eleman yok")
    return s0 % m


def _kucuk_asallar(sinir):
    """Eratosthenes kalburu."""
    isaret = [True] * sinir
    for i in range(2, int(sinir ** 0.5) + 1):
        if isaret[i]:
            for j in range(i * i, sinir, i):
                isaret[j] = False
    return [i for i in range(2, sinir) if isaret[i]]


KUCUK_ASALLAR = _kucuk_asallar(2000)


def asal_mi(n, deneme=40):
    """Miller-Rabin testi. Bileşik bir sayının geçme olasılığı en çok 4^-deneme'dir."""
    if n < 2:
        return False
    for p in KUCUK_ASALLAR:       # Çoğu aday burada hızlıca elenir
        if n % p == 0:
            return n == p
    # n - 1 = 2^r * s biçiminde yazılır (s tek)
    r, s = 0, n - 1
    while s % 2 == 0:
        r, s = r + 1, s // 2
    for _ in range(deneme):
        a = secrets.randbelow(n - 3) + 2
        x = us_al_mod(a, s, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def _asal_uret(bit):
    while True:
        # En üst iki bit 1 yapılır ki p*q tam istenen bit uzunluğunda olsun; son bit tektir
        aday = secrets.randbits(bit) | (0b11 << (bit - 2)) | 1
        if (aday - 1) % ACIK_US and asal_mi(aday):
            return aday


def anahtar_cifti_uret(bit=2048):
    """(AcikAnahtar, OzelAnahtar) döndürür."""
    p = _asal_uret(bit // 2)
    q = _asal_uret(bit // 2)
    while q == p:
        q = _asal_uret(bit // 2)
    n, phi = p * q, (p - 1) * (q - 1)
    return AcikAnahtar(n, ACIK_US), OzelAnahtar(n, mod_ters(ACIK_US, phi))


def _mgf1(tohum, uzunluk):
    """SHA-256 tabanlı maske üretme fonksiyonu."""
    cikti, sayac = b"", 0
    while len(cikti) < uzunluk:
        cikti += ozetle(tohum + sayac.to_bytes(4, "big"))
        sayac += 1
    return cikti[:uzunluk]


def _xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def sifrele(acik, veri):
    """Kısa bir veriyi (oturum anahtarı gibi) açık anahtarla şifreler."""
    k = (acik.n.bit_length() + 7) // 8
    if len(veri) > k - 2 * OZET_BOYU - 2:
        raise ValueError("Veri RSA bloğuna sığmıyor")
    # OAEP: veri rastgele bir tohumla maskelenir; aynı veri her seferinde farklı şifrelenir
    db = ozetle(b"") + b"\x00" * (k - len(veri) - 2 * OZET_BOYU - 2) + b"\x01" + veri
    tohum = secrets.token_bytes(OZET_BOYU)
    maskeli_db = _xor(db, _mgf1(tohum, len(db)))
    maskeli_tohum = _xor(tohum, _mgf1(maskeli_db, OZET_BOYU))
    m = int.from_bytes(b"\x00" + maskeli_tohum + maskeli_db, "big")
    return us_al_mod(m, acik.e, acik.n).to_bytes(k, "big")      # c = m^e mod n


def coz(ozel, sifreli):
    """OAEP dolgulu şifreli veriyi özel anahtarla çözer."""
    k = (ozel.n.bit_length() + 7) // 8
    c = int.from_bytes(sifreli, "big")
    if len(sifreli) != k or c >= ozel.n:
        raise RsaHatasi("Çözülemedi")
    em = us_al_mod(c, ozel.d, ozel.n).to_bytes(k, "big")        # m = c^d mod n
    maskeli_tohum, maskeli_db = em[1:1 + OZET_BOYU], em[1 + OZET_BOYU:]
    tohum = _xor(maskeli_tohum, _mgf1(maskeli_db, OZET_BOYU))
    db = _xor(maskeli_db, _mgf1(tohum, len(maskeli_db)))
    ayrac = db.find(b"\x01", OZET_BOYU)
    gecerli = (em[0] == 0 and esit_mi(db[:OZET_BOYU], ozetle(b"")) and ayrac != -1
               and not any(db[OZET_BOYU:ayrac]))
    if not gecerli:
        raise RsaHatasi("Çözülemedi")   # Hatanın nedeni bilerek belirtilmez
    return db[ayrac + 1:]
