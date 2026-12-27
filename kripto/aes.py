"""AES-128 blok şifresi (FIPS 197) ve CBC çalışma kipi. Hazır kütüphane kullanılmaz."""

BLOK = 16  # bayt
TUR_SAYISI = 10


def _gf_carp(a, b):
    """GF(2^8) üzerinde çarpma; indirgeme polinomu x^8 + x^4 + x^3 + x + 1."""
    sonuc = 0
    while b:
        if b & 1:
            sonuc ^= a
        a <<= 1
        if a & 0x100:
            a ^= 0x11B
        b >>= 1
    return sonuc


def _sbox_uret():
    """S-kutusunu tablo ezberlemeden, tanımından üretir: ters eleman + afin dönüşüm."""
    kutu = []
    for x in range(256):
        # x^254, GF(2^8)'de x'in çarpma işlemine göre tersidir (0 için 0)
        ters = 1
        for _ in range(254):
            ters = _gf_carp(ters, x)
        # Afin dönüşüm: ters değerin 4 kez sola döndürülmüşleri ile XOR ve 0x63
        s = 0x63
        for kayma in range(5):
            s ^= ((ters << kayma) | (ters >> (8 - kayma))) & 0xFF
        kutu.append(s)
    return tuple(kutu)


SBOX = _sbox_uret()
TERS_SBOX = tuple(SBOX.index(i) for i in range(256))

# MixColumns ve tersinde kullanılan çarpım tabloları (hız için bir kez üretilir)
CARPIM = {k: tuple(_gf_carp(k, x) for x in range(256)) for k in (2, 3, 9, 11, 13, 14)}


class SifreCozmeHatasi(Exception):
    """Dolgu ya da uzunluk geçersiz olduğunda oluşur."""


class Aes128:
    """Tek bir 16 baytlık bloğu şifreler / çözer."""

    def __init__(self, anahtar):
        if len(anahtar) != 16:
            raise ValueError("AES-128 anahtarı 16 bayt olmalıdır")
        self._tur_anahtarlari = self._anahtar_genislet(anahtar)

    @staticmethod
    def _anahtar_genislet(anahtar):
        """16 baytlık anahtardan 11 adet tur anahtarı üretir."""
        kelimeler = [list(anahtar[i:i + 4]) for i in range(0, 16, 4)]
        rcon = 1
        for i in range(4, 4 * (TUR_SAYISI + 1)):
            gecici = list(kelimeler[i - 1])
            if i % 4 == 0:
                gecici = gecici[1:] + gecici[:1]          # RotWord
                gecici = [SBOX[b] for b in gecici]        # SubWord
                gecici[0] ^= rcon                         # Tur sabiti
                rcon = _gf_carp(rcon, 2)
            kelimeler.append([a ^ b for a, b in zip(kelimeler[i - 4], gecici)])
        return [sum(kelimeler[i:i + 4], []) for i in range(0, len(kelimeler), 4)]

    # Durum, sütun sütun dizilmiş 16 elemanlı liste olarak tutulur:
    # satır r, sütun c elemanının yeri r + 4*c
    @staticmethod
    def _satir_kaydir(d):
        return [d[(i + 4 * (i % 4)) % 16] for i in range(16)]

    @staticmethod
    def _satir_geri_kaydir(d):
        return [d[(i - 4 * (i % 4)) % 16] for i in range(16)]

    @staticmethod
    def _sutun_karistir(d):
        x2, x3 = CARPIM[2], CARPIM[3]
        yeni = []
        for c in range(0, 16, 4):
            a, b, e, f = d[c:c + 4]
            yeni += [x2[a] ^ x3[b] ^ e ^ f, a ^ x2[b] ^ x3[e] ^ f,
                     a ^ b ^ x2[e] ^ x3[f], x3[a] ^ b ^ e ^ x2[f]]
        return yeni

    @staticmethod
    def _sutun_geri_karistir(d):
        x9, x11, x13, x14 = CARPIM[9], CARPIM[11], CARPIM[13], CARPIM[14]
        yeni = []
        for c in range(0, 16, 4):
            a, b, e, f = d[c:c + 4]
            yeni += [x14[a] ^ x11[b] ^ x13[e] ^ x9[f], x9[a] ^ x14[b] ^ x11[e] ^ x13[f],
                     x13[a] ^ x9[b] ^ x14[e] ^ x11[f], x11[a] ^ x13[b] ^ x9[e] ^ x14[f]]
        return yeni

    @staticmethod
    def _anahtar_ekle(d, tur_anahtari):
        return [a ^ b for a, b in zip(d, tur_anahtari)]

    def blok_sifrele(self, blok):
        d = self._anahtar_ekle(blok, self._tur_anahtarlari[0])
        for tur in range(1, TUR_SAYISI + 1):
            d = [SBOX[b] for b in d]                      # SubBytes
            d = self._satir_kaydir(d)                     # ShiftRows
            if tur != TUR_SAYISI:                         # Son turda MixColumns yoktur
                d = self._sutun_karistir(d)
            d = self._anahtar_ekle(d, self._tur_anahtarlari[tur])
        return bytes(d)

    def blok_coz(self, blok):
        # Şifrelemenin adımları ters sırada ve tersleriyle uygulanır
        d = self._anahtar_ekle(blok, self._tur_anahtarlari[TUR_SAYISI])
        for tur in range(TUR_SAYISI - 1, -1, -1):
            d = self._satir_geri_kaydir(d)
            d = [TERS_SBOX[b] for b in d]
            d = self._anahtar_ekle(d, self._tur_anahtarlari[tur])
            if tur != 0:
                d = self._sutun_geri_karistir(d)
        return bytes(d)


def _xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def cbc_sifrele(anahtar, iv, veri):
    """PKCS#7 dolgusu ekler ve CBC kipinde şifreler."""
    if len(iv) != BLOK:
        raise ValueError("IV 16 bayt olmalıdır")
    aes = Aes128(anahtar)
    eksik = BLOK - len(veri) % BLOK
    veri += bytes([eksik]) * eksik
    onceki, cikti = iv, []
    for i in range(0, len(veri), BLOK):
        # Her blok, önceki şifreli blokla XOR'landıktan sonra şifrelenir
        onceki = aes.blok_sifrele(_xor(veri[i:i + BLOK], onceki))
        cikti.append(onceki)
    return b"".join(cikti)


def cbc_coz(anahtar, iv, sifreli):
    """CBC kipinde çözer, PKCS#7 dolgusunu denetleyip kaldırır."""
    if len(iv) != BLOK or not sifreli or len(sifreli) % BLOK:
        raise SifreCozmeHatasi("Geçersiz uzunluk")
    aes = Aes128(anahtar)
    onceki, cikti = iv, []
    for i in range(0, len(sifreli), BLOK):
        blok = sifreli[i:i + BLOK]
        cikti.append(_xor(aes.blok_coz(blok), onceki))
        onceki = blok
    veri = b"".join(cikti)
    n = veri[-1]
    if not 1 <= n <= BLOK or veri[-n:] != bytes([n]) * n:
        raise SifreCozmeHatasi("Geçersiz dolgu")
    return veri[:-n]
