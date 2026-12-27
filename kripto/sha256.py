"""SHA-256 özet fonksiyonu (FIPS 180-4). Hazır kütüphane kullanılmaz."""

MASKE = 0xFFFFFFFF  # Tüm toplamalar 32 bitte tutulur (mod 2^32)

# İlk 64 asal sayının küpköklerinin kesirli kısmından gelen tur sabitleri
K = (
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3, 0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
    0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13, 0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
    0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208, 0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
)

# İlk 8 asal sayının kareköklerinden gelen başlangıç değerleri
BASLANGIC = (
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
)

BLOK_BOYU = 64   # bayt
OZET_BOYU = 32   # bayt


def _sag_dondur(x, n):
    """32 bitlik x değerini n bit sağa döndürür."""
    return ((x >> n) | (x << (32 - n))) & MASKE


def sikistir(durum, blok):
    """Tek bir 64 baytlık bloğu işler ve yeni 8 kelimelik durumu döndürür."""
    # 1) Mesaj takvimi: 16 kelime 64 kelimeye genişletilir
    w = [int.from_bytes(blok[i:i + 4], "big") for i in range(0, 64, 4)]
    for t in range(16, 64):
        x, y = w[t - 15], w[t - 2]
        s0 = _sag_dondur(x, 7) ^ _sag_dondur(x, 18) ^ (x >> 3)
        s1 = _sag_dondur(y, 17) ^ _sag_dondur(y, 19) ^ (y >> 10)
        w.append((w[t - 16] + s0 + w[t - 7] + s1) & MASKE)

    # 2) 64 tur
    a, b, c, d, e, f, g, h = durum
    for t in range(64):
        S1 = _sag_dondur(e, 6) ^ _sag_dondur(e, 11) ^ _sag_dondur(e, 25)
        secim = (e & f) ^ (~e & g)
        t1 = (h + S1 + secim + K[t] + w[t]) & MASKE
        S0 = _sag_dondur(a, 2) ^ _sag_dondur(a, 13) ^ _sag_dondur(a, 22)
        cogunluk = (a & b) ^ (a & c) ^ (b & c)
        t2 = (S0 + cogunluk) & MASKE
        h, g, f, e, d, c, b, a = g, f, e, (d + t1) & MASKE, c, b, a, (t1 + t2) & MASKE

    # 3) Bloğun sonucu önceki duruma eklenir
    return tuple((x + y) & MASKE for x, y in zip(durum, (a, b, c, d, e, f, g, h)))


def ozetle(veri, durum=BASLANGIC, onceki_uzunluk=0):
    """
    Verinin 32 baytlık SHA-256 özetini döndürür.

    durum ve onceki_uzunluk, HMAC içinde ilk bloğu tekrar tekrar
    hesaplamamak için kullanılır; normal kullanımda verilmez.
    """
    toplam_bit = (onceki_uzunluk + len(veri)) * 8
    # Dolgu: 0x80, gerektiği kadar 0x00 ve 64 bitlik mesaj uzunluğu
    dolgulu = veri + b"\x80"
    dolgulu += b"\x00" * ((56 - len(dolgulu)) % BLOK_BOYU)
    dolgulu += toplam_bit.to_bytes(8, "big")

    for i in range(0, len(dolgulu), BLOK_BOYU):
        durum = sikistir(durum, dolgulu[i:i + BLOK_BOYU])
    return b"".join(x.to_bytes(4, "big") for x in durum)
