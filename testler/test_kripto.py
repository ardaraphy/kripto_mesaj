"""
Kendi algoritmalarımızı standartlardaki örneklerle sınar.
hashlib ve hmac yalnızca burada, sonuçları karşılaştırmak için kullanılır.
Çalıştırma: python -m unittest discover -s testler -t .
"""
import hashlib
import hmac as std_hmac
import secrets
import unittest

from kripto import aes, hibrit, hmac_kdf, rsa, sha256


class Sha256Testi(unittest.TestCase):
    def test_standart_ornek(self):
        self.assertEqual(sha256.ozetle(b"abc").hex(),
                         "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")

    def test_farkli_uzunluklar(self):
        for n in range(0, 200):   # Dolgu sınırlarını (55, 56, 64...) kapsar
            v = secrets.token_bytes(n)
            self.assertEqual(sha256.ozetle(v), hashlib.sha256(v).digest())


class HmacTesti(unittest.TestCase):
    def test_karsilastirma(self):
        for n in (0, 1, 32, 64, 65, 200):
            k, v = secrets.token_bytes(n), secrets.token_bytes(100)
            self.assertEqual(hmac_kdf.hmac_sha256(k, v), std_hmac.new(k, v, "sha256").digest())

    def test_pbkdf2(self):
        self.assertEqual(hmac_kdf.pbkdf2(b"parola", b"tuz12345", 50, 40),
                         hashlib.pbkdf2_hmac("sha256", b"parola", b"tuz12345", 50, 40))


class AesTesti(unittest.TestCase):
    ANAHTAR = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")

    def test_fips197_ek_c1(self):
        a = aes.Aes128(bytes(range(16)))
        duz = bytes.fromhex("00112233445566778899aabbccddeeff")
        sifreli = a.blok_sifrele(duz)
        self.assertEqual(sifreli.hex(), "69c4e0d86a7b0430d8cdb78070b4c55a")
        self.assertEqual(a.blok_coz(sifreli), duz)

    def test_sp800_38a_cbc(self):
        duz = bytes.fromhex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51")
        sifreli = aes.cbc_sifrele(self.ANAHTAR, bytes(range(16)), duz)
        self.assertEqual(sifreli[:32].hex(),
                         "7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2")

    def test_gidis_donus(self):
        for n in range(0, 50):
            v, iv = secrets.token_bytes(n), secrets.token_bytes(16)
            self.assertEqual(aes.cbc_coz(self.ANAHTAR, iv, aes.cbc_sifrele(self.ANAHTAR, iv, v)), v)


class RsaTesti(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.acik, cls.ozel = rsa.anahtar_cifti_uret(2048)

    def test_anahtar_boyu(self):
        self.assertEqual(self.acik.n.bit_length(), 2048)

    def test_us_alma_ve_ters(self):
        for _ in range(20):
            a, b, m = (secrets.randbits(256) | 1 for _ in range(3))
            self.assertEqual(rsa.us_al_mod(a, b, m), pow(a, b, m))
        self.assertEqual(rsa.mod_ters(3, 11), 4)

    def test_asallik(self):
        self.assertTrue(rsa.asal_mi(2 ** 127 - 1))
        self.assertFalse(rsa.asal_mi(561))                       # Carmichael sayısı
        self.assertFalse(rsa.asal_mi((2 ** 127 - 1) * (2 ** 89 - 1)))

    def test_gidis_donus_ve_rastgelelik(self):
        c1, c2 = rsa.sifrele(self.acik, b"anahtar"), rsa.sifrele(self.acik, b"anahtar")
        self.assertNotEqual(c1, c2)
        self.assertEqual(rsa.coz(self.ozel, c1), b"anahtar")

    def test_bozuk_veri(self):
        c = bytearray(rsa.sifrele(self.acik, b"anahtar"))
        c[100] ^= 1
        with self.assertRaises(rsa.RsaHatasi):
            rsa.coz(self.ozel, bytes(c))


class HibritTesti(unittest.TestCase):
    def test_degisiklik_yakalanir(self):
        k = hibrit.SohbetAnahtari.uret()
        p = hibrit.paketle(k, "Merhaba ğüşiöç".encode(), b"1|1")
        self.assertEqual(hibrit.paketi_ac(k, p, b"1|1").decode(), "Merhaba ğüşiöç")
        bozuk = bytes([p.sifreli_metin[0] ^ 1]) + p.sifreli_metin[1:]
        with self.assertRaises(hibrit.ButunlukHatasi):
            hibrit.paketi_ac(k, hibrit.SifreliPaket(p.iv, bozuk, p.hmac), b"1|1")
        with self.assertRaises(hibrit.ButunlukHatasi):
            hibrit.paketi_ac(k, p, b"2|1")      # Başka sohbete taşınmış paket


if __name__ == "__main__":
    unittest.main()
