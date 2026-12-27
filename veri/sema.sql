-- Kripto Mesaj veritabanı şeması (PostgreSQL)
-- Hiçbir tabloda parola, özel anahtar ya da mesajın düz metni bulunmaz.

CREATE TABLE IF NOT EXISTS kullanicilar (
    id          SERIAL PRIMARY KEY,
    ad          VARCHAR(30) NOT NULL UNIQUE,
    tuz         BYTEA   NOT NULL,          -- PBKDF2 tuzu (16 bayt, rastgele)
    dogrulayici BYTEA   NOT NULL,          -- Paroladan türetilen özet
    yineleme    INTEGER NOT NULL,
    rsa_n       TEXT    NOT NULL,          -- Açık anahtar (onaltılık)
    rsa_e       INTEGER NOT NULL,
    ozel_iv     BYTEA   NOT NULL,          -- Şifrelenmiş RSA özel anahtarı
    ozel_sifreli BYTEA  NOT NULL,
    ozel_hmac   BYTEA   NOT NULL
);

CREATE TABLE IF NOT EXISTS sohbetler (
    id       SERIAL PRIMARY KEY,
    kisi1_id INTEGER NOT NULL REFERENCES kullanicilar(id),
    kisi2_id INTEGER NOT NULL REFERENCES kullanicilar(id),
    CHECK (kisi1_id < kisi2_id),           -- A-B ile B-A aynı sohbettir
    UNIQUE (kisi1_id, kisi2_id)
);

-- Her sohbetin anahtarı iki kez, her katılımcının RSA açık anahtarıyla sarılıp saklanır.
-- Üçüncü kişinin burada satırı olmadığı için anahtara ulaşamaz.
CREATE TABLE IF NOT EXISTS sohbet_anahtarlari (
    sohbet_id      INTEGER NOT NULL REFERENCES sohbetler(id),
    kullanici_id   INTEGER NOT NULL REFERENCES kullanicilar(id),
    sarili_anahtar BYTEA   NOT NULL,
    PRIMARY KEY (sohbet_id, kullanici_id)
);

CREATE TABLE IF NOT EXISTS mesajlar (
    id            SERIAL PRIMARY KEY,
    sohbet_id     INTEGER NOT NULL REFERENCES sohbetler(id),
    gonderen_id   INTEGER NOT NULL REFERENCES kullanicilar(id),
    iv            BYTEA   NOT NULL CHECK (octet_length(iv) = 16),
    sifreli_metin BYTEA   NOT NULL,
    hmac          BYTEA   NOT NULL CHECK (octet_length(hmac) = 32),
    zaman         TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS ix_mesajlar_sohbet ON mesajlar (sohbet_id, id);
