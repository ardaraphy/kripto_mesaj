"""Backend günlüğü (log). Düz metin, parola ya da anahtar yazılmaz."""
import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path


def gunluk_kur(klasor):
    Path(klasor).mkdir(exist_ok=True)
    gunluk = logging.getLogger("kripto_mesaj")
    gunluk.setLevel(logging.INFO)
    if not gunluk.handlers:
        isleyici = RotatingFileHandler(Path(klasor) / "backend.log", maxBytes=1_000_000,
                                       backupCount=3, encoding="utf-8")
        isleyici.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
        gunluk.addHandler(isleyici)
    return gunluk
