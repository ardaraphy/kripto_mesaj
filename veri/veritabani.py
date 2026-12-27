"""PostgreSQL bağlantısı."""
from contextlib import contextmanager
from pathlib import Path

import psycopg2


class Veritabani:
    def __init__(self, ayarlar):
        """ayarlar: host, port, dbname, user, password anahtarlarını içeren sözlük."""
        self._baglanti = psycopg2.connect(**ayarlar)

    @contextmanager
    def imlec(self):
        """Blok hatasız biterse işlemi onaylar (commit), hata olursa geri alır (rollback)."""
        with self._baglanti:
            with self._baglanti.cursor() as imlec:
                yield imlec

    def semayi_kur(self):
        sql = (Path(__file__).parent / "sema.sql").read_text(encoding="utf-8")
        with self.imlec() as im:
            im.execute(sql)

    def kapat(self):
        self._baglanti.close()
