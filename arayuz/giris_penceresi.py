"""Kayıt ve giriş ekranı."""
from PyQt5.QtCore import Qt
from PyQt5.QtWidgets import (QApplication, QFormLayout, QHBoxLayout, QLabel, QLineEdit,
                             QMessageBox, QPushButton, QVBoxLayout, QWidget)

from servisler.kimlik_servisi import KimlikHatasi


class GirisPenceresi(QWidget):
    """
    Giriş yapılınca oturum_acildi(oturum) çağrılır. Bu pencere açık kalır;
    böylece A, B ve C aynı bilgisayarda ayrı pencerelerde oturum açabilir.
    """

    def __init__(self, kimlik_servisi, oturum_acildi):
        super().__init__()
        self._kimlik = kimlik_servisi
        self._oturum_acildi = oturum_acildi
        self.setWindowTitle("Kripto Mesaj - Giriş")
        self.setMinimumWidth(360)

        self.ad = QLineEdit()
        self.parola = QLineEdit()
        self.parola.setEchoMode(QLineEdit.Password)
        self.parola.returnPressed.connect(self.giris)
        form = QFormLayout()
        form.addRow("Kullanıcı adı:", self.ad)
        form.addRow("Parola:", self.parola)

        giris = QPushButton("Giriş yap")
        giris.clicked.connect(self.giris)
        kayit = QPushButton("Kayıt ol")
        kayit.clicked.connect(self.kayit)
        dugmeler = QHBoxLayout()
        dugmeler.addWidget(kayit)
        dugmeler.addWidget(giris)

        duzen = QVBoxLayout(self)
        duzen.addWidget(QLabel("Her kullanıcı ayrı bir pencerede açılır."))
        duzen.addLayout(form)
        duzen.addLayout(dugmeler)

    def _bekleterek(self, islem):
        """Uzun süren işlem boyunca bekleme imleci gösterir; hata olursa bildirir."""
        QApplication.setOverrideCursor(Qt.WaitCursor)
        try:
            return islem(self.ad.text(), self.parola.text()), None
        except KimlikHatasi as hata:
            return None, str(hata)
        finally:
            QApplication.restoreOverrideCursor()

    def kayit(self, *_):
        _sonuc, hata = self._bekleterek(self._kimlik.kayit_ol)
        if hata:
            QMessageBox.warning(self, "Kayıt", hata)
        else:
            QMessageBox.information(self, "Kayıt", "Kayıt tamamlandı. Giriş yapabilirsiniz.")

    def giris(self, *_):
        oturum, hata = self._bekleterek(self._kimlik.giris_yap)
        if hata:
            QMessageBox.warning(self, "Giriş", hata)
            return
        self.ad.clear()
        self.parola.clear()
        self._oturum_acildi(oturum)
