"""Sohbet ekranı: solda sohbet listesi, sağda mesajlar."""
from html import escape

from PyQt5.QtCore import Qt, QTimer
from PyQt5.QtWidgets import (QHBoxLayout, QLabel, QLineEdit, QListWidget, QListWidgetItem,
                             QMessageBox, QPushButton, QTextBrowser, QVBoxLayout, QWidget)

from servisler.sohbet_servisi import SohbetHatasi

YENILEME_MS = 1500


class SohbetPenceresi(QWidget):
    def __init__(self, kullanici_adi, sohbet_servisi):
        super().__init__()
        self._servis = sohbet_servisi
        self._secili = None          # Seçili Sohbet
        self._son_id = 0             # Ekrana yazılan son mesaj
        self._bilinen = []           # Listede gösterilen sohbet id'leri
        self.setWindowTitle(f"Kripto Mesaj - {kullanici_adi}")
        self.resize(760, 480)

        self.liste = QListWidget()
        self.liste.setMaximumWidth(230)
        self.liste.currentItemChanged.connect(self._sohbet_secildi)
        self.baslik = QLabel("Soldan bir sohbet seçin.")
        self.ekran = QTextBrowser()
        self.girdi = QLineEdit()
        self.girdi.setPlaceholderText("Mesajınızı yazın")
        self.girdi.returnPressed.connect(self._gonder)
        self.dugme = QPushButton("Gönder")
        self.dugme.clicked.connect(self._gonder)

        alt = QHBoxLayout()
        alt.addWidget(self.girdi)
        alt.addWidget(self.dugme)
        sag = QVBoxLayout()
        sag.addWidget(self.baslik)
        sag.addWidget(self.ekran)
        sag.addLayout(alt)
        ana = QHBoxLayout(self)
        ana.addWidget(self.liste)
        ana.addLayout(sag)

        self._yazma_izni(False)
        self._yenile()
        # Yeni mesajlar ve kullanıcılar belirli aralıklarla sorgulanır
        self._zamanlayici = QTimer(self)
        self._zamanlayici.timeout.connect(self._yenile)
        self._zamanlayici.start(YENILEME_MS)

    def _yazma_izni(self, acik):
        self.girdi.setEnabled(acik)
        self.dugme.setEnabled(acik)

    def _yenile(self):
        sohbetler = self._servis.sohbetleri_listele()
        kimlikler = [s.id for s, _ad, _k in sohbetler]
        if kimlikler != self._bilinen:       # Yeni kullanıcı gelmişse liste yeniden kurulur
            self._bilinen = kimlikler
            secili_id = self._secili.id if self._secili else None
            self.liste.blockSignals(True)
            self.liste.clear()
            for sohbet, ad, katilimci in sohbetler:
                oge = QListWidgetItem(ad if katilimci else f"{ad} (şifreli)")
                oge.setData(Qt.UserRole, (sohbet, ad, katilimci))
                self.liste.addItem(oge)
                if sohbet.id == secili_id:
                    self.liste.setCurrentItem(oge)
            self.liste.blockSignals(False)
        self._mesajlari_getir()

    def _sohbet_secildi(self, oge, _onceki=None):
        if oge is None:
            return
        self._secili, ad, katilimci = oge.data(Qt.UserRole)
        self._son_id = 0
        self.ekran.clear()
        self._yazma_izni(katilimci)
        self.baslik.setText(ad if katilimci else
                            f"{ad}: katılımcı değilsiniz, mesajlar şifreli görünür.")
        self._mesajlari_getir()

    def _mesajlari_getir(self):
        if self._secili is None:
            return
        mesajlar, self._son_id = self._servis.oku(self._secili, self._son_id)
        for m in mesajlar:
            # escape: mesaj içindeki HTML etiketleri çalıştırılmaz, yazı olarak görünür
            gonderen = "Siz" if m.benden else escape(m.gonderen)
            saat = m.zaman.astimezone().strftime("%H:%M")
            renk = "#000000" if m.cozuldu else "#a02020"
            self.ekran.append(f"<b>{gonderen}</b> <small>{saat}</small><br>"
                              f"<span style='color:{renk}'>{escape(m.metin)}</span><br>")

    def _gonder(self, *_):
        if self._secili is None:
            return
        try:
            self._servis.gonder(self._secili, self.girdi.text())
        except SohbetHatasi as hata:
            QMessageBox.warning(self, "Mesaj", str(hata))
            return
        self.girdi.clear()
        self._mesajlari_getir()

    def closeEvent(self, olay):
        self._zamanlayici.stop()     # Kapanan pencere sorgu göndermeye devam etmesin
        super().closeEvent(olay)
