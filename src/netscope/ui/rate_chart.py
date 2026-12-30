from datetime import datetime

from PySide6.QtCore import QPointF
from PySide6.QtGui import QColor, QPainter, QPen
from PySide6.QtWidgets import QWidget


class RateChart(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.points: list[tuple[int, int]] = []
        self.setMinimumHeight(130)
        self.setMaximumHeight(170)
        self.setToolTip(
            "Bytes dos eventos registrados por segundo; janela de 120 s do tempo "
            "dos eventos. Não representa a utilização total da interface."
        )

    def set_points(self, points):
        self.points = points
        self.update()

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.fillRect(self.rect(), QColor("#172536"))
        peak = max((value for _, value in self.points), default=0)
        current = self.points[-1][1] if self.points else 0
        painter.setPen(QColor("#dde8f4"))
        painter.drawText(
            12, 20, f"Bytes/s · eventos registrados   Último: {current:,} B/s   Pico: {peak:,} B/s"
        )
        if not self.points:
            painter.drawText(12, 55, "Sem eventos nesta sessão")
            return
        width, height = max(1, self.width() - 24), max(1, self.height() - 65)
        painter.setPen(QPen(QColor("#62d6cb"), 2))
        previous = None
        for index, (_, value) in enumerate(self.points):
            point = QPointF(
                12 + index * width / max(1, len(self.points) - 1),
                35 + height * (1 - value / max(1, peak)),
            )
            if previous is not None:
                painter.drawLine(previous, point)
            previous = point
        painter.setPen(QColor("#dde8f4"))
        painter.drawText(
            12,
            self.height() - 8,
            datetime.fromtimestamp(self.points[0][0]).strftime("%H:%M:%S")
            + " — "
            + datetime.fromtimestamp(self.points[-1][0]).strftime("%H:%M:%S"),
        )
