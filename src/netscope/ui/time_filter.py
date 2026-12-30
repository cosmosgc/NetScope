from PySide6.QtCore import QDateTime, Signal
from PySide6.QtWidgets import QCheckBox, QDateTimeEdit, QHBoxLayout, QLabel, QVBoxLayout, QWidget


class TimeFilter(QWidget):
    """Inclusive, optional bounds expressed in local time and queried as Unix timestamps."""

    changed = Signal()

    def __init__(self):
        super().__init__()
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        controls = QHBoxLayout()
        self.after_enabled = QCheckBox("De")
        self.before_enabled = QCheckBox("Até")
        self.after = QDateTimeEdit(QDateTime.currentDateTime().addDays(-7))
        self.before = QDateTimeEdit(QDateTime.currentDateTime())
        for check, editor in ((self.after_enabled, self.after), (self.before_enabled, self.before)):
            editor.setDisplayFormat("dd/MM/yyyy HH:mm:ss.zzz")
            editor.setCalendarPopup(True)
            editor.setEnabled(False)
            check.toggled.connect(editor.setEnabled)
            check.toggled.connect(lambda _value: self.changed.emit())
            editor.dateTimeChanged.connect(lambda _value: self.changed.emit())
            controls.addWidget(check)
            controls.addWidget(editor)
        controls.addWidget(QLabel("Horário local · limites inclusivos"))
        controls.addStretch()
        layout.addLayout(controls)
        self.error = QLabel()
        self.error.setStyleSheet("color:#f5bc62;")
        self.error.hide()
        layout.addWidget(self.error)

    def bounds(self) -> tuple[float | None, float | None]:
        after = (
            self.after.dateTime().toMSecsSinceEpoch() / 1000
            if self.after_enabled.isChecked()
            else None
        )
        before = (
            self.before.dateTime().toMSecsSinceEpoch() / 1000
            if self.before_enabled.isChecked()
            else None
        )
        invalid = after is not None and before is not None and after > before
        self.error.setVisible(invalid)
        if invalid:
            self.error.setText("Intervalo inválido: o início deve ser anterior ou igual ao fim.")
            raise ValueError("Intervalo temporal invertido.")
        return after, before
