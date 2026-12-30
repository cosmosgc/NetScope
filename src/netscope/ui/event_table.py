from collections import OrderedDict
from datetime import datetime

from PySide6.QtCore import QAbstractTableModel, QModelIndex, Qt


class EventTableModel(QAbstractTableModel):
    """Virtual rows backed by a bounded LRU of SQLite pages."""

    headers = ["Hora", "Protocolo", "Tipo / origem", "Bytes", "Estado", "Resumo"]

    def __init__(self, repository, parent=None):
        super().__init__(parent)
        self.repository = repository
        self.pages: OrderedDict[int, list[dict]] = OrderedDict()
        self.total = 0
        self.page_size = repository.settings.ui.page_size
        self.sid = ""
        self.offset = 0
        self.filters: dict = {}

    def configure(self, sid, offset, filters, first_page):
        total = max(0, self.repository.event_count(sid, **filters) - offset) if sid else 0
        if (
            sid == self.sid
            and offset == self.offset
            and filters == self.filters
            and total >= self.total
        ):
            # Refresh cached contents (late/out-of-order events can shift positions)
            # without recreating the view or changing its scroll position.
            self.pages.clear()
            if first_page:
                self.pages[0] = first_page
            if total > self.total:
                self.beginInsertRows(QModelIndex(), self.total, total - 1)
                self.total = total
                self.endInsertRows()
            if self.total:
                self.dataChanged.emit(self.index(0, 0), self.index(self.total - 1, 5))
            return
        self.beginResetModel()
        self.sid, self.offset, self.filters = sid, offset, filters
        self.total = total
        self.pages.clear()
        if first_page:
            self.pages[0] = first_page
        self.endResetModel()

    def rowCount(self, parent=None):
        return 0 if parent is not None and parent.isValid() else self.total

    def columnCount(self, parent=None):
        return 0 if parent is not None and parent.isValid() else len(self.headers)

    def record(self, row):
        if not 0 <= row < self.total:
            return {}
        page = row // self.page_size
        if page not in self.pages:
            self.pages[page] = self.repository.events(
                self.sid,
                offset=self.offset + page * self.page_size,
                limit=self.page_size,
                **self.filters,
            )
            if len(self.pages) > 8:
                self.pages.popitem(last=False)
        self.pages.move_to_end(page)
        records = self.pages[page]
        index = row % self.page_size
        return records[index] if index < len(records) else {}

    def data(self, index, role=Qt.ItemDataRole.DisplayRole):
        if not index.isValid() or role not in {
            Qt.ItemDataRole.DisplayRole,
            Qt.ItemDataRole.ToolTipRole,
        }:
            return None
        row = self.record(index.row())
        if not row:
            return None
        return str(
            (
                datetime.fromtimestamp(row["timestamp"]).strftime("%H:%M:%S.%f")[:-3],
                row["protocol"],
                row["content_type"] or row["source"],
                row["size_bytes"],
                row["status"],
                row["summary"],
            )[index.column()]
        )

    def headerData(self, section, orientation, role=Qt.ItemDataRole.DisplayRole):
        if role == Qt.ItemDataRole.DisplayRole and orientation == Qt.Orientation.Horizontal:
            return self.headers[section]
        return None
