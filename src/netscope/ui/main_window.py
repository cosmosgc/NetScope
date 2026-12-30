import json
import sys
import time
from pathlib import Path

from PySide6.QtCore import QItemSelectionModel, QSize, Qt, QThread, QTimer, Signal
from PySide6.QtGui import QIcon, QKeySequence, QPixmap, QShortcut
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QSpinBox,
    QSplitter,
    QStackedWidget,
    QTableView,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from netscope.capture.interfaces import find_tshark, list_interfaces
from netscope.capture.manager import CaptureManager
from netscope.capture.scope import CaptureScope
from netscope.config import Settings
from netscope.services.export import export_artifacts
from netscope.services.image_test import create_image_test_session
from netscope.storage.repository import Repository
from netscope.ui.event_table import EventTableModel
from netscope.ui.gallery import ThumbnailCache, ThumbnailWorker
from netscope.ui.json_view import JsonView
from netscope.ui.rate_chart import RateChart
from netscope.ui.time_filter import TimeFilter


class ImportWorker(QThread):
    session_started = Signal(str)
    progress = Signal(int)
    completed = Signal(str)
    failed = Signal(str)

    def __init__(
        self,
        manager: CaptureManager,
        *,
        path: Path | None = None,
        interface: str | None = None,
        scope: CaptureScope | None = None,
        store_content: bool = False,
        keylog: Path | None = None,
    ):
        super().__init__()
        self.manager, self.path = manager, path
        self.interface, self.scope = interface, scope
        self.store_content, self.keylog = store_content, keylog
        self.last_progress = 0.0
        self.latest_count = 0

    def report(self, count: int):
        self.latest_count = count
        now = time.monotonic()
        if now - self.last_progress >= 0.25:
            self.progress.emit(count)
            self.last_progress = now

    def run(self):
        try:
            self.manager.on_session = self.session_started.emit
            if self.path:
                sid = self.manager.import_file(
                    self.path,
                    store_content=self.store_content,
                    keylog=self.keylog,
                    progress=self.report,
                )
            else:
                assert self.interface and self.scope
                sid = self.manager.live(
                    self.interface,
                    self.scope,
                    store_content=self.store_content,
                    keylog=self.keylog,
                    progress=self.report,
                )
            self.completed.emit(sid)
        except Exception as exc:
            self.failed.emit(
                f"Importação/captura interrompida ({type(exc).__name__}). "
                "Verifique formato, limites e TShark/Npcap."
            )
        finally:
            self.keylog = None


class MainWindow(QMainWindow):
    def __init__(self, settings: Settings):
        super().__init__()
        self.settings = settings
        self.repository = Repository(settings)
        self.repository.expire()
        self.worker: ImportWorker | None = None
        self.thumbnail_workers: list[ThumbnailWorker] = []
        self.thumbnail_cache = ThumbnailCache()
        self.gallery_generation = 0
        self.closing = False
        self.sid = ""
        self.offset = 0
        self.rows: list[dict] = []
        self.active_sid = ""
        self.live_sid = ""
        self.worker_is_live = False
        self.preserved_event_id = ""
        self.restoring_selection = False
        self.pending_refresh = False
        self.displayed_count = 0
        self.active_timer = QTimer(self)
        self.active_timer.setInterval(settings.ui.refresh_interval_ms)
        self.active_timer.timeout.connect(self.refresh_active_page)
        self.setWindowTitle("NetScope — Inspetor local")
        self.resize(1260, 820)
        container = QWidget()
        self.setCentralWidget(container)
        outer = QVBoxLayout(container)
        toolbar = QHBoxLayout()
        title = QLabel("NETSCOPE  /  Laboratório de rede")
        title.setStyleSheet("font-size:20px;font-weight:700;color:#62d6cb;padding:8px;")
        toolbar.addWidget(title)
        toolbar.addStretch()
        self.open_button = QPushButton("Abrir captura")
        self.open_button.clicked.connect(self.open_capture)
        toolbar.addWidget(self.open_button)
        self.live_button = QPushButton("Nova sessão")
        self.live_button.clicked.connect(self.new_live)
        toolbar.addWidget(self.live_button)
        self.stop_button = QPushButton("Parar")
        self.stop_button.setEnabled(False)
        self.stop_button.clicked.connect(self.stop)
        toolbar.addWidget(self.stop_button)
        self.return_live_button = QPushButton("Voltar à live")
        self.return_live_button.setEnabled(False)
        self.return_live_button.clicked.connect(self.return_to_live)
        toolbar.addWidget(self.return_live_button)
        self.image_test_button = QPushButton("Testar imagens")
        self.image_test_button.setToolTip(
            "Cria PNG, JPEG, WebP e GIF sintéticos localmente; não acessa a rede."
        )
        self.image_test_button.clicked.connect(self.test_images)
        toolbar.addWidget(self.image_test_button)
        configuration = QPushButton("Configurações")
        configuration.clicked.connect(self.configure)
        toolbar.addWidget(configuration)
        outer.addLayout(toolbar)
        self.persist = QCheckBox("Salvar conteúdo redigido e imagens nesta sessão")
        self.persist.setChecked(settings.privacy.store_content)
        self.persist.setToolTip(f"Imagens validadas: {settings.app.data_dir.resolve() / 'images'}")
        outer.addWidget(self.persist)
        splitter = QSplitter()
        outer.addWidget(splitter, 1)
        sidebar = QWidget()
        side = QVBoxLayout(sidebar)
        side.addWidget(QLabel("SESSÕES LOCAIS"))
        self.session_list = QListWidget()
        self.session_list.currentItemChanged.connect(self.select_session)
        side.addWidget(self.session_list, 1)
        self.navigation = QListWidget()
        self.navigation.addItems(["Eventos", "Fluxos", "Mensagens", "Imagens", "Estatísticas"])
        self.navigation.setCurrentRow(0)
        self.navigation.currentRowChanged.connect(self.category_changed)
        side.addWidget(self.navigation)
        delete_button = QPushButton("Excluir sessão")
        delete_button.clicked.connect(self.delete_session)
        side.addWidget(delete_button)
        splitter.addWidget(sidebar)
        content = QWidget()
        content_layout = QVBoxLayout(content)
        self.filter = QLineEdit()
        self.filter.setPlaceholderText("Filtrar protocolo, IP, tipo MIME ou URL…")
        self.filter.setClearButtonEnabled(True)
        self.filter.textChanged.connect(self.queue_filter)
        content_layout.addWidget(self.filter)
        search_shortcut = QShortcut(QKeySequence("Ctrl+F"), self)
        search_shortcut.activated.connect(self.filter.setFocus)
        options = QHBoxLayout()
        self.follow_live = QCheckBox("Seguir últimos eventos")
        self.follow_live.setToolTip("Rola até o último evento quando chegam novos dados.")
        options.addWidget(self.follow_live)
        clear_filters = QPushButton("Limpar filtros")
        clear_filters.clicked.connect(self.clear_filters)
        options.addWidget(clear_filters)
        chart_visible = QCheckBox("Gráfico de bytes/s")
        chart_visible.setChecked(True)
        options.addWidget(chart_visible)
        options.addStretch()
        content_layout.addLayout(options)
        self.time_filter = TimeFilter()
        self.time_filter.changed.connect(self.queue_filter)
        content_layout.addWidget(self.time_filter)
        self.rate_chart = RateChart()
        chart_visible.toggled.connect(self.rate_chart.setVisible)
        content_layout.addWidget(self.rate_chart)
        self.chart_timer = QTimer(self)
        self.chart_timer.setInterval(1000)
        self.chart_timer.timeout.connect(self.refresh_chart)
        self.filter_timer = QTimer(self)
        self.filter_timer.setSingleShot(True)
        self.filter_timer.setInterval(200)
        self.filter_timer.timeout.connect(self.reload)
        self.stack = QStackedWidget()
        self.table = QTableView()
        self.event_model = EventTableModel(self.repository, self.table)
        self.table.setModel(self.event_model)
        self.table.setSelectionBehavior(QTableView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QTableView.SelectionMode.ExtendedSelection)
        self.table.setEditTriggers(QTableView.EditTrigger.NoEditTriggers)
        self.table.setWordWrap(False)
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        for column, width in enumerate([115, 90, 180, 90, 100, 350]):
            self.table.setColumnWidth(column, width)
        self.table.verticalHeader().setDefaultSectionSize(26)
        self.table.verticalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Fixed)
        self.table.verticalHeader().hide()
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.selectionModel().selectionChanged.connect(self.show_selected)
        self.stack.addWidget(self.table)
        self.gallery = QListWidget()
        self.gallery.setViewMode(QListWidget.ViewMode.IconMode)
        self.gallery.setIconSize(QSize(150, 120))
        self.gallery.setGridSize(QSize(180, 175))
        self.gallery.setUniformItemSizes(True)
        self.gallery.setMovement(QListWidget.Movement.Static)
        self.gallery.setWordWrap(False)
        self.gallery.setResizeMode(QListWidget.ResizeMode.Adjust)
        self.gallery.setSelectionMode(QListWidget.SelectionMode.ExtendedSelection)
        self.gallery.itemSelectionChanged.connect(self.show_gallery_selected)
        self.stack.addWidget(self.gallery)
        self.stats = QPlainTextEdit()
        self.stats.setReadOnly(True)
        self.stack.addWidget(self.stats)
        self.detail = QPlainTextEdit()
        self.detail.setReadOnly(True)
        self.detail.setPlaceholderText("Selecione um evento para visualizar metadados e conteúdo.")
        self.json_view = JsonView()
        self.detail_tabs = QTabWidget()
        self.detail_tabs.addTab(self.detail, "Detalhes")
        self.detail_tabs.addTab(self.json_view, "Campos JSON")
        self.detail_tabs.setTabEnabled(1, False)
        vertical = QSplitter(Qt.Orientation.Vertical)
        vertical.addWidget(self.stack)
        vertical.addWidget(self.detail_tabs)
        vertical.setSizes([430, 190])
        content_layout.addWidget(vertical, 1)
        footer = QHBoxLayout()
        previous = QPushButton("← Anterior")
        previous.clicked.connect(lambda: self.change_page(-1))
        footer.addWidget(previous)
        self.page_label = QLabel("Página 1")
        footer.addWidget(self.page_label)
        following = QPushButton("Próxima →")
        following.clicked.connect(lambda: self.change_page(1))
        footer.addWidget(following)
        footer.addStretch()
        export_button = QPushButton("Exportar objetos selecionados")
        export_button.clicked.connect(self.export_selected)
        footer.addWidget(export_button)
        content_layout.addLayout(footer)
        splitter.addWidget(content)
        splitter.setSizes([235, 1025])
        self.statusBar().showMessage(
            f"Local • Imagens: {settings.app.data_dir.resolve() / 'images'}"
        )
        self.setStyleSheet("""
            QWidget { background:#111b29; color:#dde8f4; font-size:13px; }
            QLineEdit,QPlainTextEdit,QListWidget,QTableWidget,QTreeWidget {
                background:#172536; border:1px solid #2c4056; border-radius:5px;
                selection-background-color:#225d69;
            }
            QPushButton { background:#243c50; padding:8px 12px; border-radius:5px; }
            QPushButton:hover { background:#326173; }
            QPushButton:disabled { color:#6b7a8c; }
            QHeaderView::section { background:#243c50; padding:7px; border:0; }
            QStatusBar { color:#62d6cb; }
        """)
        self.refresh_sessions()

    def refresh_sessions(self, selected: str = ""):
        selected = selected or self.sid
        sessions = self.repository.sessions()
        session_ids = {row["id"] for row in sessions}
        if self.live_sid and self.live_sid not in session_ids:
            self.live_sid = ""
        self.session_list.blockSignals(True)
        self.session_list.clear()
        index = -1
        for row in sessions:
            item = QListWidgetItem(f"{row['name']}\n{row['source_type']} · {row['status']}")
            item.setData(Qt.ItemDataRole.UserRole, row["id"])
            self.session_list.addItem(item)
            if row["id"] == selected:
                index = self.session_list.count() - 1
        self.session_list.setCurrentRow(index if index >= 0 else 0)
        self.session_list.blockSignals(False)
        current = self.session_list.currentItem()
        sid = current.data(Qt.ItemDataRole.UserRole) if current else ""
        if sid != self.sid:
            self.select_session(current, None)
        self.update_live_button()

    def select_session(self, current, _previous):
        self.sid = current.data(Qt.ItemDataRole.UserRole) if current else ""
        self.offset = 0
        self.reload()
        self.refresh_chart()
        self.update_live_button()

    def refresh_chart(self):
        self.rate_chart.set_points(self.repository.byte_rates(self.sid) if self.sid else [])

    def clear_filters(self):
        self.filter.clear()
        self.time_filter.after_enabled.setChecked(False)
        self.time_filter.before_enabled.setChecked(False)
        self.offset = 0
        self.queue_filter()

    def update_live_button(self):
        self.return_live_button.setEnabled(bool(self.live_sid and self.sid != self.live_sid))

    def return_to_live(self):
        if self.live_sid:
            self.refresh_sessions(self.live_sid)

    def test_images(self):
        if self.worker and self.worker.isRunning():
            QMessageBox.information(self, "Teste de imagens", "Aguarde a sessão ativa terminar.")
            return
        try:
            sid = create_image_test_session(self.repository)
            self.navigation.setCurrentRow(3)
            self.refresh_sessions(sid)
            self.statusBar().showMessage(
                f"4 imagens sintéticas salvas em {self.settings.app.data_dir.resolve() / 'images'}"
            )
        except Exception:
            QMessageBox.warning(self, "Teste de imagens", "Não foi possível criar as imagens.")

    def category_changed(self, _index):
        self.offset = 0
        self.detail.clear()
        self.reload()

    def queue_filter(self):
        self.offset = 0
        self.filter_timer.start()

    def change_page(self, step: int):
        self.offset = max(0, self.offset + step * self.settings.ui.page_size)
        self.reload()

    def reload(self, preserve_selection: bool = False):
        category = self.navigation.currentRow()
        self.time_filter.setEnabled(category in {0, 2, 3})
        selected_ids = set()
        if preserve_selection:
            if category == 3:
                selected_ids = {
                    item.data(Qt.ItemDataRole.UserRole)["id"]
                    for item in self.gallery.selectedItems()
                }
            else:
                selected_ids = {
                    self.event_model.record(item.row())["id"]
                    for item in self.table.selectionModel().selectedRows()
                    if self.event_model.record(item.row())
                }
            if self.preserved_event_id:
                selected_ids = {self.preserved_event_id}
            elif selected_ids:
                self.preserved_event_id = next(iter(selected_ids))
        else:
            self.preserved_event_id = ""
        new_rows: list[dict] = []
        if self.sid and category in {0, 2, 3}:
            try:
                after, before = self.time_filter.bounds()
            except ValueError:
                # Invalid ranges produce no query/results, rather than silently ignoring a bound.
                pass
            else:
                active_filters = dict(
                    query=self.filter.text(),
                    category={2: "messages", 3: "images"}.get(category, ""),
                    after=after,
                    before=before,
                )
                new_rows = self.repository.events(
                    self.sid,
                    **active_filters,
                    offset=self.offset,
                    limit=self.settings.ui.page_size,
                )
                if (
                    preserve_selection
                    and selected_ids
                    and not (selected_ids & {row["id"] for row in new_rows})
                ):
                    position = self.repository.event_position(
                        self.sid, next(iter(selected_ids)), **active_filters
                    )
                    if position is not None:
                        self.offset = (
                            position // self.settings.ui.page_size * self.settings.ui.page_size
                        )
                        new_rows = self.repository.events(
                            self.sid,
                            **active_filters,
                            offset=self.offset,
                            limit=self.settings.ui.page_size,
                        )
        if (
            preserve_selection
            and category == 3
            and self.stack.currentWidget() == self.gallery
            and new_rows == self.rows
        ):
            return
        self.detail.clear()
        self.json_view.clear()
        self.detail_tabs.setTabEnabled(1, False)
        self.gallery_generation += 1
        for worker in self.thumbnail_workers:
            worker.cancelled.set()
        self.thumbnail_workers = [worker for worker in self.thumbnail_workers if worker.isRunning()]
        if not self.sid:
            self.rows = []
            self.event_model.configure("", 0, {}, [])
            self.gallery.clear()
            self.detail.clear()
            self.stats.clear()
            return
        self.page_label.setText(f"Página {self.offset // self.settings.ui.page_size + 1}")
        if category == 4:
            self.stack.setCurrentWidget(self.stats)
            self.stats.setPlainText(
                json.dumps(self.repository.statistics(self.sid), indent=2, ensure_ascii=False)
            )
            return
        if category == 1:
            self.stack.setCurrentWidget(self.stats)
            self.stats.setPlainText(
                json.dumps(self.repository.flows(self.sid), indent=2, ensure_ascii=False)
            )
            return
        self.rows = new_rows
        if category == 3:
            self.stack.setCurrentWidget(self.gallery)
            scroll = self.gallery.verticalScrollBar().value()
            existing = {
                self.gallery.item(index).data(Qt.ItemDataRole.UserRole)["id"]: (
                    self.gallery.item(index).icon(),
                    self.gallery.item(index).text(),
                )
                for index in range(self.gallery.count())
            }
            self.gallery.setUpdatesEnabled(False)
            self.gallery.clear()
            for row in self.rows:
                item = QListWidgetItem("Carregando miniatura…")
                item.setSizeHint(QSize(170, 165))
                if row["id"] in existing:
                    icon, text = existing[row["id"]]
                    item.setIcon(icon)
                    item.setText(text)
                item.setData(Qt.ItemDataRole.UserRole, row)
                self.gallery.addItem(item)
                if row["id"] in selected_ids:
                    item.setSelected(True)
            self.gallery.doItemsLayout()
            if preserve_selection:
                self.gallery.verticalScrollBar().setValue(scroll)
            self.gallery.setUpdatesEnabled(True)
            worker = ThumbnailWorker(
                self.repository, self.rows, self.thumbnail_cache, self.gallery_generation
            )
            worker.ready.connect(self.thumbnail_ready)
            worker.finished.connect(self.on_thumbnail_finished)
            self.thumbnail_workers.append(worker)
            worker.start()
        else:
            self.stack.setCurrentWidget(self.table)
            scroll = self.table.verticalScrollBar().value()
            self.restoring_selection = True
            try:
                try:
                    after, before = self.time_filter.bounds()
                except ValueError:
                    self.event_model.configure("", 0, {}, [])
                else:
                    self.event_model.configure(
                        self.sid,
                        self.offset,
                        {
                            "query": self.filter.text(),
                            "category": "messages" if category == 2 else "",
                            "after": after,
                            "before": before,
                        },
                        self.rows,
                    )
                if preserve_selection:
                    self.table.verticalScrollBar().setValue(scroll)
                    self.table.clearSelection()
                    for index, row in enumerate(self.rows):
                        if row.get("id") in selected_ids:
                            self.table.selectionModel().select(
                                self.event_model.index(index, 0),
                                QItemSelectionModel.SelectionFlag.Select
                                | QItemSelectionModel.SelectionFlag.Rows,
                            )
            finally:
                self.restoring_selection = False
            if self.follow_live.isChecked() and self.sid == self.active_sid:
                self.table.scrollToBottom()
            if selected_ids:
                self.show_selected()

    def thumbnail_ready(self, generation: int, event_id: str, png: bytes, metadata: dict):
        if generation != self.gallery_generation:
            return
        for index in range(self.gallery.count()):
            item = self.gallery.item(index)
            if item.data(Qt.ItemDataRole.UserRole)["id"] == event_id:
                pixmap = QPixmap()
                pixmap.loadFromData(png)
                item.setIcon(QIcon(pixmap))
                item.setText(f"{metadata['mime_type']}\n{metadata['width']} × {metadata['height']}")
                break

    def on_thumbnail_finished(self):
        if self.closing:
            self.close()

    def show_details(self, row: dict):
        self.json_view.clear()
        self.detail_tabs.setTabEnabled(1, False)
        text = json.dumps(row, indent=2, ensure_ascii=False)
        if row.get("artifact_id"):
            metadata, data = self.repository.artifact(row["artifact_id"])
            if metadata["mime_type"] == "application/json" or metadata["mime_type"].endswith(
                "+json"
            ):
                self.detail_tabs.setTabEnabled(1, self.json_view.load(data))
            text += "\n\nARTEFATO\n" + json.dumps(metadata, indent=2, ensure_ascii=False)
            if metadata["mime_type"].startswith("text/") or "json" in metadata["mime_type"]:
                text += "\n\nCONTEÚDO REDIGIDO\n" + data[:100_000].decode("utf-8", errors="replace")
                if len(data) > 100_000:
                    text += "\n[Prévia limitada a 100 KB]"
        else:
            text += "\n\nConteúdo indisponível, não persistido ou incompleto."
        self.detail.setPlainText(text)

    def show_selected(self):
        selected = self.table.selectionModel().selectedRows()
        if selected:
            row = self.event_model.record(selected[0].row())
            if row:
                if not self.restoring_selection:
                    self.preserved_event_id = row["id"]
                self.show_details(row)

    def show_gallery_selected(self):
        selected = self.gallery.selectedItems()
        if selected:
            self.show_details(selected[0].data(Qt.ItemDataRole.UserRole))

    def open_capture(self):
        name, _ = QFileDialog.getOpenFileName(
            self, "Abrir captura local", "", "Capturas (*.pcap *.pcapng *.cap)"
        )
        if name:
            dialog = QMessageBox(self)
            dialog.setWindowTitle("Segredos de sessão opcionais")
            dialog.setText("Usar arquivo de segredos TLS produzido pelo seu cliente de teste?")
            dialog.setStandardButtons(
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
            )
            dialog.setDefaultButton(QMessageBox.StandardButton.No)
            keylog = None
            if dialog.exec() == QMessageBox.StandardButton.Yes:
                key, _ = QFileDialog.getOpenFileName(self, "Arquivo de segredos TLS")
                keylog = Path(key) if key else None
            self.start_worker(path=Path(name), keylog=keylog)

    def start_worker(self, **kwargs):
        if self.worker and self.worker.isRunning():
            return
        self.worker_is_live = "interface" in kwargs
        manager = CaptureManager(self.settings, self.repository)
        self.worker = ImportWorker(manager, store_content=self.persist.isChecked(), **kwargs)
        self.worker.session_started.connect(self.on_session_started)
        self.worker.progress.connect(self.on_progress)
        self.worker.completed.connect(self.on_complete)
        self.worker.failed.connect(self.on_error)
        self.worker.finished.connect(self.on_finished)
        self.open_button.setEnabled(False)
        self.live_button.setEnabled(False)
        self.image_test_button.setEnabled(False)
        self.stop_button.setEnabled(True)
        self.return_live_button.setEnabled(False)
        self.statusBar().showMessage("INSPEÇÃO ATIVA • processamento local")
        self.active_sid = ""
        self.pending_refresh = False
        self.displayed_count = 0
        self.active_timer.start()
        self.chart_timer.start()
        self.worker.start()

    def on_session_started(self, sid: str):
        self.active_sid = sid
        if self.worker_is_live:
            self.live_sid = sid
        self.refresh_sessions(sid)

    def on_progress(self, count: int):
        self.statusBar().showMessage(f"INSPEÇÃO ATIVA • {count} eventos processados")
        self.pending_refresh = True

    def refresh_active_page(self):
        if self.worker and self.worker.latest_count != self.displayed_count:
            self.displayed_count = self.worker.latest_count
            self.pending_refresh = True
        if self.sid == self.active_sid and self.preserved_event_id:
            visible_ids = {row["id"] for row in self.rows}
            if self.preserved_event_id not in visible_ids:
                try:
                    after, before = self.time_filter.bounds()
                    position = self.repository.event_position(
                        self.sid,
                        self.preserved_event_id,
                        query=self.filter.text(),
                        category="messages" if self.navigation.currentRow() == 2 else "",
                        after=after,
                        before=before,
                    )
                except ValueError:
                    position = None
                if (
                    position is not None
                    and position // self.settings.ui.page_size * self.settings.ui.page_size
                    != self.offset
                ):
                    self.pending_refresh = True
        if not self.pending_refresh or self.closing:
            return
        self.pending_refresh = False
        if self.sid == self.active_sid:
            self.reload(preserve_selection=True)

    def on_complete(self, sid: str):
        self.pending_refresh = False
        self.refresh_sessions()
        if self.sid == sid:
            self.reload(preserve_selection=True)
        stats = self.repository.statistics(sid)
        self.statusBar().showMessage(
            f"Sessão local • {stats['events']} eventos • {stats['images']} imagens • "
            f"{stats['statuses'].get('partial', 0)} parciais"
        )

    def on_error(self, message: str):
        self.statusBar().showMessage(message)
        self.refresh_sessions()
        self.reload(preserve_selection=True)
        if not self.closing:
            QMessageBox.warning(self, "NetScope", message)

    def on_finished(self):
        self.active_timer.stop()
        self.chart_timer.stop()
        self.refresh_chart()
        self.pending_refresh = False
        self.active_sid = ""
        self.open_button.setEnabled(True)
        self.live_button.setEnabled(True)
        self.image_test_button.setEnabled(True)
        self.stop_button.setEnabled(False)
        if self.closing:
            self.close()
        else:
            self.update_live_button()

    def stop(self):
        if self.worker:
            self.worker.manager.cancel()
            self.statusBar().showMessage("Encerrando captura…")

    def new_live(self):
        try:
            interfaces = list_interfaces(find_tshark(self.settings.capture.tshark_path))
        except RuntimeError as exc:
            QMessageBox.warning(self, "Dependências", str(exc))
            return
        dialog = QDialog(self)
        dialog.setWindowTitle("Captura de serviço próprio")
        layout = QFormLayout(dialog)
        interface = QComboBox()
        interface.addItems(interfaces)
        loopback_index = next(
            (index for index, name in enumerate(interfaces) if "loopback" in name.lower()),
            -1,
        )
        if loopback_index >= 0:
            interface.setCurrentIndex(loopback_index)
        host = QLineEdit("127.0.0.1")
        port = QSpinBox()
        port.setRange(1, 65535)
        port.setValue(5000)
        all_traffic = QCheckBox("Capturar todos os pacotes visíveis na interface")
        keylog = QLineEdit()
        keylog.setReadOnly(True)
        keylog.setPlaceholderText("Opcional — necessário para imagens HTTPS")
        keylog_button = QPushButton("Selecionar…")
        keylog_row = QWidget()
        keylog_layout = QHBoxLayout(keylog_row)
        keylog_layout.setContentsMargins(0, 0, 0, 0)
        keylog_layout.addWidget(keylog, 1)
        keylog_layout.addWidget(keylog_button)
        keylog_button.clicked.connect(lambda: self.select_tls_keylog(keylog))
        layout.addRow("Interface", interface)
        layout.addRow("IP de laboratório", host)
        layout.addRow("Porta TCP", port)
        layout.addRow("", all_traffic)
        capture_help = QLabel(
            "Sites localhost: selecione a interface loopback. Informe a porta do site "
            "(ex.: 3000), ou marque todos os pacotes para incluir IPv4 e IPv6.\n"
            "Após iniciar a captura, use Ctrl+Shift+R no navegador. Imagens em cache "
            "não passam pela rede; role a página para carregar imagens sob demanda.\n"
            "Sites externos: selecione a interface Wi-Fi/Ethernet utilizada."
        )
        capture_help.setWordWrap(True)
        layout.addRow(capture_help)
        layout.addRow("Segredos TLS", keylog_row)
        all_traffic.toggled.connect(host.setDisabled)
        all_traffic.toggled.connect(port.setDisabled)
        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(dialog.accept)
        buttons.rejected.connect(dialog.reject)
        layout.addRow(buttons)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            try:
                scope = (
                    CaptureScope.all()
                    if all_traffic.isChecked()
                    else CaptureScope(host=host.text(), port=port.value())
                )
                if not interface.currentText():
                    raise ValueError("Nenhuma interface disponível.")
                self.start_worker(
                    interface=interface.currentText().split(".", 1)[0],
                    scope=scope,
                    keylog=Path(keylog.text()) if keylog.text() else None,
                )
            except ValueError:
                QMessageBox.warning(self, "Escopo", "Informe IP, porta e interface válidos.")

    def select_tls_keylog(self, field: QLineEdit):
        path, _ = QFileDialog.getOpenFileName(
            self,
            "Arquivo de segredos TLS",
            filter="Arquivos de texto (*.txt *.log);;Todos os arquivos (*)",
        )
        if path:
            field.setText(path)

    def configure(self):
        dialog = QDialog(self)
        dialog.setWindowTitle("Configurações locais")
        layout = QFormLayout(dialog)
        controls = []
        for label, value, maximum in [
            ("Duração máxima (s)", self.settings.capture.max_session_seconds, 86400),
            ("Captura máxima (MB)", self.settings.capture.max_capture_mb, 4096),
            ("Objeto máximo (MB)", self.settings.artifacts.max_object_mb, 100),
            ("Retenção (dias)", self.settings.privacy.retention_days, 3650),
        ]:
            control = QSpinBox()
            control.setRange(1, maximum)
            control.setValue(value)
            layout.addRow(label, control)
            controls.append(control)
        try:
            dependency = find_tshark(self.settings.capture.tshark_path)
        except RuntimeError as exc:
            dependency = str(exc)
        info = QLabel(
            f"TShark: {dependency}\nDados: {self.settings.app.data_dir.resolve()}\n"
            "Máscaras ativas • Exportação manual • Sem envio remoto\n"
            "Alterações valem nesta execução; use TOML para perfil persistente."
        )
        info.setWordWrap(True)
        layout.addRow(info)
        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(dialog.accept)
        buttons.rejected.connect(dialog.reject)
        layout.addRow(buttons)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            self.settings.capture.max_session_seconds = controls[0].value()
            self.settings.capture.max_capture_mb = controls[1].value()
            self.settings.artifacts.max_object_mb = controls[2].value()
            self.settings.privacy.retention_days = controls[3].value()

    def export_selected(self):
        if self.navigation.currentRow() == 3:
            rows = [item.data(Qt.ItemDataRole.UserRole) for item in self.gallery.selectedItems()]
        elif self.navigation.currentRow() in {0, 2}:
            rows = [
                self.event_model.record(item.row())
                for item in self.table.selectionModel().selectedRows()
            ]
        else:
            rows = []
        ids = [row["artifact_id"] for row in rows if row.get("artifact_id")]
        if not ids:
            QMessageBox.information(
                self, "Exportação", "Selecione eventos com objetos persistidos."
            )
            return
        folder = QFileDialog.getExistingDirectory(self, f"Exportar {len(ids)} objetos selecionados")
        if folder:
            try:
                paths = export_artifacts(self.repository, ids, Path(folder))
                self.statusBar().showMessage(f"{len(paths)} objetos exportados.")
            except (OSError, ValueError):
                QMessageBox.warning(self, "Exportação", "Não foi possível exportar a seleção.")

    def delete_session(self):
        if not self.sid:
            return
        if (
            QMessageBox.question(
                self, "Excluir sessão", "Excluir esta sessão e os objetos sem outras referências?"
            )
            != QMessageBox.StandardButton.Yes
        ):
            return
        try:
            self.repository.delete_session(self.sid)
            self.refresh_sessions()
        except ValueError as exc:
            QMessageBox.warning(self, "Sessão ativa", str(exc))

    def closeEvent(self, event):
        self.active_timer.stop()
        for worker in self.thumbnail_workers:
            worker.cancelled.set()
        if (self.worker and self.worker.isRunning()) or any(
            worker.isRunning() for worker in self.thumbnail_workers
        ):
            self.closing = True
            self.stop()
            event.ignore()
            return
        self.repository.close()
        event.accept()


def launch(settings: Settings):
    application = QApplication.instance() or QApplication(sys.argv)
    window = MainWindow(settings)
    window.show()
    application.exec()
