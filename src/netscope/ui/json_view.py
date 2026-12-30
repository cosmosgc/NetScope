"""JSON field navigation with lazy, paged container expansion and JSON Pointers."""

import json
from dataclasses import dataclass
from itertools import islice

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)


@dataclass
class Node:
    value: object
    path: str
    offset: int = 0
    more: bool = False


def pointer_escape(key: str) -> str:
    return key.replace("~", "~0").replace("/", "~1")


class JsonView(QWidget):
    PAGE_SIZE = 200

    def __init__(self):
        super().__init__()
        self.nodes: dict[int, Node] = {}
        self.document: object = None
        layout = QVBoxLayout(self)
        navigation = QHBoxLayout()
        self.pointer = QLineEdit()
        self.pointer.setPlaceholderText("JSON Pointer: /messages/0/text (vazio = raiz)")
        button = QPushButton("Ir ao campo")
        button.clicked.connect(self.navigate)
        self.pointer.returnPressed.connect(self.navigate)
        navigation.addWidget(self.pointer)
        navigation.addWidget(button)
        layout.addLayout(navigation)
        self.notice = QLabel("Selecione um artefato JSON.")
        self.notice.setTextFormat(Qt.TextFormat.PlainText)
        layout.addWidget(self.notice)
        self.tree = QTreeWidget()
        self.tree.setHeaderLabels(["Campo", "Tipo", "Valor"])
        self.tree.setColumnWidth(0, 220)
        self.tree.setColumnWidth(1, 100)
        self.tree.itemExpanded.connect(self.expand)
        self.tree.currentItemChanged.connect(self.selected)
        layout.addWidget(self.tree, 1)
        self.value = QPlainTextEdit()
        self.value.setReadOnly(True)
        self.value.setMaximumHeight(100)
        layout.addWidget(self.value)

    def clear(self):
        self.tree.clear()
        self.nodes.clear()
        self.document = None
        self.pointer.clear()
        self.value.clear()
        self.notice.setText("Selecione um artefato JSON.")

    def load(self, data: bytes) -> bool:
        self.clear()
        try:
            self.document = json.loads(data)
        except (ValueError, UnicodeError, RecursionError):
            self.notice.setText("JSON inválido ou profundidade não suportada.")
            return False
        root = self.item("$", self.document, "")
        self.tree.addTopLevelItem(root)
        root.setExpanded(True)
        self.tree.setCurrentItem(root)
        self.notice.setText("Expanda campos; contêineres são carregados em páginas de 200 itens.")
        return True

    def item(self, key: str, value: object, path: str) -> QTreeWidgetItem:
        if isinstance(value, dict):
            kind, preview = "objeto", f"{len(value)} campos"
        elif isinstance(value, list):
            kind, preview = "array", f"{len(value)} itens"
        else:
            kind = (
                "null"
                if value is None
                else "boolean"
                if isinstance(value, bool)
                else "número"
                if isinstance(value, (float, int))
                else "texto"
            )
            preview = json.dumps(value, ensure_ascii=False)[:300]
        item = QTreeWidgetItem([key, kind, preview])
        self.nodes[id(item)] = Node(value, path)
        if isinstance(value, (dict, list)) and value:
            item.addChild(QTreeWidgetItem(["…"]))
        return item

    def expand(self, item: QTreeWidgetItem):
        node = self.nodes.get(id(item))
        if node is None:
            return
        if node.more:
            parent = item.parent()
            if parent is not None:
                self.nodes.pop(id(item), None)
                parent.takeChild(parent.indexOfChild(item))
                self.append_page(parent)
            return
        if node.offset == 0:
            item.takeChildren()
            self.append_page(item)

    def append_page(self, item: QTreeWidgetItem):
        node = self.nodes[id(item)]
        value = node.value
        if not isinstance(value, (dict, list)):
            return
        pairs = value.items() if isinstance(value, dict) else enumerate(value)
        for key, child in islice(pairs, node.offset, node.offset + self.PAGE_SIZE):
            path = node.path + "/" + pointer_escape(str(key))
            item.addChild(self.item(str(key), child, path))
            node.offset += 1
        if node.offset < len(value):
            more = QTreeWidgetItem(["Mais campos…", "", f"{len(value) - node.offset} restantes"])
            self.nodes[id(more)] = Node(None, node.path, more=True)
            more.addChild(QTreeWidgetItem(["…"]))
            item.addChild(more)

    def selected(self, item, _previous):
        node = self.nodes.get(id(item)) if item else None
        if node and not node.more:
            self.pointer.setText(node.path)
            self.show_value(node.value)

    def show_value(self, value: object):
        # Avoid formatting entire large containers on the UI thread.
        if isinstance(value, (dict, list)):
            self.value.setPlainText(f"{len(value)} campos/itens. Expanda a árvore para navegar.")
        else:
            rendered = json.dumps(value, ensure_ascii=False, indent=2)
            self.value.setPlainText(
                rendered[:100_000] + ("\n[Prévia limitada]" if len(rendered) > 100_000 else "")
            )

    def navigate(self):
        path = self.pointer.text()
        value = self.document
        try:
            if path:
                if not path.startswith("/"):
                    raise ValueError
                for part in path[1:].split("/"):
                    part = part.replace("~1", "/").replace("~0", "~")
                    if isinstance(value, list):
                        if not part.isdigit() or (len(part) > 1 and part[0] == "0"):
                            raise ValueError
                        value = value[int(part)]
                    elif isinstance(value, dict):
                        value = value[part]
                    else:
                        raise ValueError
            self.tree.clear()
            self.nodes.clear()
            item = self.item(path or "$", value, path)
            self.tree.addTopLevelItem(item)
            item.setExpanded(True)
            self.tree.setCurrentItem(item)
            self.notice.setText("Campo encontrado. Use caminho vazio para retornar à raiz.")
        except (KeyError, IndexError, ValueError):
            self.notice.setText("Campo não encontrado ou JSON Pointer inválido.")
