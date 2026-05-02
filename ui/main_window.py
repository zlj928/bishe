from __future__ import annotations

from typing import Optional, Dict, Any, List

from PyQt5.QtCore import Qt, QSortFilterProxyModel, QModelIndex
from PyQt5.QtGui import QStandardItemModel, QStandardItem
from PyQt5.QtWidgets import (
    QMainWindow,
    QWidget,
    QVBoxLayout,
    QHBoxLayout,
    QLineEdit,
    QPushButton,
    QTableView,
    QMessageBox,
)

from crypto_core.aes_gcm import encrypt_payload, decrypt_payload
from crypto_core.secure_memory import session_manager
from storage.repositories import list_entries, get_entry, create_entry, update_entry, delete_entry
from .entry_dialog import EntryDialog


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("本地密码管理器")
        self.resize(900, 600)

        self.model = QStandardItemModel(0, 3, self)
        self.model.setHorizontalHeaderLabels(["ID", "名称", "更新时间"])

        self.proxy_model = QSortFilterProxyModel(self)
        self.proxy_model.setSourceModel(self.model)
        self.proxy_model.setFilterKeyColumn(1)
        self.proxy_model.setFilterCaseSensitivity(Qt.CaseInsensitive)

        self.table = QTableView()
        self.table.setModel(self.proxy_model)
        self.table.setSelectionBehavior(QTableView.SelectRows)
        self.table.setSelectionMode(QTableView.SingleSelection)
        self.table.setEditTriggers(QTableView.NoEditTriggers)
        self.table.hideColumn(0)

        self.search_edit = QLineEdit()
        self.search_edit.setPlaceholderText("搜索条目名称...")

        self.add_btn = QPushButton("新增")
        self.edit_btn = QPushButton("编辑")
        self.del_btn = QPushButton("删除")
        self.lock_btn = QPushButton("锁定")
        self.refresh_btn = QPushButton("刷新")

        self._build_ui()
        self._connect_signals()

        self.reload_entries()

    def _build_ui(self) -> None:
        central = QWidget()
        self.setCentralWidget(central)

        main_layout = QVBoxLayout()
        search_layout = QHBoxLayout()
        btn_layout = QHBoxLayout()

        search_layout.addWidget(self.search_edit)
        search_layout.addWidget(self.refresh_btn)

        btn_layout.addWidget(self.add_btn)
        btn_layout.addWidget(self.edit_btn)
        btn_layout.addWidget(self.del_btn)
        btn_layout.addStretch(1)
        btn_layout.addWidget(self.lock_btn)

        main_layout.addLayout(search_layout)
        main_layout.addWidget(self.table)
        main_layout.addLayout(btn_layout)

        central.setLayout(main_layout)

        self.setStyleSheet(
            """
            QMainWindow {
                background-color: #f0f3f7;
            }
            QLineEdit {
                padding: 4px 6px;
                border: 1px solid #c3c6d1;
                border-radius: 3px;
            }
            QTableView {
                background-color: white;
                gridline-color: #e0e3ec;
            }
            QPushButton {
                padding: 4px 10px;
                border-radius: 3px;
                background-color: #2d8cf0;
                color: white;
            }
            QPushButton:hover {
                background-color: #1c78d4;
            }
            """
        )

    def _connect_signals(self) -> None:
        self.search_edit.textChanged.connect(self.on_search_changed)
        self.add_btn.clicked.connect(self.on_add)
        self.edit_btn.clicked.connect(self.on_edit)
        self.del_btn.clicked.connect(self.on_delete)
        self.lock_btn.clicked.connect(self.on_lock)
        self.refresh_btn.clicked.connect(self.reload_entries)
        self.table.doubleClicked.connect(self.on_edit)

    def on_search_changed(self, text: str) -> None:
        self.proxy_model.setFilterFixedString(text)

    def current_entry_id(self) -> Optional[int]:
        index: QModelIndex = self.table.currentIndex()
        if not index.isValid():
            return None
        source_index = self.proxy_model.mapToSource(index)
        entry_id_item = self.model.item(source_index.row(), 0)
        if entry_id_item is None:
            return None
        return int(entry_id_item.text())

    def reload_entries(self) -> None:
        self.model.removeRows(0, self.model.rowCount())
        user_id = session_manager.user_id
        entries = list_entries(user_id)
        for e in entries:
            row = [
                QStandardItem(str(e["id"])),
                QStandardItem(e["name"]),
                QStandardItem(e["updated_at"]),
            ]
            for item in row:
                item.setEditable(False)
            self.model.appendRow(row)
        self.table.resizeColumnsToContents()

    def on_add(self) -> None:
        from crypto_core.aes_gcm import encrypt_payload

        dlg = EntryDialog(self)
        if dlg.exec_() == dlg.Accepted:
            payload = dlg.get_payload()
            if not payload["name"]:
                QMessageBox.warning(self, "错误", "名称不能为空。")
                return
            key = session_manager.get_key()
            iv, ciphertext, tag = encrypt_payload(key, payload)
            _ = create_entry(session_manager.user_id, payload["name"], iv, tag, ciphertext)
            self.reload_entries()

    def _load_and_decrypt_entry(self, entry_id: int) -> Optional[Dict[str, Any]]:
        raw = get_entry(entry_id, session_manager.user_id)
        if not raw:
            return None
        key = session_manager.get_key()
        try:
            decoded = decrypt_payload(key, raw["iv"], raw["ciphertext"], raw["tag"])
        except Exception:
            QMessageBox.critical(self, "解密失败", "无法解密条目，可能主密钥不正确或数据已损坏。")
            return None
        decoded["name"] = raw["name"]
        decoded["id"] = raw["id"]
        return decoded

    def on_edit(self) -> None:
        entry_id = self.current_entry_id()
        if entry_id is None:
            return
        entry = self._load_and_decrypt_entry(entry_id)
        if entry is None:
            return
        dlg = EntryDialog(self, entry)
        if dlg.exec_() == dlg.Accepted:
            payload = dlg.get_payload()
            if not payload["name"]:
                QMessageBox.warning(self, "错误", "名称不能为空。")
                return
            key = session_manager.get_key()
            iv, ciphertext, tag = encrypt_payload(key, payload)
            update_entry(entry_id, session_manager.user_id, payload["name"], iv, tag, ciphertext)
            self.reload_entries()

    def on_delete(self) -> None:
        entry_id = self.current_entry_id()
        if entry_id is None:
            return
        if (
            QMessageBox.question(
                self,
                "确认删除",
                "确定要删除选中的条目吗？该操作不可恢复。",
            )
            != QMessageBox.Yes
        ):
            return
        delete_entry(entry_id, session_manager.user_id)
        self.reload_entries()

    def on_lock(self) -> None:
        from crypto_core.secure_memory import session_manager

        session_manager.clear_session()
        QMessageBox.information(self, "已锁定", "密码库已锁定，需要重新登录。")
        self.close()

