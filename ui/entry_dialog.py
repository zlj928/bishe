from __future__ import annotations

from typing import Optional, Dict, Any

from PyQt5.QtCore import Qt
from PyQt5.QtWidgets import (
    QDialog,
    QVBoxLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QTextEdit,
    QPushButton,
    QMessageBox,
)

from crypto_core.hibp_client import check_password_pwned
from .password_strength_widget import PasswordStrengthWidget


class EntryDialog(QDialog):
    def __init__(self, parent=None, entry: Optional[Dict[str, Any]] = None):
        super().__init__(parent)
        self.setWindowTitle("密码条目")
        self.entry = entry

        self.name_edit = QLineEdit()
        self.username_edit = QLineEdit()
        self.password_widget = PasswordStrengthWidget("密码:")

        self.url_edit = QLineEdit()
        self.tags_edit = QLineEdit()
        self.notes_edit = QTextEdit()

        self._build_ui()

        if entry is not None:
            self._load_entry(entry)

    def _build_ui(self) -> None:
        layout = QVBoxLayout()

        def row(label_text: str, widget):
            row_layout = QHBoxLayout()
            row_layout.addWidget(QLabel(label_text))
            row_layout.addWidget(widget)
            layout.addLayout(row_layout)

        row("名称:", self.name_edit)
        row("用户名:", self.username_edit)
        layout.addWidget(self.password_widget)
        row("网址:", self.url_edit)
        row("标签:", self.tags_edit)

        layout.addWidget(QLabel("备注:"))
        layout.addWidget(self.notes_edit)

        btn_layout = QHBoxLayout()
        self.check_btn = QPushButton("泄露检测")
        self.ok_btn = QPushButton("保存")
        self.cancel_btn = QPushButton("取消")

        btn_layout.addWidget(self.check_btn)
        btn_layout.addStretch(1)
        btn_layout.addWidget(self.ok_btn)
        btn_layout.addWidget(self.cancel_btn)

        layout.addLayout(btn_layout)

        self.setLayout(layout)

        self.check_btn.clicked.connect(self.on_check_pwned)
        self.ok_btn.clicked.connect(self.accept)
        self.cancel_btn.clicked.connect(self.reject)

        self.setStyleSheet(
            """
            QDialog {
                background-color: #f5f7fb;
            }
            QLineEdit, QTextEdit {
                padding: 4px 6px;
                border: 1px solid #c3c6d1;
                border-radius: 3px;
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

    def _load_entry(self, entry: Dict[str, Any]) -> None:
        self.name_edit.setText(entry.get("name", ""))
        self.username_edit.setText(entry.get("username", ""))
        self.password_widget.input.setText(entry.get("password", ""))
        self.url_edit.setText(entry.get("url", ""))
        self.tags_edit.setText(entry.get("tags", ""))
        self.notes_edit.setPlainText(entry.get("notes", ""))

    def get_payload(self) -> Dict[str, Any]:
        return {
            "name": self.name_edit.text().strip(),
            "username": self.username_edit.text().strip(),
            "password": self.password_widget.password(),
            "url": self.url_edit.text().strip(),
            "tags": self.tags_edit.text().strip(),
            "notes": self.notes_edit.toPlainText().strip(),
        }

    def on_check_pwned(self) -> None:
        pwd = self.password_widget.password()
        if not pwd:
            QMessageBox.information(self, "提示", "请先输入要检测的密码。")
            return
        count = check_password_pwned(pwd)
        if count is None:
            QMessageBox.warning(self, "网络错误", "无法连接泄露检测服务，请稍后重试。")
        elif count == 0:
            QMessageBox.information(self, "检测结果", "未在公开泄露库中发现该密码。")
        else:
            QMessageBox.warning(
                self,
                "检测结果",
                f"该密码在泄露库中出现 {count} 次，存在较高风险，请尽快更换！",
            )

