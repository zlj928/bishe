from __future__ import annotations

from typing import Optional

from PyQt5.QtCore import Qt
from PyQt5.QtWidgets import (
    QDialog,
    QVBoxLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QCheckBox,
    QPushButton,
    QMessageBox,
)

from crypto_core.key_derivation import create_user_credentials, verify_password
from crypto_core.secure_memory import session_manager
from storage.repositories import get_user_by_username, create_user
from .password_strength_widget import PasswordStrengthWidget


class AuthDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("登录 / 注册 - 本地密码管理器")
        self.setMinimumWidth(420)

        self.username_edit = QLineEdit()
        self.password_widget = PasswordStrengthWidget("主密码:")
        self.confirm_edit = QLineEdit()
        self.confirm_edit.setEchoMode(QLineEdit.Password)

        self.show_confirm_checkbox = QCheckBox("显示确认密码")

        self.login_btn = QPushButton("登录")
        self.register_btn = QPushButton("注册")
        self.mode_toggle_btn = QPushButton("切换到注册")

        self._is_register_mode = False
        self._build_ui()
        self._connect_signals()
        self._update_mode()

    def _build_ui(self) -> None:
        layout = QVBoxLayout()

        title = QLabel("本地密码管理器")
        title.setAlignment(Qt.AlignCenter)
        title.setStyleSheet("font-size: 20px; font-weight: bold; margin-bottom: 10px;")
        layout.addWidget(title)

        user_row = QHBoxLayout()
        user_row.addWidget(QLabel("用户名:"))
        user_row.addWidget(self.username_edit)
        layout.addLayout(user_row)

        layout.addWidget(self.password_widget)

        confirm_row = QHBoxLayout()
        confirm_row.addWidget(QLabel("确认密码:"))
        confirm_row.addWidget(self.confirm_edit)
        layout.addLayout(confirm_row)

        confirm_opt_row = QHBoxLayout()
        confirm_opt_row.addSpacing(70)
        confirm_opt_row.addWidget(self.show_confirm_checkbox)
        confirm_opt_row.addStretch(1)
        layout.addLayout(confirm_opt_row)

        btn_row = QHBoxLayout()
        btn_row.addWidget(self.login_btn)
        btn_row.addWidget(self.register_btn)
        btn_row.addWidget(self.mode_toggle_btn)
        layout.addLayout(btn_row)

        self.setLayout(layout)

        self.setStyleSheet(
            """
            QDialog {
                background-color: #f5f7fb;
            }
            QLineEdit {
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
            QPushButton:disabled {
                background-color: #c3c6d1;
            }
            QPushButton:hover:!disabled {
                background-color: #1c78d4;
            }
            """
        )

    def _connect_signals(self) -> None:
        self.login_btn.clicked.connect(self.on_login)
        self.register_btn.clicked.connect(self.on_register)
        self.mode_toggle_btn.clicked.connect(self.on_toggle_mode)
        self.show_confirm_checkbox.toggled.connect(self.on_toggle_show_confirm)

    def _update_mode(self) -> None:
        if self._is_register_mode:
            self.confirm_edit.setEnabled(True)
            self.confirm_edit.setVisible(True)
            self.register_btn.setEnabled(True)
            self.login_btn.setEnabled(False)
            self.mode_toggle_btn.setText("切换到登录")
        else:
            self.confirm_edit.setEnabled(False)
            self.confirm_edit.setVisible(False)
            self.register_btn.setEnabled(False)
            self.login_btn.setEnabled(True)
            self.mode_toggle_btn.setText("切换到注册")

    def on_toggle_show_confirm(self, checked: bool) -> None:
        self.confirm_edit.setEchoMode(QLineEdit.Normal if checked else QLineEdit.Password)

    def on_toggle_mode(self) -> None:
        self._is_register_mode = not self._is_register_mode
        self._update_mode()

    def on_login(self) -> None:
        username = self.username_edit.text().strip()
        password = self.password_widget.password()
        if not username or not password:
            QMessageBox.warning(self, "错误", "用户名和主密码不能为空。")
            return
        user = get_user_by_username(username)
        if not user:
            QMessageBox.warning(self, "错误", "用户不存在，请先注册。")
            return
        key = verify_password(password, user["salt"], user["key_hash"], user["kdf_iterations"])
        if key is None:
            QMessageBox.warning(self, "错误", "主密码不正确。")
            return
        session_manager.set_session(user["id"], username, key)
        self.accept()

    def on_register(self) -> None:
        username = self.username_edit.text().strip()
        password = self.password_widget.password()
        confirm = self.confirm_edit.text()
        if not username or not password:
            QMessageBox.warning(self, "错误", "用户名和主密码不能为空。")
            return
        if password != confirm:
            QMessageBox.warning(self, "错误", "两次输入的密码不一致。")
            return
        if len(password) < 8:
            QMessageBox.warning(self, "弱密码", "建议主密码长度至少 8 位，并包含大小写字母、数字和符号。")
            return
        existing = get_user_by_username(username)
        if existing:
            QMessageBox.warning(self, "错误", "该用户名已存在，请更换。")
            return
        salt, key_hash, iterations = create_user_credentials(password)
        user_id = create_user(username, salt, key_hash, iterations)
        # 自动登录
        from crypto_core.key_derivation import derive_key

        key = derive_key(password, salt, iterations)
        session_manager.set_session(user_id, username, key)
        QMessageBox.information(self, "注册成功", "注册成功，已自动登录。")
        self.accept()

