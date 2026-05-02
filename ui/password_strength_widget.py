from __future__ import annotations

from typing import List

from PyQt5.QtCore import Qt
from PyQt5.QtWidgets import (
    QWidget,
    QVBoxLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QCheckBox,
    QProgressBar,
    QListWidget,
)

from crypto_core.password_strength import evaluate_password_strength, PasswordStrength


class PasswordStrengthWidget(QWidget):
    """
    组合组件：包含密码输入框、显示切换、强度进度条、等级标签和建议列表。
    调用 password() 获取当前密码文本。
    """

    def __init__(self, label_text: str = "密码：", parent: QWidget | None = None) -> None:
        super().__init__(parent)

        self.label = QLabel(label_text)
        self.input = QLineEdit()
        self.input.setEchoMode(QLineEdit.Password)
        self.show_checkbox = QCheckBox("显示密码")

        self.progress = QProgressBar()
        self.progress.setRange(0, 100)
        self.progress.setTextVisible(False)
        self.level_label = QLabel("密码强度：")
        self.suggestions_list = QListWidget()

        self._build_ui()
        self._connect_signals()
        self._update_strength("")

    def _build_ui(self) -> None:
        layout = QVBoxLayout()

        row = QHBoxLayout()
        row.addWidget(self.label)
        row.addWidget(self.input)
        layout.addLayout(row)

        opt_row = QHBoxLayout()
        opt_row.addSpacing(70)
        opt_row.addWidget(self.show_checkbox)
        opt_row.addStretch(1)
        layout.addLayout(opt_row)

        strength_row = QHBoxLayout()
        strength_row.addWidget(self.level_label)
        strength_row.addWidget(self.progress)
        layout.addLayout(strength_row)

        layout.addWidget(QLabel("改进建议："))
        layout.addWidget(self.suggestions_list)

        self.setLayout(layout)

    def _connect_signals(self) -> None:
        self.show_checkbox.toggled.connect(self._on_toggle_show)
        self.input.textChanged.connect(self._update_strength)

    def _on_toggle_show(self, checked: bool) -> None:
        self.input.setEchoMode(QLineEdit.Normal if checked else QLineEdit.Password)

    def _update_strength(self, text: str) -> None:
        strength: PasswordStrength = evaluate_password_strength(text)
        self.progress.setValue(strength.score)
        color = "#f56c6c"
        if strength.score < 40:
            color = "#f56c6c"  # 红
        elif strength.score < 60:
            color = "#e6a23c"  # 橙
        elif strength.score < 80:
            color = "#67c23a"  # 绿
        else:
            color = "#409EFF"  # 蓝
        self.progress.setStyleSheet(
            f"QProgressBar::chunk {{ background-color: {color}; border-radius: 3px; }}"
        )
        self.level_label.setText(f"密码强度：{strength.level}（{strength.score}）")

        self.suggestions_list.clear()
        for s in strength.suggestions:
            self.suggestions_list.addItem(s)

    def password(self) -> str:
        return self.input.text()

