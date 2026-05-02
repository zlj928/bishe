from __future__ import annotations

import re
from dataclasses import dataclass
from typing import List, Tuple


@dataclass
class PasswordStrength:
    """
    统一的密码强度结果数据结构。
    score: 0-100
    level: 极弱/弱/中等/强/极强
    suggestions: 针对当前密码的改进建议列表
    """

    score: int
    level: str
    suggestions: List[str]


_RE_LOWER = re.compile(r"[a-z]")
_RE_UPPER = re.compile(r"[A-Z]")
_RE_DIGIT = re.compile(r"\d")
_RE_SYMBOL = re.compile(r"[^a-zA-Z0-9]")


class PasswordStrengthChecker:
    """
    复杂度评分规则：
    - 长度（25分）：越长得分越高，15 位及以上满分。
    - 字符多样性（40分）：包含的小写/大写/数字/符号越多，分数越高。
    - 常见模式扣分（最多 20 分）：连续数字/键盘序列/重复字符等。
    - 常见密码黑名单（最多 15 分）：若命中常见弱口令直接大幅扣分。
    """

    def __init__(self) -> None:
        self.blacklist = {
            "123456",
            "12345678",
            "123456789",
            "password",
            "qwerty",
            "qwerty123",
            "111111",
            "abc123",
        }

    def _score_length(self, password: str) -> Tuple[int, List[str]]:
        length = len(password)
        if length == 0:
            return 0, ["请输入密码。"]
        # 8 位为合格起点，15 位满分
        if length <= 4:
            score = 5
        elif length <= 7:
            score = 10
        elif length <= 11:
            score = 18
        elif length <= 14:
            score = 22
        else:
            score = 25
        suggestions: List[str] = []
        if length < 8:
            suggestions.append("建议长度至少 8 位以上。")
        elif length < 12:
            suggestions.append("更长的密码（12 位以上）更安全。")
        return score, suggestions

    def _score_variety(self, password: str) -> Tuple[int, List[str]]:
        classes = 0
        suggestions: List[str] = []
        if _RE_LOWER.search(password):
            classes += 1
        else:
            suggestions.append("加入小写字母可以提升复杂度。")
        if _RE_UPPER.search(password):
            classes += 1
        else:
            suggestions.append("加入大写字母可以提升复杂度。")
        if _RE_DIGIT.search(password):
            classes += 1
        else:
            suggestions.append("加入数字可以提升复杂度。")
        if _RE_SYMBOL.search(password):
            classes += 1
        else:
            suggestions.append("加入符号（如!@#）可以提升复杂度。")

        # 1 类很差，4 类满分
        if classes <= 1:
            score = 10
        elif classes == 2:
            score = 22
        elif classes == 3:
            score = 32
        else:
            score = 40

        if classes < 3:
            suggestions.append("建议同时包含大小写字母、数字和符号中的至少三类。")

        return score, suggestions

    def _penalty_patterns(self, password: str) -> Tuple[int, List[str]]:
        pwd_lower = password.lower()
        penalty = 0
        suggestions: List[str] = []

        # 连续相同字符
        if re.search(r"(.)\1{2,}", password):
            penalty += 5
            suggestions.append("避免出现过多连续重复字符。")

        # 简单递增或递减数字序列
        if re.search(r"0123|1234|2345|3456|4567|5678|6789", password) or re.search(
            r"9876|8765|7654|6543|5432|4321", password
        ):
            penalty += 7
            suggestions.append("避免使用类似 1234 或 4321 这样的顺序数字。")

        # 键盘序列（简化检测）
        keyboard_seq = ["qwerty", "asdfgh", "zxcvbn"]
        if any(seq in pwd_lower for seq in keyboard_seq):
            penalty += 8
            suggestions.append("避免使用键盘序列（如 qwerty、asdf）。")

        return min(penalty, 20), suggestions

    def _penalty_blacklist(self, password: str) -> Tuple[int, List[str]]:
        pwd_lower = password.lower()
        if pwd_lower in self.blacklist:
            return 15, ["该密码出现在常见弱口令列表中，请务必更换。"]
        return 0, []

    def evaluate(self, password: str) -> PasswordStrength:
        """
        返回 0-100 评分、等级和改进建议。
        """
        if not password:
            return PasswordStrength(0, "极弱", ["请输入密码。"])

        score_len, sug_len = self._score_length(password)
        score_var, sug_var = self._score_variety(password)
        pen_pat, sug_pat = self._penalty_patterns(password)
        pen_blk, sug_blk = self._penalty_blacklist(password)

        raw_score = score_len + score_var - pen_pat - pen_blk
        raw_score = max(0, min(100, raw_score))

        if raw_score < 20:
            level = "极弱"
        elif raw_score < 40:
            level = "弱"
        elif raw_score < 60:
            level = "中等"
        elif raw_score < 80:
            level = "强"
        else:
            level = "极强"

        suggestions: List[str] = []
        for group in (sug_len, sug_var, sug_pat, sug_blk):
            for s in group:
                if s not in suggestions:
                    suggestions.append(s)

        return PasswordStrength(int(raw_score), level, suggestions)


_default_checker = PasswordStrengthChecker()


def evaluate_password_strength(password: str) -> PasswordStrength:
    """
    兼容旧接口的简单包装，内部使用 PasswordStrengthChecker。
    """
    return _default_checker.evaluate(password)

