from __future__ import annotations

import secrets
import string
from dataclasses import dataclass
from typing import List

from .password_strength import evaluate_password_strength, PasswordStrength


@dataclass
class PasswordGeneratorOptions:
    length: int = 16
    use_upper: bool = True
    use_lower: bool = True
    use_digits: bool = True
    use_symbols: bool = True


def generate_password(options: PasswordGeneratorOptions) -> str:
    """
    使用 secrets 模块生成符合密码学要求的随机密码。
    允许指定长度及字符类别。
    """
    if options.length <= 0:
        raise ValueError("length must be positive")

    pools: List[str] = []
    if options.use_upper:
        pools.append(string.ascii_uppercase)
    if options.use_lower:
        pools.append(string.ascii_lowercase)
    if options.use_digits:
        pools.append(string.digits)
    if options.use_symbols:
        # 选择一组常见、在多数网站可接受的符号
        pools.append("!@#$%^&*()-_=+[]{};:,.?/")

    if not pools:
        raise ValueError("至少需要选择一种字符类型")

    # 确保每类至少一个字符
    chars: List[str] = [secrets.choice(pool) for pool in pools]

    all_chars = "".join(pools)
    while len(chars) < options.length:
        chars.append(secrets.choice(all_chars))

    # 打乱顺序
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def generate_password_with_strength(options: PasswordGeneratorOptions) -> tuple[str, PasswordStrength]:
    pwd = generate_password(options)
    strength = evaluate_password_strength(pwd)
    return pwd, strength

