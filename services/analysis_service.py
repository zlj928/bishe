from __future__ import annotations

from dataclasses import dataclass
from typing import List, Dict, Any

from crypto_core.aes_gcm import decrypt_payload
from crypto_core.password_strength import evaluate_password_strength
from storage.repositories import list_entries


@dataclass
class AnalyzedEntry:
    name: str
    username: str
    strength_score: int
    strength_level: str
    is_weak: bool
    is_reused: bool
    reused_with: List[str]


@dataclass
class VaultStats:
    total: int
    avg_strength: float
    weak_entries: List[AnalyzedEntry]
    reused_groups: List[List[str]]


def analyze_vault(user_id: int, key: bytes) -> List[AnalyzedEntry]:
    rows = list_entries(user_id)
    # 先解密所有条目并计算强度
    tmp = []
    for r in rows:
        data = decrypt_payload(key, r["iv"], r["ciphertext"], r["tag"])
        strength = evaluate_password_strength(data.get("password", ""))
        tmp.append(
            {
                "name": r["name"],
                "username": data.get("username", ""),
                "password": data.get("password", ""),
                "strength": strength,
            }
        )

    # 根据密码内容识别重复密码
    pwd_map: dict[str, List[str]] = {}
    for item in tmp:
        pwd = item["password"]
        if not pwd:
            continue
        pwd_map.setdefault(pwd, []).append(item["name"])

    analyzed: List[AnalyzedEntry] = []
    for item in tmp:
        pwd = item["password"]
        names = pwd_map.get(pwd, [])
        is_reused = len(names) > 1
        reused_with = [n for n in names if n != item["name"]]
        s = item["strength"]
        analyzed.append(
            AnalyzedEntry(
                name=item["name"],
                username=item["username"],
                strength_score=s.score,
                strength_level=s.level,
                is_weak=s.score < 60,
                is_reused=is_reused,
                reused_with=reused_with,
            )
        )
    return analyzed


def compute_vault_stats(entries: List[AnalyzedEntry]) -> VaultStats:
    if not entries:
        return VaultStats(total=0, avg_strength=0.0, weak_entries=[], reused_groups=[])

    total = len(entries)
    avg = sum(e.strength_score for e in entries) / total
    weak = [e for e in entries if e.is_weak]

    # 聚合重复组：按“组成员集合”去重
    group_set: set[tuple[str, ...]] = set()
    for e in entries:
        if e.is_reused:
            members = sorted([e.name] + e.reused_with)
            group_set.add(tuple(members))
    reused_groups = [list(g) for g in sorted(group_set, key=lambda x: (-len(x), x))]

    return VaultStats(total=total, avg_strength=avg, weak_entries=weak, reused_groups=reused_groups)


def build_llm_context(entries: List[AnalyzedEntry]) -> str:
    """
    将实时分析结果组装成系统提示词上下文，供大模型参考。
    注意：不包含任何明文密码，仅包含条目名称、强度与统计信息。
    """
    stats = compute_vault_stats(entries)
    lines: List[str] = []
    lines.append(f"密码条目总数：{stats.total}")
    lines.append(f"平均强度分数（0-100）：{stats.avg_strength:.1f}")
    lines.append(f"弱密码数量（<60）：{len(stats.weak_entries)}")
    if stats.weak_entries:
        weak_list = "；".join(
            f"{e.name}（{e.strength_score}，{e.strength_level}）" for e in stats.weak_entries[:20]
        )
        lines.append(f"弱密码条目（最多展示20个）：{weak_list}")
    else:
        lines.append("弱密码条目：无")

    if stats.reused_groups:
        groups_text = []
        for i, g in enumerate(stats.reused_groups[:10], start=1):
            groups_text.append(f"{i}. {'、'.join(g)}")
        lines.append("重复密码组（最多展示10组）：\n" + "\n".join(groups_text))
    else:
        lines.append("重复密码组：无")

    return "\n".join(lines)

