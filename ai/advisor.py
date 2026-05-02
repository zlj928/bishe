from __future__ import annotations

from typing import List, Dict

from ai.providers import LLMProviderError, chat_completion
from services.analysis_service import AnalyzedEntry, build_llm_context
from services.config_service import load_llm_config

try:
    from transformers import AutoModelForCausalLM, AutoTokenizer  # type: ignore

    _tokenizer = AutoTokenizer.from_pretrained("uer/gpt2-distil-chinese-cluecorpussmall")
    _model = AutoModelForCausalLM.from_pretrained("uer/gpt2-distil-chinese-cluecorpussmall")
except Exception:  # pragma: no cover
    _tokenizer = None
    _model = None


HIGH_VALUE_KEYWORDS = ["邮箱", "email", "mail", "银行", "支付", "wallet", "学校", "工作", "github"]


def _build_summary(entries: List[AnalyzedEntry]) -> str:
    weak = [e for e in entries if e.is_weak]
    reused = [e for e in entries if e.is_reused]
    return "\n".join(
        [
            f"你一共有 {len(entries)} 个密码条目。",
            f"其中弱密码（评分低于 60）有 {len(weak)} 个。",
            f"存在密码复用的条目有 {len(reused)} 个。",
        ]
    )


def _build_reuse_groups(entries: List[AnalyzedEntry]) -> List[List[str]]:
    groups: dict[tuple[str, ...], List[str]] = {}
    for entry in entries:
        if entry.is_reused and entry.reused_with:
            group = tuple(sorted([entry.name] + entry.reused_with))
            groups[group] = list(group)
    return sorted(groups.values(), key=lambda x: (-len(x), x))


def _is_high_value(entry: AnalyzedEntry) -> bool:
    text = f"{entry.name} {entry.username}".lower()
    return any(keyword.lower() in text for keyword in HIGH_VALUE_KEYWORDS)


def _risk_score(entry: AnalyzedEntry) -> int:
    score = 0
    score += max(0, 100 - entry.strength_score)
    if entry.is_reused:
        score += 25
    if _is_high_value(entry):
        score += 20
    return score


def _top_risky_entries(entries: List[AnalyzedEntry], limit: int = 5) -> List[AnalyzedEntry]:
    return sorted(entries, key=lambda item: (-_risk_score(item), item.strength_score, item.name))[:limit]


def _entry_reason(entry: AnalyzedEntry) -> str:
    reasons: List[str] = []
    if entry.strength_score < 30:
        reasons.append("密码强度明显偏低")
    elif entry.strength_score < 45:
        reasons.append("密码复杂度不足")
    elif entry.strength_score < 60:
        reasons.append("密码还不够稳妥")
    if entry.is_reused:
        reasons.append("与其他条目重复使用同一密码")
    if _is_high_value(entry):
        reasons.append("属于更值得优先保护的重要账户")
    return "，".join(reasons) if reasons else "当前未发现明显风险"


def _answer_explain(entries: List[AnalyzedEntry]) -> str:
    weak = sorted([e for e in entries if e.is_weak], key=lambda x: x.strength_score)
    if not weak:
        return "从当前分析结果看，没有评分低于 60 的弱密码条目，因此暂时没有明显的低强度风险。"
    lines = ["这些条目目前不够安全，主要原因如下："]
    for i, entry in enumerate(weak[:6], start=1):
        lines.append(f"{i}. {entry.name}：评分 {entry.strength_score}（{entry.strength_level}），{_entry_reason(entry)}。")
    lines.append("建议优先把这些条目改成 12 位以上、包含大小写字母、数字和符号的随机密码。")
    return "\n".join(lines)


def _answer_prioritize(entries: List[AnalyzedEntry]) -> str:
    top_entries = _top_risky_entries(entries, limit=5)
    if not top_entries:
        return "你的密码库目前为空，请先添加一些条目。"
    lines = ["如果你想用最小成本先降低风险，建议按下面顺序处理："]
    for i, entry in enumerate(top_entries, start=1):
        lines.append(f"{i}. {entry.name}：{_entry_reason(entry)}。")
    lines.append("优先处理弱密码、重复密码和重要账户，通常是性价比最高的整改顺序。")
    return "\n".join(lines)


def _answer_reuse(entries: List[AnalyzedEntry]) -> str:
    groups = _build_reuse_groups(entries)
    if not groups:
        return "未发现重复使用同一密码的条目，做得很好。"
    lines = ["检测到以下条目存在密码复用："]
    for i, group in enumerate(groups[:8], start=1):
        lines.append(f"{i}. {'、'.join(group)}")
    lines.append("建议尽快拆分为不同密码，避免一个站点泄露后连带影响其他账户。")
    return "\n".join(lines)


def _answer_weak(entries: List[AnalyzedEntry]) -> str:
    weak = sorted([e for e in entries if e.is_weak], key=lambda x: x.strength_score)
    if not weak:
        return "你的密码库中目前没有评分低于 60 的弱密码。"
    lines = [f"当前共有 {len(weak)} 个弱密码条目："]
    for i, entry in enumerate(weak[:10], start=1):
        lines.append(f"{i}. {entry.name}（评分 {entry.strength_score}，{entry.strength_level}）")
    lines.append("建议先改评分最低的条目。")
    return "\n".join(lines)


def _answer_overview(entries: List[AnalyzedEntry]) -> str:
    return (
        _build_summary(entries)
        + "\n建议：\n- 重要账户密码评分尽量不低于 80。\n- 避免同一密码在多个网站复用。\n- 为支持的平台开启双因素认证。"
    )


def _answer_top_risky(entries: List[AnalyzedEntry]) -> str:
    top_entries = _top_risky_entries(entries, limit=5)
    lines = ["当前更值得优先关注的高风险条目有："]
    for i, entry in enumerate(top_entries, start=1):
        lines.append(f"{i}. {entry.name}：{_entry_reason(entry)}。")
    return "\n".join(lines)


def _detect_intent(question: str) -> str:
    q = question.strip().lower()
    if not q:
        return "chat"
    if any(k in q for k in ["你好", "您好", "hi", "hello", "谢谢", "再见", "你是谁", "介绍"]):
        return "chat"
    if "为什么" in question and ("不安全" in question or "危险" in question):
        return "explain"
    if any(k in question for k in ["先改哪些", "最划算", "优先级", "先修改"]):
        return "prioritize"
    if any(k in question for k in ["最危险", "高风险", "风险最高"]):
        return "top_risky"
    if "整改" in question or "方案" in question:
        return "plan"
    if "重复" in q or "复用" in q:
        return "reuse"
    if "弱密码" in q or "weak" in q:
        return "weak"
    if any(k in q for k in ["健康", "状况", "统计", "概况", "总体", "整体"]):
        return "overview"
    return "other"


def _chat_small_talk(question: str) -> str:
    q = question.strip().lower()
    if not q:
        return "你好，我是 AI 安全助手。你可以直接问我：为什么这个密码不安全、哪些条目风险最高、先改哪些最划算。"
    if "你是谁" in q or "介绍" in q:
        return "我是 AI 安全助手，专门根据密码库分析结果给出风险解释、优先级排序和整改建议。"
    if "谢谢" in q:
        return "不客气。如果你愿意，我还可以继续帮你列出优先整改 Top 5。"
    if "再见" in q:
        return "好的，再见。记得优先保护邮箱和支付类账户。"
    return "你可以直接问我：为什么这个密码不安全、先改哪些最划算、或者找出最危险的条目。"


def _rule_answer(question: str, entries: List[AnalyzedEntry]) -> str:
    intent = _detect_intent(question)
    if intent == "explain":
        return _answer_explain(entries)
    if intent == "prioritize":
        return _answer_prioritize(entries)
    if intent == "reuse":
        return _answer_reuse(entries)
    if intent == "weak":
        return _answer_weak(entries)
    if intent == "overview":
        return _answer_overview(entries)
    if intent == "top_risky":
        return _answer_top_risky(entries)
    if intent == "plan":
        return _answer_prioritize(entries) + "\n\n补充建议：先处理重要账户，再逐步替换其余低强度或复用密码。"
    return _answer_overview(entries) + "\n你也可以继续追问：为什么这个密码不安全、先改哪些最划算、哪些条目最危险。"


def generate_advice(question: str, entries: List[AnalyzedEntry], history: List[Dict[str, str]] | None = None) -> str:
    if history is None:
        history = []

    intent = _detect_intent(question)
    if intent == "chat":
        return _chat_small_talk(question)
    if not entries:
        return "你的密码库目前为空，请先添加一些条目，然后再让我分析风险和整改优先级。"

    rule_based = _rule_answer(question, entries)
    cfg = load_llm_config()
    if cfg.provider != "disabled":
        turns = []
        for msg in history[-6:]:
            role = "用户" if msg.get("role") == "user" else "AI"
            turns.append(f"{role}：{msg.get('text', '')}")
        history_text = "\n".join(turns) if turns else "（无历史对话）"
        system_prompt = (
            "你是一个专业、克制、实用的密码安全助手。\n"
            "- 核心任务：解释风险、找出高风险条目、给出优先整改顺序。\n"
            "- 不要输出任何明文密码。\n"
            "- 回答要尽量点名条目名称、解释原因，并给出可执行建议。\n"
            "- 对于‘先改哪些最划算’，要按优先级排序。\n"
            "- 对于‘为什么不安全’，要明确说明是强度低、复用还是重要账户风险更高。\n\n"
            "密码库实时分析上下文：\n"
            f"{build_llm_context(entries)}\n\n"
            "最近对话历史：\n"
            f"{history_text}\n"
        )
        user_prompt = f"用户问题（意图={intent}）：{question}\n\n请用 4-8 句中文回答，必要时使用编号列表。"
        try:
            resp = chat_completion(cfg=cfg, system_prompt=system_prompt, user_prompt=user_prompt)
            text = (resp.text or "").strip()
            if text:
                return text
        except LLMProviderError as e:
            return f"大模型调用失败，已使用本地规则回答。失败原因：{e}\n\n{rule_based}"

    if _tokenizer is None or _model is None:
        return rule_based

    prompt = (
        "请把下面这份密码安全建议整理成自然、清晰、可执行的中文回答：\n"
        f"{rule_based}\n"
        f"用户问题：{question}\n"
        "要求：不要改变事实，不要输出明文密码，控制在 3-6 句。"
    )
    inputs = _tokenizer(prompt, return_tensors="pt", truncation=True, max_length=512)
    outputs = _model.generate(**inputs, max_new_tokens=120, do_sample=True, top_p=0.9, top_k=40)
    text = _tokenizer.decode(outputs[0], skip_special_tokens=True)
    return text[len(prompt) :].strip() or rule_based
