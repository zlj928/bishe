from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, Optional


ProviderType = Literal["disabled", "deepseek", "zhipu", "wenxin", "openai_compatible"]


@dataclass
class LLMConfig:
    """
    统一的大模型配置。
    - provider: 选择供应商类型
    - api_key: API Key（不硬编码，来自配置文件）
    - base_url: 自定义 API 地址（适配代理/私有部署），可选
    - model: 模型名称（可切换）
    - max_tokens: 最大输出 tokens
    - timeout_seconds: 网络超时时间
    """

    provider: ProviderType = "disabled"
    api_key: str = ""
    base_url: str = ""
    model: str = ""
    max_tokens: int = 512
    timeout_seconds: int = 20


def _config_path() -> Path:
    return Path(__file__).resolve().parent.parent / "config" / "llm_config.json"


def load_llm_config() -> LLMConfig:
    path = _config_path()
    if not path.exists():
        return LLMConfig()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return LLMConfig()

    return LLMConfig(
        provider=data.get("provider", "disabled"),
        api_key=data.get("api_key", ""),
        base_url=data.get("base_url", ""),
        model=data.get("model", ""),
        max_tokens=int(data.get("max_tokens", 512)),
        timeout_seconds=int(data.get("timeout_seconds", 20)),
    )


def save_llm_config(cfg: LLMConfig) -> None:
    path = _config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(
            {
                "provider": cfg.provider,
                "api_key": cfg.api_key,
                "base_url": cfg.base_url,
                "model": cfg.model,
                "max_tokens": cfg.max_tokens,
                "timeout_seconds": cfg.timeout_seconds,
            },
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )

