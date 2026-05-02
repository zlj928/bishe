from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, Dict, Any

import requests

from services.config_service import LLMConfig


@dataclass
class LLMResponse:
    text: str


class LLMProviderError(RuntimeError):
    pass


def _chat_openai_compatible(
    *,
    cfg: LLMConfig,
    system_prompt: str,
    user_prompt: str,
) -> LLMResponse:
    if not cfg.api_key:
        raise LLMProviderError("API Key 未配置")

    base_url = (cfg.base_url or "").rstrip("/")
    if not base_url:
        raise LLMProviderError("base_url 未配置（OpenAI Compatible 需要提供）")
    if not cfg.model:
        raise LLMProviderError("model 未配置")

    url = f"{base_url}/v1/chat/completions"
    payload = {
        "model": cfg.model,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
        "max_tokens": int(cfg.max_tokens),
        "temperature": 0.4,
    }
    headers = {"Authorization": f"Bearer {cfg.api_key}", "Content-Type": "application/json"}
    try:
        resp = requests.post(url, json=payload, headers=headers, timeout=cfg.timeout_seconds)
        resp.raise_for_status()
        data = resp.json()
        text = data["choices"][0]["message"]["content"]
        return LLMResponse(text=text)
    except requests.RequestException as e:
        raise LLMProviderError(f"网络错误：{e}") from e
    except Exception as e:
        raise LLMProviderError(f"解析响应失败：{e}") from e


def _chat_deepseek(*, cfg: LLMConfig, system_prompt: str, user_prompt: str) -> LLMResponse:
    # DeepSeek 通常兼容 OpenAI Chat Completions；允许用户覆盖 base_url/model
    if not cfg.base_url:
        # 常见默认地址（允许通过配置覆盖）
        cfg = LLMConfig(
            provider=cfg.provider,
            api_key=cfg.api_key,
            base_url="https://api.deepseek.com",
            model=cfg.model or "deepseek-chat",
            max_tokens=cfg.max_tokens,
            timeout_seconds=cfg.timeout_seconds,
        )
    elif not cfg.model:
        cfg = LLMConfig(
            provider=cfg.provider,
            api_key=cfg.api_key,
            base_url=cfg.base_url,
            model="deepseek-chat",
            max_tokens=cfg.max_tokens,
            timeout_seconds=cfg.timeout_seconds,
        )
    return _chat_openai_compatible(cfg=cfg, system_prompt=system_prompt, user_prompt=user_prompt)


def _chat_zhipu(*, cfg: LLMConfig, system_prompt: str, user_prompt: str) -> LLMResponse:
    # 智谱开放平台也提供 OpenAI 兼容接口（允许用户覆盖 base_url/model）
    if not cfg.base_url:
        cfg = LLMConfig(
            provider=cfg.provider,
            api_key=cfg.api_key,
            base_url="https://open.bigmodel.cn",
            model=cfg.model or "glm-4-flash",
            max_tokens=cfg.max_tokens,
            timeout_seconds=cfg.timeout_seconds,
        )
    elif not cfg.model:
        cfg = LLMConfig(
            provider=cfg.provider,
            api_key=cfg.api_key,
            base_url=cfg.base_url,
            model="glm-4-flash",
            max_tokens=cfg.max_tokens,
            timeout_seconds=cfg.timeout_seconds,
        )
    return _chat_openai_compatible(cfg=cfg, system_prompt=system_prompt, user_prompt=user_prompt)


def _chat_wenxin(*, cfg: LLMConfig, system_prompt: str, user_prompt: str) -> LLMResponse:
    """
    文心（千帆）接口形态较多且通常需要 AK/SK 换取 token。
    这里提供一个“自定义 base_url + OpenAI 兼容网关”的方式：
    - 若你有文心的 OpenAI 兼容代理（或自建网关），可用 openai_compatible/provider=wenxin 来调用。
    - 否则提示用户配置为 openai_compatible 并填写正确网关地址。
    """
    # 作为安全退化：仅支持用户提供的 OpenAI 兼容网关
    if not cfg.base_url:
        raise LLMProviderError("文心调用需要提供 base_url（建议使用 OpenAI 兼容网关地址）")
    if not cfg.model:
        raise LLMProviderError("文心调用需要配置 model（例如 ERNIE-Bot-4）")
    return _chat_openai_compatible(cfg=cfg, system_prompt=system_prompt, user_prompt=user_prompt)


def chat_completion(*, cfg: LLMConfig, system_prompt: str, user_prompt: str) -> LLMResponse:
    if cfg.provider == "disabled":
        raise LLMProviderError("未启用大模型（provider=disabled）")
    if cfg.provider == "deepseek":
        return _chat_deepseek(cfg=cfg, system_prompt=system_prompt, user_prompt=user_prompt)
    if cfg.provider == "zhipu":
        return _chat_zhipu(cfg=cfg, system_prompt=system_prompt, user_prompt=user_prompt)
    if cfg.provider == "wenxin":
        return _chat_wenxin(cfg=cfg, system_prompt=system_prompt, user_prompt=user_prompt)
    if cfg.provider == "openai_compatible":
        return _chat_openai_compatible(cfg=cfg, system_prompt=system_prompt, user_prompt=user_prompt)
    raise LLMProviderError(f"未知 provider: {cfg.provider}")

