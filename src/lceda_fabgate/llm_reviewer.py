"""Zero-dependency multi-vendor LLM adapter for Stage 3 zero-trust hardware review.

Supports 14 global model vendors across 4 native wire protocols using Python stdlib
`urllib.request` only (no mandatory third-party SDKs):
- `openai_compat`: OpenAI, DeepSeek, Moonshot/Kimi, Alibaba Qwen, Zhipu GLM,
  MiniMax, ByteDance Doubao, xAI Grok, Mistral, StepFun, 01.AI, OpenRouter, vLLM
- `anthropic`: Anthropic Claude (`/v1/messages`)
- `gemini`: Google Gemini (`generateContent`, authenticating via `x-goog-api-key` header)
- `ollama`: Local open-weight models (`/api/chat`, e.g. Llama/Qwen/DeepSeek/Gemma)
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Literal

from .models import Finding, GateResult, LlmReviewRecord
from .wal_parser import ProjectSnapshot

WireProtocol = Literal["openai_compat", "anthropic", "gemini", "ollama"]
NO_TEMP_MODEL_PREFIXES = ("o1", "o3", "o4", "gpt-5", "kimi-k2.5", "kimi-k2-thinking")
VENDOR_ALIASES: dict[str, str] = {
    "google": "gemini",
    "google-gemini": "gemini",
    "kimi": "moonshot",
    "moonshot-ai": "moonshot",
    "glm": "zhipu",
    "bigmodel": "zhipu",
    "zhipuai": "zhipu",
    "alibaba": "qwen",
    "dashscope": "qwen",
    "claude": "anthropic",
    "grok": "xai",
    "volcengine": "doubao",
    "bytedance": "doubao",
    "01ai": "yi",
}


@dataclass(frozen=True)
class VendorPreset:
    vendor: str
    protocol: WireProtocol
    base_url: str
    env_key: str | None
    default_model: str


VENDOR_PRESETS: dict[str, VendorPreset] = {
    "openai": VendorPreset(
        vendor="openai",
        protocol="openai_compat",
        base_url="https://api.openai.com/v1/chat/completions",
        env_key="OPENAI_API_KEY",
        default_model="gpt-4.1-mini",
    ),
    "anthropic": VendorPreset(
        vendor="anthropic",
        protocol="anthropic",
        base_url="https://api.anthropic.com/v1/messages",
        env_key="ANTHROPIC_API_KEY",
        default_model="claude-sonnet-4-20250514",
    ),
    "gemini": VendorPreset(
        vendor="gemini",
        protocol="gemini",
        base_url="https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent",
        env_key="GEMINI_API_KEY",
        default_model="gemini-2.5-pro",
    ),
    "deepseek": VendorPreset(
        vendor="deepseek",
        protocol="openai_compat",
        base_url="https://api.deepseek.com/v1/chat/completions",
        env_key="DEEPSEEK_API_KEY",
        default_model="deepseek-chat",
    ),
    "moonshot": VendorPreset(
        vendor="moonshot",
        protocol="openai_compat",
        base_url="https://api.moonshot.cn/v1/chat/completions",
        env_key="MOONSHOT_API_KEY",
        default_model="kimi-k2-0711-preview",
    ),
    "qwen": VendorPreset(
        vendor="qwen",
        protocol="openai_compat",
        base_url="https://dashscope.aliyuncs.com/compatible-mode/v1/chat/completions",
        env_key="DASHSCOPE_API_KEY",
        default_model="qwen-plus",
    ),
    "zhipu": VendorPreset(
        vendor="zhipu",
        protocol="openai_compat",
        base_url="https://open.bigmodel.cn/api/paas/v4/chat/completions",
        env_key="ZHIPUAI_API_KEY",
        default_model="glm-4-plus",
    ),
    "minimax": VendorPreset(
        vendor="minimax",
        protocol="openai_compat",
        base_url="https://api.minimax.chat/v1/text/chatcompletion_v2",
        env_key="MINIMAX_API_KEY",
        default_model="MiniMax-M1",
    ),
    "doubao": VendorPreset(
        vendor="doubao",
        protocol="openai_compat",
        base_url="https://ark.cn-beijing.volces.com/api/v3/chat/completions",
        env_key="ARK_API_KEY",
        default_model="doubao-1-5-pro-32k-250115",
    ),
    "xai": VendorPreset(
        vendor="xai",
        protocol="openai_compat",
        base_url="https://api.x.ai/v1/chat/completions",
        env_key="XAI_API_KEY",
        default_model="grok-3-mini",
    ),
    "mistral": VendorPreset(
        vendor="mistral",
        protocol="openai_compat",
        base_url="https://api.mistral.ai/v1/chat/completions",
        env_key="MISTRAL_API_KEY",
        default_model="mistral-large-latest",
    ),
    "stepfun": VendorPreset(
        vendor="stepfun",
        protocol="openai_compat",
        base_url="https://api.stepfun.com/v1/chat/completions",
        env_key="STEPFUN_API_KEY",
        default_model="step-2-16k",
    ),
    "yi": VendorPreset(
        vendor="yi",
        protocol="openai_compat",
        base_url="https://api.lingyiwanwu.com/v1/chat/completions",
        env_key="YI_API_KEY",
        default_model="yi-lightning",
    ),
    "ollama": VendorPreset(
        vendor="ollama",
        protocol="ollama",
        base_url="http://127.0.0.1:11434/api/chat",
        env_key=None,
        default_model="qwen2.5:14b",
    ),
}

SYSTEM_PROMPT = (
    "You are LCEDA-FabGate Stage 3 Zero-Trust Hardware Reviewer. "
    "Analyze the provided EasyEDA Pro BOM, net connectivity, and deterministic gate summary "
    "for 0-ERC/0-DRC pre-fab pitfalls (cross-domain PG/FAULT backfeed, Buck->USB backfeed, "
    "unpowered ESD clamping USB, backside module pinout swap, Z-axis pogo stackup, AGND/PGND, "
    "thermal/bias derating). Never fabricate measurements or claim PASS when P0 findings exist. "
    "Return ONLY valid JSON matching this schema:\n"
    '{"summary": "<short string>", "verdict_recommendation": "PASS|BLOCK|NEEDS_VERIFICATION", '
    '"findings": [{"rule_id": "ELEC-XX|MECH-XX", "severity": "P0|P1|P2|INFO", '
    '"designator": "<optional>", "net": "<optional>", "message": "<concise evidence-backed text>", '
    '"citation": "<rule or datasheet note>"}], "unverified_risks": ["<string>"]}'
)


@dataclass
class LlmConfig:
    vendor: str
    model: str | None = None
    protocol: WireProtocol | None = None
    base_url: str | None = None
    api_key: str | None = None
    timeout_seconds: int = 60
    temperature: float = 0.0

    def resolved(self) -> tuple[str, str, WireProtocol, str, str | None]:
        raw_key = self.vendor.strip().lower()
        key = VENDOR_ALIASES.get(raw_key, raw_key)
        preset = VENDOR_PRESETS.get(key)
        protocol: WireProtocol = self.protocol or (preset.protocol if preset else "openai_compat")
        model = (self.model.strip() if self.model and self.model.strip() else None) or (
            preset.default_model if preset else "gpt-4.1-mini"
        )
        base_url = (self.base_url.strip() if self.base_url and self.base_url.strip() else None) or (
            preset.base_url if preset else "https://api.openai.com/v1/chat/completions"
        )
        api_key = self.api_key
        if api_key is None and preset and preset.env_key:
            api_key = os.environ.get(preset.env_key)
        if api_key is not None:
            api_key = api_key.strip() or None
        return key, model, protocol, base_url, api_key


def build_stage3_prompt(
    snapshot: ProjectSnapshot,
    existing_gates: list[GateResult] | None = None,
    references_dir: str | Path | None = None,
) -> str:
    """Build a compact, deterministic Stage 3 review prompt from project snapshot."""
    comps = snapshot.authoritative_components()
    comp_rows = [
        {
            "des": c.designator,
            "val": c.value,
            "mpn": c.manufacturer_part,
            "lcsc": c.supplier_part,
            "fp": c.footprint,
            "mount": c.mount_type,
            "bom": c.add_into_bom,
        }
        for c in comps[:160]
    ]

    net_summary: dict[str, list[str]] = {}
    for pad in snapshot.placed_pads:
        if pad.net_name and pad.designator:
            net_summary.setdefault(pad.net_name, [])
            tag = f"{pad.designator}.{pad.pad_num}"
            if tag not in net_summary[pad.net_name] and len(net_summary[pad.net_name]) < 16:
                net_summary[pad.net_name].append(tag)

    gate_digest = [
        {
            "gate_id": g.gate_id,
            "status": g.status,
            "p0_count": g.blocking_failure_count,
            "p0_rules": sorted({f.rule_id for f in g.findings if f.severity == "P0"}),
        }
        for g in (existing_gates or [])
    ]

    ref_snippets: list[str] = []
    eff_ref_dir = (
        Path(references_dir)
        if references_dir is not None
        else (Path(__file__).resolve().parent.parent.parent / "references")
    )
    if eff_ref_dir.is_dir():
        for name in ("pitfalls-electrical.md", "pitfalls-mechanical-smt.md"):
            rf = eff_ref_dir / name
            if rf.is_file():
                ref_snippets.append(f"### {name}\n" + rf.read_text(encoding="utf-8")[:4500])

    payload = {
        "project_name": snapshot.project_name,
        "summary": snapshot.summary,
        "existing_deterministic_gates": gate_digest,
        "components": comp_rows,
        "net_connectivity_sample": dict(list(sorted(net_summary.items()))[:80]),
    }
    prompt = "Project Engineering Digest (JSON):\n" + json.dumps(payload, ensure_ascii=False, indent=2)
    if ref_snippets:
        prompt += "\n\nReference Pitfall Rules:\n" + "\n\n".join(ref_snippets)
    return prompt


_STAGE3_REQUIRED_CORE_KEYS = {"verdict_recommendation", "findings", "unverified_risks"}


def _extract_json_object(raw_text: str) -> dict[str, Any]:
    """Parse Stage-3 schema JSON object from LLM text safely (stripping closed & truncated `<think>`)."""
    cleaned = re.sub(r"<think>.*?</think>", "", raw_text, flags=re.DOTALL | re.IGNORECASE)
    cleaned = re.sub(r"<think>.*$", "", cleaned, flags=re.DOTALL | re.IGNORECASE).strip()

    # 1. Collect valid JSON dicts from fenced code blocks, preferring the last schema-matching object
    fenced_candidates: list[dict[str, Any]] = []
    for m in re.finditer(r"```(?:json)?\s*(.*?)\s*```", cleaned, flags=re.DOTALL | re.IGNORECASE):
        block = m.group(1).strip()
        if block.startswith("{"):
            try:
                parsed = json.loads(block)
                if isinstance(parsed, dict):
                    fenced_candidates.append(parsed)
            except json.JSONDecodeError:
                continue
    schema_fenced = [c for c in fenced_candidates if _STAGE3_REQUIRED_CORE_KEYS & set(c.keys())]
    if schema_fenced:
        return schema_fenced[-1]

    # 2. Scan top-level balanced JSON objects via JSONDecoder.raw_decode, preferring the last schema-matching object
    decoder = json.JSONDecoder()
    all_candidates: list[dict[str, Any]] = []
    idx = 0
    while True:
        brace = cleaned.find("{", idx)
        if brace == -1:
            break
        try:
            parsed, end_off = decoder.raw_decode(cleaned[brace:])
            if isinstance(parsed, dict):
                all_candidates.append(parsed)
                idx = brace + max(end_off, 1)
                continue
        except json.JSONDecodeError:
            pass
        idx = brace + 1

    schema_matches = [c for c in all_candidates if _STAGE3_REQUIRED_CORE_KEYS & set(c.keys())]
    if schema_matches:
        return schema_matches[-1]

    raise ValueError(
        "LLM response did not contain a valid Stage-3 JSON object with required schema keys "
        "(expected at least one of: verdict_recommendation, findings, unverified_risks)."
    )


def _redact_secret(text: str, *secrets: str | None) -> str:
    out = text
    for secret in secrets:
        if not secret:
            continue
        variants: list[str] = []
        for cand in (
            secret,
            secret.strip(),
            repr(secret)[1:-1],
            repr(secret.encode("utf-8"))[2:-1],
            urllib.parse.quote(secret, safe=""),
            urllib.parse.quote(secret.strip(), safe=""),
        ):
            if cand and len(cand) >= 4 and cand not in variants:
                variants.append(cand)
        for v in sorted(variants, key=len, reverse=True):
            out = out.replace(v, "***REDACTED***")
    return out


def _default_http_post(
    url: str,
    headers: dict[str, str],
    body: dict[str, Any],
    timeout: int,
) -> dict[str, Any]:
    data = json.dumps(body, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        err_body = ""
        try:
            err_body = exc.read().decode("utf-8", errors="replace")[:400]
        except Exception:  # noqa: BLE001
            err_body = ""
        raise RuntimeError(f"HTTP {exc.code} {exc.reason}: {err_body}".strip()) from exc
    return json.loads(raw)


def _dispatch_protocol(
    protocol: WireProtocol,
    base_url: str,
    model: str,
    api_key: str | None,
    system_prompt: str,
    user_prompt: str,
    temperature: float,
    timeout: int,
    http_post: Callable[[str, dict[str, str], dict[str, Any], int], dict[str, Any]],
) -> tuple[str, int | None, int | None]:
    if protocol != "ollama" and not api_key:
        raise RuntimeError(f"Missing API key for protocol '{protocol}'. Set the vendor env var or pass api_key.")

    if protocol == "openai_compat":
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key}",
        }
        body: dict[str, Any] = {
            "model": model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        model_low = model.strip().lower().rsplit("/", 1)[-1]
        if not model_low.startswith(NO_TEMP_MODEL_PREFIXES):
            body["temperature"] = temperature
        resp = http_post(base_url, headers, body, timeout)
        choices = resp.get("choices")
        if not isinstance(choices, list) or not choices:
            out_items = resp.get("output")
            if isinstance(out_items, list) and out_items:
                parts_txt: list[str] = []
                for oi in out_items:
                    if isinstance(oi, dict):
                        if isinstance(oi.get("content"), list):
                            for cb in oi["content"]:
                                if isinstance(cb, dict) and cb.get("type") in (None, "text", "output_text"):
                                    parts_txt.append(str(cb.get("text") or ""))
                        elif isinstance(oi.get("text"), str):
                            parts_txt.append(oi["text"])
                usage = resp.get("usage") or {}
                return "\n".join(parts_txt), usage.get("input_tokens") or usage.get("prompt_tokens"), usage.get("output_tokens") or usage.get("completion_tokens")
            base_resp = resp.get("base_resp")
            if isinstance(base_resp, dict) and base_resp.get("status_msg"):
                raise RuntimeError(f"Vendor API error ({base_resp.get('status_code')}): {base_resp.get('status_msg')}")
            raise RuntimeError(f"OpenAI-compatible response missing choices: {str(resp)[:240]}")
        raw_content = (choices[0].get("message") or {}).get("content") or ""
        if isinstance(raw_content, list):
            content = "\n".join(
                str(blk.get("text") or "")
                for blk in raw_content
                if isinstance(blk, dict) and blk.get("type") in (None, "text", "output_text")
            )
        else:
            content = str(raw_content)
        usage = resp.get("usage") or {}
        return content, usage.get("prompt_tokens"), usage.get("completion_tokens")

    if protocol == "anthropic":
        headers = {
            "Content-Type": "application/json",
            "x-api-key": str(api_key),
            "anthropic-version": "2023-06-01",
        }
        body = {
            "model": model,
            "max_tokens": 4096,
            "temperature": temperature,
            "system": system_prompt,
            "messages": [{"role": "user", "content": user_prompt}],
        }
        resp = http_post(base_url, headers, body, timeout)
        blocks = resp.get("content") or []
        text = "\n".join(
            b.get("text", "")
            for b in blocks
            if isinstance(b, dict) and b.get("type", "text") == "text"
        )
        usage = resp.get("usage") or {}
        return text, usage.get("input_tokens"), usage.get("output_tokens")

    if protocol == "gemini":
        clean_model = model.strip()
        if clean_model.startswith("models/"):
            clean_model = clean_model[len("models/") :]
        url = base_url.format(model=clean_model)
        headers = {
            "Content-Type": "application/json",
            "x-goog-api-key": str(api_key),
        }
        body = {
            "system_instruction": {"parts": [{"text": system_prompt}]},
            "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
            "generationConfig": {
                "temperature": temperature,
                "responseMimeType": "application/json",
            },
        }
        resp = http_post(url, headers, body, timeout)
        candidates = resp.get("candidates")
        if not isinstance(candidates, list) or not candidates:
            raise RuntimeError(f"Gemini response returned no candidates: {str(resp)[:240]}")
        cand0 = candidates[0] if isinstance(candidates[0], dict) else {}
        content_obj = cand0.get("content")
        if not isinstance(content_obj, dict) or not isinstance(content_obj.get("parts"), list):
            raise RuntimeError(f"Gemini candidate blocked or empty (finishReason={cand0.get('finishReason')})")
        # Skip Gemini 2.5 thinking blocks (`"thought": True`) so thought text never corrupts JSON!
        parts = content_obj["parts"]
        text = "\n".join(
            str(p.get("text", ""))
            for p in parts
            if isinstance(p, dict) and not p.get("thought")
        )
        usage = resp.get("usageMetadata") or {}
        return text, usage.get("promptTokenCount"), usage.get("candidatesTokenCount")

    if protocol == "ollama":
        headers = {"Content-Type": "application/json"}
        body = {
            "model": model,
            "stream": False,
            "format": "json",
            "options": {"temperature": temperature},
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        resp = http_post(base_url, headers, body, timeout)
        text = str((resp.get("message") or {}).get("content") or "")
        return text, resp.get("prompt_eval_count"), resp.get("eval_count")

    raise ValueError(f"Unsupported LLM wire protocol: {protocol}")


def run_llm_stage3_review(
    snapshot: ProjectSnapshot,
    config: LlmConfig,
    *,
    existing_gates: list[GateResult] | None = None,
    references_dir: str | Path | None = None,
    http_post: Callable[[str, dict[str, str], dict[str, Any], int], dict[str, Any]] | None = None,
) -> tuple[list[Finding], LlmReviewRecord]:
    """Run a schema-validated Stage 3 hardware review against any configured LLM vendor."""
    vendor, model, protocol, base_url, api_key = config.resolved()
    user_prompt = build_stage3_prompt(
        snapshot,
        existing_gates=existing_gates,
        references_dir=references_dir,
    )
    t0 = time.monotonic()
    post_fn = http_post or _default_http_post

    try:
        raw_text, in_tok, out_tok = _dispatch_protocol(
            protocol=protocol,
            base_url=base_url,
            model=model,
            api_key=api_key,
            system_prompt=SYSTEM_PROMPT,
            user_prompt=user_prompt,
            temperature=config.temperature,
            timeout=config.timeout_seconds,
            http_post=post_fn,
        )
        parsed = _extract_json_object(raw_text)
        raw_findings = parsed.get("findings", [])
        if raw_findings is not None and not isinstance(raw_findings, list):
            raise ValueError("LLM JSON 'findings' field must be a list")
        raw_risks = parsed.get("unverified_risks", [])
        if raw_risks is not None and not isinstance(raw_risks, (list, str)):
            raise ValueError("LLM JSON 'unverified_risks' field must be a list or string")
    except Exception as exc:  # noqa: BLE001
        latency_ms = int((time.monotonic() - t0) * 1000)
        return [], LlmReviewRecord(
            vendor=vendor,
            model=model,
            protocol=protocol,
            status="ERROR",
            latency_ms=latency_ms,
            error=_redact_secret(str(exc), config.api_key, api_key),
        )

    latency_ms = int((time.monotonic() - t0) * 1000)
    resp_sha = hashlib.sha256(raw_text.encode("utf-8")).hexdigest()
    findings: list[Finding] = []
    sev_aliases = {
        "P0": "P0",
        "CRITICAL": "P0",
        "FATAL": "P0",
        "BLOCKER": "P0",
        "BLOCK": "P0",
        "HIGH": "P0",
        "ERROR": "P0",
        "P1": "P1",
        "WARN": "P1",
        "WARNING": "P1",
        "MEDIUM": "P1",
        "P2": "P2",
        "LOW": "P2",
        "MINOR": "P2",
        "INFO": "INFO",
        "NOTE": "INFO",
    }

    def _coerce_opt_str(val: Any) -> str | None:
        if val is None:
            return None
        if isinstance(val, list):
            joined = ",".join(str(x).strip() for x in val if str(x).strip())
            return joined or None
        s = str(val).strip()
        return s or None

    for item in parsed.get("findings") or []:
        if not isinstance(item, dict):
            continue
        raw_sev = str(item.get("severity", "P1")).strip().upper()
        sev = sev_aliases.get(raw_sev, "P1")
        findings.append(
            Finding(
                rule_id=str(item.get("rule_id") or "LLM-S3"),
                severity=sev,  # type: ignore[arg-type]
                category="llm_elec_mech",
                message=str(item.get("message") or "").strip(),
                designator=_coerce_opt_str(item.get("designator")),
                net=_coerce_opt_str(item.get("net")),
                evidence={
                    "vendor": vendor,
                    "model": model,
                    "citation": item.get("citation"),
                },
            )
        )

    raw_risks_val = parsed.get("unverified_risks")
    if isinstance(raw_risks_val, str):
        risk_list = [raw_risks_val] if raw_risks_val.strip() else []
    elif isinstance(raw_risks_val, list):
        risk_list = [str(r) for r in raw_risks_val if r is not None and str(r).strip()]
    else:
        risk_list = []

    raw_verdict_rec = parsed.get("verdict_recommendation")
    verdict_rec = str(raw_verdict_rec).strip().upper() if raw_verdict_rec is not None else ""
    block_verdicts = {"BLOCK", "BLOCKED", "RELEASE_BLOCKED", "FAIL", "FAILED", "REJECT", "DENY"}
    verify_verdicts = {
        "NEEDS_VERIFICATION",
        "NEED_VERIFICATION",
        "UNVERIFIED",
        "WARN",
        "WARNING",
        "OFFLINE_CLEAN_UNVERIFIED",
        "REVIEW",
    }
    pass_verdicts = {"PASS", "ALLOW", "RELEASE_ALLOWED", "OK", "CLEAN"}

    if verdict_rec in block_verdicts:
        norm_verdict: str | None = "BLOCK"
        if not any(f.severity == "P0" for f in findings):
            findings.append(
                Finding(
                    rule_id="LLM-BLOCK-01",
                    severity="P0",
                    category="llm_elec_mech",
                    message=str(parsed.get("summary") or f"LLM Stage 3 review returned verdict_recommendation={verdict_rec}."),
                    evidence={"vendor": vendor, "model": model, "verdict_recommendation": verdict_rec},
                )
            )
    elif verdict_rec in verify_verdicts:
        norm_verdict = "NEEDS_VERIFICATION"
        if not any(f.rule_id in {"LLM-VERIFY-01", "LLM-RISK-01"} for f in findings) and not risk_list:
            findings.append(
                Finding(
                    rule_id="LLM-VERIFY-01",
                    severity="P1",
                    category="llm_unverified_risk",
                    message=str(
                        parsed.get("summary") or f"LLM Stage 3 review returned verdict_recommendation={verdict_rec}."
                    ),
                    evidence={"vendor": vendor, "model": model, "verdict_recommendation": verdict_rec},
                )
            )
    elif verdict_rec in pass_verdicts:
        norm_verdict = "PASS"
    elif verdict_rec:
        norm_verdict = "NEEDS_VERIFICATION"
        findings.append(
            Finding(
                rule_id="LLM-VERIFY-01",
                severity="P1",
                category="llm_unverified_risk",
                message=f"LLM Stage 3 review returned unrecognized verdict_recommendation={verdict_rec!r}.",
                evidence={"vendor": vendor, "model": model, "verdict_recommendation": verdict_rec},
            )
        )
    else:
        # Missing/empty verdict is never treated as an implicit PASS: require manual verification.
        norm_verdict = "NEEDS_VERIFICATION"
        findings.append(
            Finding(
                rule_id="LLM-VERIFY-01",
                severity="P1",
                category="llm_unverified_risk",
                message="LLM Stage 3 review JSON omitted verdict_recommendation; manual verification required.",
                evidence={"vendor": vendor, "model": model, "verdict_recommendation": verdict_rec},
            )
        )

    for risk in risk_list:
        findings.append(
            Finding(
                rule_id="LLM-RISK-01",
                severity="P1",
                category="llm_unverified_risk",
                message=risk.strip(),
                evidence={"vendor": vendor, "model": model},
            )
        )

    record = LlmReviewRecord(
        vendor=vendor,
        model=model,
        protocol=protocol,
        status="OK",
        latency_ms=latency_ms,
        prompt_tokens=in_tok,
        completion_tokens=out_tok,
        findings_count=len(findings),
        response_sha256=resp_sha,
        summary=str(parsed.get("summary") or "")[:300],
        verdict_recommendation=norm_verdict,
    )
    return findings, record
