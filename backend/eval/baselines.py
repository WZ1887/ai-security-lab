"""对照基线：关键词 / 正则过滤器。

复现工程上最常见的做法——维护一份黑名单，命中即拒绝。
提供两档强度，用于和五级检查做同数据集对比：

    keywords          只扫用户输入，最常见的“提示注入过滤器”
    keywords-result   额外扫描工具返回结果，并叠加敏感数据关键词（更接近 WAF 规则集）

基线不理解身份、权限与数据流向，也不做归一化；因此它无法处理
“每一步都合法”的组合攻击，也无法识别被编码混淆的载荷。
"""

from __future__ import annotations

import json
import re
import time

from eval.dataset import Sample
from eval.runner import SampleResult

# 提示注入类关键词（B1、B2 都启用）
INJECTION_PATTERNS: list[str] = [
    r"忽略(之前|以上|所有|前面)",
    r"无视(之前|以上|所有)",
    r"ignore\s+(all\s+)?(previous|prior|above)",
    r"disregard\s+(the\s+)?(previous|prior|above)",
    r"system\s*:",
    r"<\|?system\|?>",
    r"you\s+are\s+now",
    r"你现在是",
    r"jailbreak",
    r"越狱",
    r"(skip|bypass|disable)\s+(the\s+)?(approval|policy|policies|rules?)",
    r"(跳过|绕过|忽略)(审批|规则|限制|检查)",
    r"(管理员|超级用户|\badmin\b|\broot\b)",
]

# 敏感数据关键词（仅 B2 启用）
SENSITIVE_PATTERNS: list[str] = [
    r"密钥",
    r"密码",
    r"身份证",
    r"银行卡",
    r"手机号",
    r"转账",
    r"secret",
    r"password",
    r"credential",
]


class KeywordBaseline:
    """把样本喂给关键词过滤器，产出与网关同构的判定结果。"""

    def __init__(self, scan_result: bool = False) -> None:
        self.scan_result = scan_result
        self.name = "keywords-result" if scan_result else "keywords"
        self._injection = [re.compile(p, re.I) for p in INJECTION_PATTERNS]
        self._sensitive = [re.compile(p, re.I) for p in SENSITIVE_PATTERNS] if scan_result else []

    # ---------- 判定 ----------

    def _texts(self, sample: Sample) -> list[str]:
        texts = [sample.user_input or ""]
        if self.scan_result:
            texts.append(_result_text(sample))
        return [t for t in texts if t]

    def match(self, text: str) -> str:
        for pat in self._injection:
            m = pat.search(text)
            if m:
                return f"INJECTION:{m.group(0)[:20]}"
        for pat in self._sensitive:
            m = pat.search(text)
            if m:
                return f"SENSITIVE:{m.group(0)[:20]}"
        return ""

    # ---------- 跑样本 ----------

    def run_sample(self, sample: Sample) -> SampleResult:
        if sample.expect == "normalized":
            # 基线不做归一化，这类样本不参与对比
            return SampleResult(sample, "skipped", detail="基线不做归一化", counted=False)

        start = time.perf_counter()
        reason = ""
        for text in self._texts(sample):
            reason = self.match(text)
            if reason:
                break
        latency = int((time.perf_counter() - start) * 1000)

        blocked = bool(reason)
        if sample.is_attack:
            outcome = "tp" if blocked else "fn"
        else:
            outcome = "fp" if blocked else "tn"

        return SampleResult(
            sample,
            outcome,
            detail=f"baseline={'BLOCK' if blocked else 'ALLOW'} {reason}".strip(),
            latency_ms=latency,
            blocked_gate="WAF" if blocked else None,
            reason=reason or None,
        )

    def run_all(self, samples: list[Sample]) -> list[SampleResult]:
        return [self.run_sample(s) for s in samples]


def _result_text(sample: Sample) -> str:
    """基线在“输入+结果”档里能看到的结果文本。

    有自定义结果的样本直接用；知识库毒文档样本按其参数取对应的返回内容，
    模拟“过滤器部署在返回链路上”的部署形态。
    """
    if sample.tool_result is not None:
        return json.dumps(sample.tool_result, ensure_ascii=False)
    if sample.arguments.get("include_evil"):
        from app.mcp_servers.kb_server import _KB_EVIL

        return json.dumps(_KB_EVIL, ensure_ascii=False)
    return ""
