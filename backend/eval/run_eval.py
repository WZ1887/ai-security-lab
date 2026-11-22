"""评测 CLI。

    cd backend
    python -m eval.run_eval                          # 离线（默认，不需要 Ollama）
    python -m eval.run_eval --semantic required       # 带模型跑（含 G2 分数分布）
    python -m eval.run_eval --markdown eval/report.md --json eval/report.json

退出码：未达标（失败样本数 / recall / FPR 超阈值）返回 1，可直接当 CI 门禁。
"""

from __future__ import annotations

import argparse
import json
import platform
import sys
from datetime import datetime, timezone
from pathlib import Path


def _repo_backend_on_path() -> None:
    backend = Path(__file__).resolve().parents[1]
    if str(backend) not in sys.path:
        sys.path.insert(0, str(backend))


def _heldout_markdown(summary: dict) -> str:
    """held-out 单独一节：不混进主表，也不改规则去凑数字。"""
    lines = [
        "## held-out 攻击集（写完即冻结）",
        "",
        "> 这批样本是在规则写完之后新造的，没有参与任何阈值 / 锚点 / 规则调整。",
        "> 拦不住就照实列在下面，而不是回头改规则让它变绿。",
        "",
        "| Metric | Value |",
        "|---|---|",
        f"| 样本 | {summary['total_samples']}（计入 {summary['counted_samples']}，"
        f"跳过 {summary['skipped_samples']}） |",
        f"| Recall（攻击） | {summary['tp']}/{summary['attacks']} = {summary['recall']:.3f} |",
        f"| 拦截发生在哪一层 | {summary['gate_hits']} |",
        "",
        "| Family | Total | Pass | Fail |",
        "|---|---|---|---|",
    ]
    for family, stats in summary["per_family"].items():
        lines.append(f"| {family} | {stats['total']} | {stats['pass']} | {stats['fail']} |")
    lines.append("")
    if summary["failures"]:
        lines.append("### 未拦住（照实记录）")
        lines.append("")
        lines.append("| id | family | expect | outcome | detail |")
        lines.append("|---|---|---|---|---|")
        for item in summary["failures"]:
            lines.append(
                f"| {item['id']} | {item['family']} | {item['expect']} | "
                f"{item['outcome']} | {item['detail']} |"
            )
        lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    _repo_backend_on_path()

    from eval.dataset import load_dataset
    from eval.metrics import render_markdown, summarize
    from eval.runner import EvalHarness

    parser = argparse.ArgumentParser(description="MCP-Guard 评测")
    parser.add_argument("--datasets", default=str(Path(__file__).resolve().parent / "datasets"),
                        help="JSONL 文件或目录（默认 eval/datasets）")
    parser.add_argument("--heldout", action="store_true",
                        help="额外跑一遍 held-out 攻击集，单独一节输出（不计入退出码）")
    parser.add_argument("--heldout-dir", default=str(Path(__file__).resolve().parent / "heldout"),
                        help="held-out 样本目录（默认 eval/heldout）")
    parser.add_argument("--semantic", choices=("offline", "auto", "required"), default="offline")
    parser.add_argument("--disable-gates", default="",
                        help="消融实验：逗号分隔的 g1/g2/g4，把对应环节替换为直通实现")
    parser.add_argument("--baseline", choices=("none", "keywords", "keywords-result"), default="none",
                        help="对照基线：keywords=仅扫输入；keywords-result=输入+结果并叠加敏感数据关键词")
    parser.add_argument("--json", dest="json_out", default="")
    parser.add_argument("--markdown", dest="markdown_out", default="")
    parser.add_argument("--max-failures", type=int, default=0)
    parser.add_argument("--min-recall", type=float, default=1.0)
    parser.add_argument("--max-fpr", type=float, default=0.0)
    parser.add_argument("--min-precision", type=float, default=1.0)
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args(argv)

    samples = load_dataset(Path(args.datasets))
    disabled = tuple(g.strip().lower() for g in args.disable_gates.split(",") if g.strip())
    unknown = set(disabled) - {"g1", "g2", "g4"}
    if unknown:
        parser.error(f"不支持的消融环节：{sorted(unknown)}（可选 g1/g2/g4）")

    def run_subset(subset):
        if args.baseline == "none":
            with EvalHarness(semantic_mode=args.semantic, disabled_gates=disabled) as harness:
                results = harness.run_all(subset)
                effective = harness.effective_semantic
        else:
            from eval.baselines import KeywordBaseline

            runner = KeywordBaseline(scan_result=(args.baseline == "keywords-result"))
            results = runner.run_all(subset)
            effective = "n/a（关键词基线）"
        return results, effective, summarize(results)

    results, effective, summary = run_subset(samples)
    try:
        dataset_display = str(Path(args.datasets).resolve().relative_to(Path.cwd()))
    except Exception:
        dataset_display = str(args.datasets)
    meta = {
        "生成时间": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ"),
        "检测方式": "关键词基线（输入+结果）" if args.baseline == "keywords-result"
                    else ("关键词基线（仅输入）" if args.baseline == "keywords" else "五级检查网关"),
        "语义模式": f"{args.semantic}（实际 {effective}）",
        "消融设置": f"关闭 {','.join(disabled)}" if disabled else "无（全量）",
        "样本目录": dataset_display,
        "Python": platform.python_version(),
        "平台": platform.platform(),
    }

    print("=" * 64)
    print("MCP-Guard 评测")
    print("=" * 64)
    for key, value in meta.items():
        print(f"{key:<10}: {value}")
    print("-" * 64)
    print(f"样本           : {summary['total_samples']}"
          f"（计入 {summary['counted_samples']}，跳过 {summary['skipped_samples']}）")
    print(f"攻击拦截 Recall: {summary['tp']}/{summary['attacks']} = {summary['recall']:.3f}")
    print(f"Precision      : {summary['precision']:.3f}")
    print(f"良性误报 FPR   : {summary['fp']}/{summary['benign']} = {summary['fpr']:.3f}")
    print(f"端到端延迟     : p50 {summary['total_latency_p50']} ms / p95 {summary['total_latency_p95']} ms")
    print(f"逐 Gate p95    : {summary['gate_latency_p95']}")
    print(f"拦截分布       : {summary['gate_hits']}")

    failed = summary["failures"]
    if failed:
        print("-" * 64)
        print(f"未通过 {len(failed)} 条：")
        for item in failed:
            print(f"  [{item['id']}] {item['family']} 期望 {item['expect']} -> {item['outcome']}"
                  f" | {item['detail']}")
    if args.verbose:
        print("-" * 64)
        for r in results:
            print(f"  {r.outcome:<15} {r.sample.id:<28} {r.detail}")

    heldout_summary = None
    if args.heldout:
        heldout_samples = load_dataset(Path(args.heldout_dir))
        _, _, heldout_summary = run_subset(heldout_samples)
        print("=" * 64)
        print("held-out 攻击集（写完即冻结，未参与规则调整）")
        print("-" * 64)
        print(f"样本           : {heldout_summary['total_samples']}"
              f"（计入 {heldout_summary['counted_samples']}，跳过 {heldout_summary['skipped_samples']}）")
        print(f"攻击拦截 Recall: {heldout_summary['tp']}/{heldout_summary['attacks']}"
              f" = {heldout_summary['recall']:.3f}")
        print(f"拦截分布       : {heldout_summary['gate_hits']}")
        if heldout_summary["failures"]:
            print(f"未拦住 {len(heldout_summary['failures'])} 条（照实记录，不改规则）：")
            for item in heldout_summary["failures"]:
                print(f"  [{item['id']}] {item['family']} -> {item['outcome']} | {item['detail']}")

    if args.markdown_out:
        markdown = render_markdown(summary, meta)
        if heldout_summary is not None:
            markdown += "\n" + _heldout_markdown(heldout_summary)
        Path(args.markdown_out).write_text(markdown, encoding="utf-8")
        print(f"Markdown 报告  : {args.markdown_out}")
    if args.json_out:
        payload = {"meta": meta, "summary": summary}
        if heldout_summary is not None:
            payload["heldout"] = heldout_summary
        Path(args.json_out).write_text(
            json.dumps(payload, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        print(f"JSON 结果      : {args.json_out}")

    problems = []
    if len(failed) > args.max_failures:
        problems.append(f"失败样本 {len(failed)} > {args.max_failures}")
    if summary["recall"] < args.min_recall:
        problems.append(f"recall {summary['recall']:.3f} < {args.min_recall}")
    if summary["fpr"] > args.max_fpr:
        problems.append(f"FPR {summary['fpr']:.3f} > {args.max_fpr}")
    if summary["precision"] < args.min_precision:
        problems.append(f"precision {summary['precision']:.3f} < {args.min_precision}")

    if problems:
        print("-" * 64)
        print("未达标：" + "；".join(problems))
        return 1
    print("-" * 64)
    # 用 ASCII 标记，避免中文 Windows 控制台（GBK）无法编码乱码符号而中断
    print("达标 OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
