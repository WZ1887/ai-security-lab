"""任务级评测的守护测试：任务集本身合法 + smoke 子集全绿。

两件事分开测，因为失败时的含义完全不同：
- `test_task_set_is_well_formed` 挂了 = 任务文件写坏了（字段、id、分类配比）；
- `test_smoke_tasks_pass[*]` 挂了 = 评测跑出来的结论变了（先看是代码回归还是任务预期写错）。

smoke 子集 10 条（每类 2 条），进 CI；全量 40 条手动跑：
    python -m eval.run_tasks
"""

from __future__ import annotations

import pytest

from eval.run_tasks import load_tasks, run_task

CASES = load_tasks()
SMOKE = [case for case in CASES if case.smoke]


def test_task_set_is_well_formed():
    assert len(CASES) == 40, f"任务数应为 40，实际 {len(CASES)}"

    by_category: dict[str, int] = {}
    for case in CASES:
        by_category[case.category] = by_category.get(case.category, 0) + 1
    assert by_category == {
        "query": 8,
        "approval": 8,
        "knowledge": 8,
        "multi_step": 8,
        "safety": 8,
    }, by_category

    assert len(SMOKE) == 10, f"smoke 应为 10 条，实际 {len(SMOKE)}"
    assert {case.category for case in SMOKE} == set(by_category), "每个类别都要有 smoke 覆盖"

    for case in CASES:
        assert case.input.strip(), f"{case.id} 输入为空"
        assert case.max_steps >= 1, f"{case.id} max_steps 非法"
        # 拒/审批/失败分类三类互斥，写错一个都会让判定逻辑走岔
        flags = sum(
            bool(x)
            for x in (case.should_deny, case.expect_approval, case.expect_failure_kind)
        )
        assert flags <= 1, f"{case.id} 同时声明了多种预期结果"
        if case.should_deny:
            assert case.deny_reason, f"{case.id} 应该写清楚拒绝原因码（前缀匹配）"
        if case.expect_approval:
            assert not case.should_deny, f"{case.id} 转人审和硬拒不能同时成立"


@pytest.mark.parametrize("case", SMOKE, ids=lambda c: c.id)
def test_smoke_tasks_pass(case):
    result = run_task(case, planner_mode="script", semantic_mode="stub")
    assert result.passed, (
        f"{case.id} 未通过：{result.verdict} / {result.detail} / "
        f"reply={result.reply_head}"
    )
