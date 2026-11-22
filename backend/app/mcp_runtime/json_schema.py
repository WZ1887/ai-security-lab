"""把项目里的简化 schema 投影成标准 JSON Schema。

项目内 `ToolSpec.input_schema` 是 `{字段名: 类型名}` 的简表
（如 `{"order_id": "str"}`），G3 用它做“拒未知字段 + 类型规范化”。
MCP 的 `Tool.inputSchema` 必须是标准 JSON Schema（顶层要有 `type: object`），
所以这里做一次**只读投影**：不改变 G3 的判定依据，只改变 MCP 线上声明。

注意：简表无法表达“必填/可选”，因此投影结果不写 `required`；
漏传字段仍由工具自身处理（与原行为一致）。
"""

from __future__ import annotations

_TYPE_MAP = {
    "str": "string",
    "string": "string",
    "text": "string",
    "int": "integer",
    "integer": "integer",
    "float": "number",
    "number": "number",
    "bool": "boolean",
    "boolean": "boolean",
    "list": "array",
    "array": "array",
    "dict": "object",
    "object": "object",
}


def to_json_schema(simplified: dict | None) -> dict:
    """`{"order_id": "str"}` -> `{"type": "object", "properties": {...}}`。"""
    properties: dict[str, dict] = {}
    for name, type_name in (simplified or {}).items():
        mapped = _TYPE_MAP.get(str(type_name).strip().lower(), "string")
        prop: dict = {"type": mapped}
        if mapped == "array":
            prop["items"] = {}
        if mapped == "object":
            prop["additionalProperties"] = True
        properties[name] = prop

    return {
        "type": "object",
        "properties": properties,
        "additionalProperties": False,
    }
