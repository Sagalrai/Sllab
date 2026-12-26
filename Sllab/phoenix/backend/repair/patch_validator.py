"""Local safety checks for model-generated changes; independent tests still decide success."""
import difflib
import re

SQL_BIND_USE = re.compile(
    r"\.(?:get|all|run|iterate)\s*\([^)]*(?:,[^)]*)?\)",
    re.S,
)


def validate(original: str, fixed: str, finding: dict):
    if not fixed.strip() or fixed == original:
        raise ValueError("The suggested fix does not change the affected code")
    if fixed.split("{", 1)[0].strip() != original.split("{", 1)[0].strip():
        raise ValueError("Patch changed the function signature")
    if len(fixed) > max(len(original) * 2, len(original) + 500):
        raise ValueError("Patch changes too much code to be reviewed safely")
    if "[hidden]" in fixed or "REDACTED" in fixed:
        raise ValueError("Patch contains a redacted value and cannot be applied safely")

    changed = [
        (tag, old, new)
        for tag, old, new, _, _ in difflib.SequenceMatcher(
            a=original.splitlines(),
            b=fixed.splitlines(),
            autojunk=False,
        ).get_opcodes()
        if tag != "equal"
    ]
    if not changed:
        raise ValueError("The suggested fix does not change the affected code")

    if finding.get("category") == "SQL Injection":
        if (
            "${" in fixed
            or not re.search(r"[?]", fixed)
            or not SQL_BIND_USE.search(fixed)
        ):
            raise ValueError(
                "The SQL change is not a parameterized query with values passed separately"
            )
        original_sql = re.findall(r"""(?:`[^`]*`|'[^']*'|"[^"]*")""", original, re.S)
        fixed_sql = re.findall(r"""(?:`[^`]*`|'[^']*'|"[^"]*")""", fixed, re.S)
        if original_sql and fixed_sql and all(
            re.sub(r"""[`'"]""", "", before) == re.sub(r"""[`'"]""", "", after)
            for before, after in zip(original_sql, fixed_sql)
        ) and len(original_sql) == len(fixed_sql):
            raise ValueError("Changing SQL quotes alone does not prevent SQL injection")
