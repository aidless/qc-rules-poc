#!/usr/bin/env python3
"""把同一套质检规则用 SQL 重写一遍，并与 Python 引擎逐条对账。

目的：证明「规则可以被独立实现第二次，且两次结果一致」——
SQL 版不看 Python 版的判定结果，只按 spec 里那三条规则的语义写 WHERE 条件，
最后由 `cross_check` 逐条比对两份实现。不一致就 exit 1。

用法：
    python3 sql/qc_sql.py                 # 建库 + 跑查询 + 对账
    python3 sql/qc_sql.py --selftest      # 自检：故意把 SQL 写错，必须对账失败
"""

import argparse
import json
import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import qc_rules  # noqa: E402

# SQL 侧的判定优先级：与 qc_rules.VERDICT_PREC 同序，但**不 import 它**，
# 保证这是第二次独立实现而不是复用同一份常量。
PREC = {"不合格": 0, "需重新检测": 1, "需升级评审": 2}
VERDICT = {0: "不合格", 1: "需重新检测", 2: "需升级评审"}
NO_HIT = -1

SCHEMA = """
CREATE TABLE records (
    id              TEXT PRIMARY KEY,
    part            TEXT NOT NULL,
    porosity_mm     REAL NOT NULL,
    weld_len_mm     REAL NOT NULL,
    weld_spec_len_mm REAL NOT NULL,
    rework_count    INTEGER NOT NULL,
    inspector_signed INTEGER NOT NULL
);
"""

# 三条规则，逐条对应 spec/qc_spec.json 的 quote：
# QC-01 「气孔直径不得超过 2mm」
# QC-02 「焊缝实际长度不得低于图纸标注长度的 95%」
# QC-03 「同一部位返修达到 2 次及以上的，须升级评审」
HITS_SQL = """
CREATE VIEW v_hits AS
SELECT id, 'QC-01' AS rule_id, 0 AS prec FROM records WHERE porosity_mm > 2.0
UNION ALL
SELECT id, 'QC-02' AS rule_id, 0 AS prec FROM records WHERE weld_len_mm < weld_spec_len_mm * 0.95
UNION ALL
SELECT id, 'QC-03' AS rule_id, 2 AS prec FROM records WHERE rework_count >= 2;
"""

VERDICT_SQL = """
CREATE VIEW v_verdict AS
SELECT r.id,
       r.inspector_signed,
       CASE WHEN r.inspector_signed = 1 THEN '合格' ELSE '不合格' END AS naive_verdict,
       COALESCE((SELECT MAX(h.prec) FROM v_hits h WHERE h.id = r.id), -1) AS prec
FROM records r;
"""


def build(records: list[dict], broken: bool = False) -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    conn.executescript(SCHEMA)
    conn.executemany(
        "INSERT INTO records VALUES (?,?,?,?,?,?,?)",
        [
            (
                r["id"], r["part"], r["porosity_mm"], r["weld_len_mm"],
                r["weld_spec_len_mm"], r["rework_count"],
                1 if r["inspector_signed"] is True else 0,
            )
            for r in records
        ],
    )
    hits = HITS_SQL
    if broken:  # 自检用：把 QC-01 的阈值写成 5.0，对账必须失败
        hits = hits.replace("porosity_mm > 2.0", "porosity_mm > 5.0")
    conn.executescript(hits)
    conn.executescript(VERDICT_SQL)
    return conn


def sql_verdicts(conn: sqlite3.Connection) -> dict[str, str]:
    rows = conn.execute("SELECT id, prec FROM v_verdict").fetchall()
    return {i: ("合格" if p == NO_HIT else VERDICT[p]) for i, p in rows}


def py_verdicts(records: list[dict]) -> dict[str, str]:
    """Python 引擎的权威判定（QC-01/02/03 三条规则 + 优先级取最大）。"""
    prec_to_verdict = {p: v for v, p in qc_rules.VERDICT_PREC.items()}
    compiled = qc_rules.compile_rules(qc_rules.load_spec())
    out = {}
    for r in records:
        prec = qc_rules.authoritative_prec(qc_rules.judge_compiled(r, compiled))
        out[r["id"]] = "合格" if prec == NO_HIT else prec_to_verdict[prec]
    return out


def cross_check(conn: sqlite3.Connection, records: list[dict], verbose: bool = True) -> int:
    a, b = sql_verdicts(conn), py_verdicts(records)
    if set(a) != set(b):
        print(f"FAIL 记录集合不一致：SQL {len(a)} 条 / Python {len(b)} 条")
        return 1
    diff = {k: (a[k], b[k]) for k in a if a[k] != b[k]}
    if diff:
        print(f"FAIL SQL 与 Python 判定不一致 {len(diff)} 条")
        for k, (x, y) in list(diff.items())[:5]:
            print(f"  {k}: SQL={x} / Python={y}")
        return 1
    if verbose:
        print(f"cross_check: {len(a)} 条记录，SQL 与 Python 判定逐条一致")
    return 0


def report(conn: sqlite3.Connection) -> None:
    total = conn.execute("SELECT COUNT(*) FROM records").fetchone()[0]
    naive_ok = conn.execute(
        "SELECT COUNT(*) FROM v_verdict WHERE naive_verdict = '合格'"
    ).fetchone()[0]
    auth_ok = conn.execute("SELECT COUNT(*) FROM v_verdict WHERE prec = -1").fetchone()[0]
    print(f"记录 {total} 条")
    print(f"朴素判定合格（只看检测员签字） {naive_ok}/{total} = {naive_ok / total * 100:.1f}%")
    print(f"权威判定合格（跑三条规则）     {auth_ok}/{total} = {auth_ok / total * 100:.1f}%")
    print("\n每条规则命中数：")
    for rid, n in conn.execute(
        "SELECT rule_id, COUNT(*) FROM v_hits GROUP BY rule_id ORDER BY rule_id"
    ):
        print(f"  {rid}: {n}")
    print("\n边界样本（不该判红）：")
    for rid, por, wl, sl in conn.execute(
        "SELECT id, porosity_mm, weld_len_mm, weld_spec_len_mm FROM records "
        "WHERE porosity_mm = 2.0 OR weld_len_mm = weld_spec_len_mm * 0.95 ORDER BY id"
    ):
        print(f"  {rid}: 气孔={por}mm 长度={wl}/{sl}mm")
    print("\n返修次数分布：")
    for rc, n in conn.execute(
        "SELECT rework_count, COUNT(*) FROM records GROUP BY rework_count ORDER BY rework_count"
    ):
        print(f"  返修 {rc} 次: {n} 条")


def run_selftest() -> int:
    records = qc_rules.load_records()
    bad = 0
    # 1) 正常库：必须对账一致
    conn = build(records)
    if cross_check(conn, records) != 0:
        bad += 1
    else:
        print("PASS 正常库 SQL 与 Python 一致")
    # 2) 注入反证：把 QC-01 阈值写成 5.0，对账必须失败
    conn = build(records, broken=True)
    if cross_check(conn, records, verbose=False) == 0:
        print("FAIL 阈值改坏后对账仍然一致（门是装饰）")
        bad += 1
    else:
        print("PASS 阈值改坏后对账失败（门能红）")
    # 3) 反证：删掉一条记录，集合校验必须发现
    conn = build([r for r in records if r["id"] != "P-1010"])
    if cross_check(conn, records, verbose=False) == 0:
        print("FAIL 少一条记录却仍判一致")
        bad += 1
    else:
        print("PASS 少一条记录被集合校验抓住")
    print(f"selftest: {'all passed' if bad == 0 else f'{bad} failed'}")
    return 0 if bad == 0 else 1


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--selftest", action="store_true", help="自检（含两条注入反证）")
    args = ap.parse_args()
    if args.selftest:
        return run_selftest()
    records = qc_rules.load_records()
    conn = build(records)
    report(conn)
    print()
    rc = cross_check(conn, records)
    return rc


if __name__ == "__main__":
    sys.exit(main())
