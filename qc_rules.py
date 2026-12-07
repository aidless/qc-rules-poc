#!/usr/bin/env python3
"""质检规范 → 可执行判定规则（Day 1 可运行切片）。

一句话：把自然语言质检条款编译成**可执行规则**，并让每条规则自己先过一遍
**注入反证**（喂一条必然违规的样本，规则必须报红；喂一条边界内样本，规则必须不报红）。
规则不 eval 任何字符串，只解释 field/op/threshold，所以规则文件可以被质检员直接改。

用法：
  python3 qc_rules.py --check          # 判定全部记录，打印朴素 vs 权威的差距
  python3 qc_rules.py --selftest       # 每条规则必须抓到自己的注入反证，且不误伤对照
  python3 qc_rules.py --report out.md  # 落一份可复算报告（带输入 sha256）

退出码：0 正常；1 自检失败/数据不自洽；2 输入错误（缺字段、规则无法解释）。
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import io
import json
import subprocess
import sys
import html as _html
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SPEC = ROOT / "spec" / "qc_spec.json"
DATA = ROOT / "data" / "records.jsonl"

OPS = {
    ">": lambda a, b: a > b,
    ">=": lambda a, b: a >= b,
    "<": lambda a, b: a < b,
    "<=": lambda a, b: a <= b,
    "==": lambda a, b: a == b,
    "!=": lambda a, b: a != b,
}

NAIVE_FIELD = "inspector_signed"


class DataError(Exception):
    """输入不满足契约：缺字段、规则不可解释。fail-closed，不静默跳过。"""


def sha256_text(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()[:16]


def validate_spec(spec: dict, source: str = "spec") -> dict:
    """规则集的契约检查。空规则集、缺原文、不可解释的 op 一律拒——空规则集等于全绿。"""
    if not spec.get("rules"):
        raise DataError(f"{source} 里没有 rules，规则集为空等于什么都不判")
    for rule in spec["rules"]:
        rid = rule.get("id") or "<无 id>"
        if "quote" not in rule or not rule["quote"].strip():
            raise DataError(f"规则 {rid} 缺 quote（规范原文），无法回溯到底依据哪一条")
        if rule.get("op") not in OPS:
            raise DataError(f"规则 {rid} 的 op={rule.get('op')!r} 不在支持范围 {sorted(OPS)}")
        if "field" not in rule:
            raise DataError(f"规则 {rid} 缺 field")
        if "threshold" not in rule and "threshold_ref" not in rule:
            raise DataError(f"规则 {rid} 既没有 threshold 也没有 threshold_ref")
    return spec


def load_spec(path: Path = SPEC) -> dict:
    return validate_spec(json.loads(path.read_text(encoding="utf-8")), str(path))


def load_records(path: Path = DATA) -> list[dict]:
    records = []
    seen: dict[str, int] = {}
    for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError as exc:
            raise DataError(f"{path}:{lineno} 不是合法 JSON：{exc}") from exc
        rid = rec.get("id")
        # Q3③④：id 缺失时报告会写成 "None"，重复 id 会静默算两次——两者都会让数字骗人。
        if not isinstance(rid, str) or not rid:
            raise DataError(f"{path}:{lineno} 缺 id 或 id 不是字符串（拿到 {rid!r}）")
        if rid in seen:
            raise DataError(f"{path}:{lineno} id {rid} 与第 {seen[rid]} 行重复")
        seen[rid] = lineno
        records.append(rec)
    if not records:
        raise DataError(f"{path} 没有任何记录")
    return records


VERDICT_PREC = {"不合格": 0, "需重新检测": 1, "需升级评审": 2}


def compile_rules(spec: dict) -> list[tuple]:
    """把规则编译成元组。判定热路径只碰元组和 operator 函数，不再碰 dict 与 lambda。

    返回 (id, field, op_fn, threshold, ref_field, ratio, verdict, quote, prec)。
    threshold_ref 的乘法留到运行时（它依赖每条记录），但 ratio 与 ref_field 已取出。
    """
    compiled = []
    for rule in spec["rules"]:
        ref = rule.get("threshold_ref")
        compiled.append(
            (
                rule["id"],
                rule["field"],
                OPS[rule["op"]],
                None if ref else float(rule["threshold"]),
                ref["field"] if ref else None,
                ref["ratio"] if ref else None,
                rule["verdict"],
                rule["quote"],
                VERDICT_PREC.get(rule["verdict"], 9),
            )
        )
    return compiled


def judge_compiled(record: dict, compiled: list[tuple], strict: bool = True) -> list[tuple]:
    """热路径判定，返回 [(rule_id, verdict, quote, prec)]。缺字段按 strict 决定报错或跳过。"""
    hits = []
    get = record.get
    for rid, field, op, thresh, ref_field, ratio, verdict, quote, prec in compiled:
        value = get(field)
        if value is None:
            if strict:
                raise DataError(
                    f"记录 {record.get('id')} 缺字段 {field}，规则 {rid} 无法判定"
                )
            continue
        # Q3⑥：非数值（字符串 "2.6"、null、布尔）历史上会抛 TypeError traceback，
        # 而不是可归因的 DATA_ERROR。改成 fail-closed：判不了就是输入错。
        if not _is_number(value):
            raise DataError(
                f"记录 {record.get('id')} 的 {field} 不是数值（拿到 {type(value).__name__}={value!r}），规则 {rid} 无法判定"
            )
        if ref_field is None:
            threshold = thresh
        else:
            base = get(ref_field)
            if not _is_number(base):
                raise DataError(
                    f"记录 {record.get('id')} 的阈值基数字段 {ref_field} 不是数值（拿到 {type(base).__name__}={base!r}），规则 {rid} 无法判定"
                )
            threshold = base * ratio
        if op(value, threshold):
            hits.append((rid, verdict, quote, prec))
    return hits


def authoritative_prec(hits: list[tuple]) -> int:
    """取最严重的裁决等级；无命中返回 -1（= 全合格）。不用 sorted，避免每条记录都排序。"""
    worst = -1
    for hit in hits:
        if hit[3] > worst:
            worst = hit[3]
    return worst


# 2026-12-04 五问②：rule_threshold / rule_fires / judge / authoritative_verdict 四个函数
# 是 compile_rules + judge_compiled + authoritative_prec 的对偶实现，已删除。
# 删前删后 --check 输出逐字一致（朴素 11/12、权威 5/12、同样 8 个记录 id），selftest 全绿。


def _is_number(value) -> bool:
    """JSON 的 true/false 在 Python 里是 bool，是 int 的子类——必须显式排除，否则会被当 0/1 参与比较。"""
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def naive_judge(record: dict) -> str:
    """朴素判定：检测员签了字就当合格。这是工厂里真实常见的代理判据。

    Q3②：原先用 `is True`，JSON 里写 `1` 或 `"true"` 会被静默读成「不合格」——
    静默错判比报错更危险，改为 fail-closed。
    """
    signed = record.get(NAIVE_FIELD)
    if not isinstance(signed, bool):
        raise DataError(
            f"记录 {record.get('id')} 的 {NAIVE_FIELD} 不是布尔（拿到 {type(signed).__name__}={signed!r}）"
        )
    return "合格" if signed else "不合格"


def _fingerprint(spec_path: Path, data_path: Path) -> str:
    """指纹必须跟着**实际加载的文件**走。

    Q3 补：原先 run_check 里硬编码 sha256_text(SPEC)，用 --spec /tmp/broken.json
    跑的时候报告上印的仍是仓库那份 spec 的指纹——等于给「这份报告基于哪套规则」
    盖了个假章。现在由调用方把真实路径传进来。
    """
    return f"spec={sha256_text(spec_path)} data={sha256_text(data_path)}"


def run_check(
    spec: dict,
    records: list[dict],
    verbose: bool = True,
    spec_path: Path = SPEC,
    data_path: Path = DATA,
) -> dict:
    compiled = compile_rules(spec)
    prec_to_verdict = {v: k for k, v in VERDICT_PREC.items()}
    rows = []
    for rec in records:
        raw = judge_compiled(rec, compiled)
        prec = authoritative_prec(raw)
        hits = [{"rule": h[0], "verdict": h[1], "quote": h[2]} for h in raw]
        rows.append(
            {
                "id": rec.get("id"),
                "naive": naive_judge(rec),
                "authoritative": "合格" if prec < 0 else prec_to_verdict.get(prec, "不合格"),
                "hits": hits,
            }
        )

    fp = _fingerprint(spec_path, data_path)
    naive_pass = sum(1 for r in rows if r["naive"] == "合格")
    auth_pass = sum(1 for r in rows if r["authoritative"] == "合格")
    missed = [r for r in rows if r["naive"] == "合格" and r["authoritative"] != "合格"]
    false_alarm = [r for r in rows if r["naive"] != "合格" and r["authoritative"] == "合格"]

    if verbose:
        print(f"规范：{spec.get('domain')}  v{spec.get('spec_version')}")
        print(f"规则 {len(compiled)} 条 / 记录 {len(records)} 条")
        print(f"输入指纹 {fp}\n")
        for r in rows:
            flagged = ",".join(h["rule"] for h in r["hits"]) or "-"
            mark = "  " if r["naive"] == r["authoritative"] else "≠ "
            print(f"{mark}{r['id']}  朴素={r['naive']:<4} 权威={r['authoritative']:<6} 命中规则={flagged}")
        n = len(rows)
        print(f"\n朴素判定合格 {naive_pass}/{n} = {naive_pass / n:.1%}")
        print(f"权威判定合格 {auth_pass}/{n} = {auth_pass / n:.1%}")
        print(f"漏判（朴素放行但规则判红）：{len(missed)} → {[r['id'] for r in missed]}")
        print(f"错杀（朴素判红但规则全过）：{len(false_alarm)} → {[r['id'] for r in false_alarm]}")

    return {
        "rows": rows,
        "naive_pass": naive_pass,
        "auth_pass": auth_pass,
        "missed": missed,
        "false_alarm": false_alarm,
        "total": len(rows),
        "fingerprint": fp,
    }


def run_selftest(spec: dict, records: list[dict]) -> int:
    """门必须能失败：每条规则都要抓到自己的注入反证，且不误伤自己的对照样本。"""
    rules = spec["rules"]
    failures: list[str] = []
    passed = 0

    def ok(msg: str) -> None:
        nonlocal passed
        passed += 1
        print(f"  PASS {msg}")

    compiled = compile_rules(spec)

    try:
        judge_compiled({"id": "X"}, compiled)
    except DataError:
        ok("缺字段的记录被拒（不静默跳过）")
    else:
        failures.append("缺字段记录没有报错")
        print("  FAIL 缺字段记录被静默放过")

    bad = json.loads(json.dumps(spec))
    bad["rules"][0]["op"] = "~~"
    try:
        validate_spec(bad, "selftest")
    except DataError:
        ok("非法 op 被拒")
    else:
        failures.append("非法 op 未被拒")
        print("  FAIL 非法 op 未被拒")

    for rule in rules:
        rid = rule["id"]
        if "inject" not in rule or "control" not in rule:
            failures.append(f"{rid} 没有注入反证/对照")
            print(f"  FAIL {rid} 缺 inject/control，无法证明这条规则测得出东西")
            continue

        one = [c for c in compiled if c[0] == rid]
        if not bool(judge_compiled(rule["inject"], one)):
            failures.append(f"{rid} 抓不到自己的注入反证")
            print(f"  FAIL {rid} 注入反证没被抓到 → 这条规则是装饰")
        else:
            ok(f"{rid} 抓到注入反证")

        if bool(judge_compiled(rule["control"], one)):
            failures.append(f"{rid} 误伤对照样本")
            print(f"  FAIL {rid} 把边界内的对照样本判红了（假阳）")
        else:
            ok(f"{rid} 不误伤边界对照")

    # 判据 A：单条回放必须能取到逐条命中依据（不能只给结论）。
    one = [c for c in compiled if c[0] == "QC-03"]
    hit = next((r for r in records if r.get("id") == "P-1009"), None)
    if hit is None:
        failures.append("回放自检找不到样本 P-1009")
        print("  FAIL 回放自检找不到样本 P-1009")
    elif not judge_compiled(hit, one):
        failures.append("回放自检：P-1009 应命中 QC-03 却没命中")
        print("  FAIL 回放自检：P-1009 应命中 QC-03 却没命中")
    else:
        ok("单条回放能取到逐条命中依据（P-1009 → QC-03）")

    # 判据 C：run_replay 这条代码路径本身要被覆盖。
    # 2026-12-06 实测教训：run_replay 里按 3 元组/9 元组解包都炸过，而判据 A 只查命中集合，
    # 抓不到"打印环节坏了"。真跑一次并把输出抓回来才管用。
    import io
    from contextlib import redirect_stdout

    buf = io.StringIO()
    try:
        with redirect_stdout(buf):
            run_replay(spec, records, "P-1009")
    except Exception as exc:  # noqa: BLE001 —— 任何异常都算失败，包括解包错
        failures.append(f"回放路径抛异常：{type(exc).__name__}: {exc}")
        print(f"  FAIL 回放路径抛异常：{type(exc).__name__}")
    else:
        out = buf.getvalue()
        if "QC-03" in out and "需升级评审" in out:
            ok("回放路径能打印逐条依据（P-1009 → QC-03）")
        else:
            failures.append("回放输出里没有规则 id 或判定")
            print("  FAIL 回放输出里没有规则 id 或判定")

    # 判据 B：指纹必须跟着实际加载的文件走（换 --spec 后报告不能还盖仓库那份章）。
    alt = json.loads(json.dumps(spec))
    alt["spec_version"] = "9.9-evil"
    alt_path = Path(tempfile.gettempdir()) / "qc_alt_spec.json"
    alt_path.write_text(json.dumps(alt, ensure_ascii=False), encoding="utf-8")
    try:
        other = run_check(alt, records, verbose=False, spec_path=alt_path, data_path=DATA)
        fp_head = other["fingerprint"].split(" ")[0]
        if fp_head == f"spec={sha256_text(SPEC)}" and sha256_text(alt_path) != sha256_text(SPEC):
            failures.append("指纹仍是仓库 spec 的指纹（换了 --spec 却没换指纹）")
            print("  FAIL 指纹没跟着 --spec 走（报告会盖假章）")
        else:
            ok("指纹跟着实际加载的文件走")
    except DataError as exc:
        failures.append(f"指纹自检抛了数据错误：{exc}")
        print(f"  FAIL 指纹自检失败：{exc}")

    # 判据 B2：**CLI 路径**也必须带指纹走（2026-12-06 实测漏网）。
    # 当时的 bug：main 里调用 run_check(spec, records) 没传 spec_path/data_path，
    # 于是 --check --spec /tmp/s5.json 打印的仍是仓库 spec 的 707f22c42785b8f4，
    # 而 --report 同参数 ✓ 是对的——两条入口不一致。
    # 注意：这里**必须走 subprocess 跑真 CLI**，不能像判据 B 那样直接调 run_check()，
    # 否则 main() 里参数没传这件事测不出来（2026-12-06 第一次写法就是这样，漏了）。
    proc = subprocess.run(
        [sys.executable, str(Path(__file__).resolve()), "--check", "--spec", str(alt_path)],
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    banner_fp = next(
        (line.split("spec=")[1].split(" ")[0] for line in proc.stdout.splitlines() if "输入指纹" in line),
        "",
    )
    if banner_fp == sha256_text(alt_path) and banner_fp != sha256_text(SPEC):
        ok("CLI 子进程打印的输入指纹跟 --spec 走（不是只有 --report 对）")
    else:
        failures.append(f"CLI 横幅指纹不对：拿到 {banner_fp!r}")
        print(f"  FAIL CLI 横幅仍印仓库 spec 指纹（{banner_fp!r}）")

    real_hits = {h[0] for rec in records for h in judge_compiled(rec, compiled)}
    for rule in rules:
        if rule["id"] not in real_hits:
            print(f"  WARN {rule['id']} 在真实数据上一条都没命中（可能阈值过松，不阻断）")

    try:
        validate_spec({"domain": "空规则集", "spec_version": "0", "rules": []}, "selftest")
    except DataError:
        ok("空规则集被拒（不会因为没规则就全绿）")
    else:
        failures.append("空规则集未被拒")
        print("  FAIL 空规则集被放过")

    baseline = run_check(spec, records, verbose=False)
    if baseline["auth_pass"] == baseline["total"]:
        failures.append("全部记录都判合格，规则可能全部失效")
        print("  FAIL 全部记录判合格 → 规则等于没跑")
    else:
        ok("真实数据上不是全绿（规则确实在判红）")

    if failures:
        print(f"\nselftest: {len(failures)} failed ({passed} passed)")
        for f in failures:
            print(f"  - {f}")
        return 1
    print(f"\nselftest: all passed ({passed} checks)")
    return 0


def run_report(
    spec: dict, records: list[dict], out: Path, spec_path: Path = SPEC, data_path: Path = DATA
) -> int:
    # Q3⑤：父目录不存在时原先抛 FileNotFoundError traceback（不是可归因的 DATA_ERROR）。
    try:
        out.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise DataError(f"报告目录建不出来：{out.parent}（{exc}）") from exc
    result = run_check(spec, records, verbose=False, spec_path=spec_path, data_path=data_path)
    n = result["total"]
    lines = [
        "# 质检判定 PoC · 报告",
        "",
        f"- 规范：{spec.get('domain')}（v{spec.get('spec_version')}）",
        f"- 规则 {len(spec['rules'])} 条 / 记录 {n} 条",
        f"- 输入指纹：`{result['fingerprint']}`",
        "",
        "## 结论",
        "",
        f"- 朴素判定（检测员签字即合格）合格率 **{result['naive_pass']}/{n} = {result['naive_pass'] / n:.1%}**",
        f"- 权威判定（跑全部规则）合格率 **{result['auth_pass']}/{n} = {result['auth_pass'] / n:.1%}**",
        f"- 漏判 **{len(result['missed'])}** 条（朴素放行、规则判红）",
        f"- 错杀 **{len(result['false_alarm'])}** 条（朴素判红、规则全过）",
        "",
        "## 逐条明细",
        "",
        "| 记录 | 朴素 | 权威 | 命中规则 |",
        "|---|---|---|---|",
    ]
    for r in result["rows"]:
        flagged = "、".join(f"{h['rule']}（{h['verdict']}）" for h in r["hits"]) or "—"
        lines.append(f"| {r['id']} | {r['naive']} | {r['authoritative']} | {flagged} |")
    lines += ["", "## 规则出处", ""]
    for rule in spec["rules"]:
        lines.append(f"- **{rule['id']}**：{rule['quote']}")
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"报告已写入 {out}")
    return 0



HTML_TEMPLATE = """<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8">
<title>质检判定报告 · {domain}</title>
<style>
  body{{font-family:"Noto Serif CJK SC","Source Han Serif SC",serif;max-width:920px;margin:36px auto;padding:0 24px;color:#111;line-height:1.65}}
  h1{{font-size:22px;margin:0 0 6px}} .sub{{color:#666;font-size:13px;margin-bottom:22px}}
  .cards{{display:flex;gap:12px;flex-wrap:wrap;margin:18px 0}}
  .card{{flex:1 1 160px;border:1px solid #ddd;border-radius:8px;padding:12px 14px}}
  .card b{{display:block;font-size:26px;margin-top:4px}}
  .bad{{color:#b00020}} .ok{{color:#0b6b2f}}
  table{{border-collapse:collapse;width:100%;font-size:13px;margin:10px 0 22px}}
  th,td{{border-bottom:1px solid #eee;padding:6px 8px;text-align:left}}
  th{{background:#fafafa}}
  code{{background:#f3f3f3;padding:1px 5px;border-radius:3px;font-size:12px}}
</style></head><body>
<h1>质检判定报告</h1>
<div class="sub">{domain}（v{version}） · 规则 {nrules} 条 · 记录 {n} 条 · 输入指纹 <code>{fp}</code></div>
<div class="cards">
  <div class="card">朴素判定合格率（检测员签字即放行）<b class="bad">{naive_pct}</b>{naive_pass}/{n}</div>
  <div class="card">权威判定合格率（跑全部规则）<b>{auth_pct}</b>{auth_pass}/{n}</div>
  <div class="card">漏判（签了字但规则判红）<b class="bad">{missed_n}</b>条</div>
  <div class="card">错杀（签了不合格但规则全过）<b>{false_n}</b>条</div>
</div>
<table><thead><tr><th>记录</th><th>朴素</th><th>权威</th><th>命中规则</th></tr></thead><tbody>
{rows}
</tbody></table>
<h2 style="font-size:16px">规则出处（每条规则可追溯到规范原文）</h2>
<ul style="font-size:13px;line-height:1.9">{quotes}</ul>
<div class="sub">本页由 <code>python3 qc_rules.py --html</code> 生成，数据与规则为合成样本，非任何真实企业规范。</div>
</body></html>
"""


def _esc(s) -> str:
    return _html.escape(str(s), quote=True)


def run_html(spec: dict, records: list[dict], out: Path, spec_path: Path = SPEC, data_path: Path = DATA) -> int:
    """单页 HTML 报告：车间主任不装 Python 也能双击打开看结论。"""
    try:
        out.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise DataError(f"报告目录建不出来：{out.parent}（{exc}）") from exc
    result = run_check(spec, records, verbose=False, spec_path=spec_path, data_path=data_path)
    n = result["total"]
    rows = []
    for r in result["rows"]:
        flagged = "、".join(f"{h['rule']}（{h['verdict']}）" for h in r["hits"]) or "—"
        cls_naive = "" if r["naive"] == r["authoritative"] else ' class="bad"'
        rows.append(
            f"<tr><td>{_esc(r['id'])}</td><td{cls_naive}>{_esc(r['naive'])}</td>"
            f"<td>{_esc(r['authoritative'])}</td><td>{_esc(flagged)}</td></tr>"
        )
    quotes = "".join(f"<li><b>{_esc(r['id'])}</b>：{_esc(r['quote'])}</li>" for r in spec["rules"])
    page = HTML_TEMPLATE.format(
        domain=_esc(spec.get("domain")),
        version=_esc(spec.get("spec_version")),
        nrules=len(spec["rules"]),
        n=n,
        fp=_esc(result["fingerprint"]),
        naive_pass=result["naive_pass"],
        auth_pass=result["auth_pass"],
        naive_pct=f"{result['naive_pass'] / n:.1%}",
        auth_pct=f"{result['auth_pass'] / n:.1%}",
        missed_n=len(result["missed"]),
        false_n=len(result["false_alarm"]),
        rows="\n".join(rows),
        quotes=quotes,
    )
    out.write_text(page, encoding="utf-8")
    print(f"HTML 报告已写入 {out}（{len(page)} 字符）")
    return 0


def run_replay(spec: dict, records: list[dict], target: str) -> int:
    """单条回放：给定记录 id，逐条规则讲清为什么判这个结果。"""
    compiled = compile_rules(spec)
    rec = next((r for r in records if r.get("id") == target), None)
    if rec is None:
        raise DataError(f"回放失败：记录集里没有 id={target}")
    prec_to_verdict = {v: k for k, v in VERDICT_PREC.items()}
    raw = judge_compiled(rec, compiled)
    prec = authoritative_prec(raw)
    print(f"回放 {target}")
    print(f"  朴素判定：{naive_judge(rec)}")
    print(f"  权威判定：{'合格' if prec < 0 else prec_to_verdict.get(prec, '不合格')}")
    if not raw:
        print("  没有规则命中——所有规则都在阈值内。")
    for hit in raw:
        # judge_compiled 的返回形状以函数自己的 docstring 为准：[(rule_id, verdict, quote, prec)]。
        # 2026-12-06 教训：这里先后按 3 元组、9 元组解包都炸了——猜返回形状不如去读函数。
        rid, verdict, quote, _prec = hit
        print(f"  · {rid} → {verdict}｜依据：{quote}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="质检规范 → 可执行判定规则")
    ap.add_argument("--check", action="store_true", help="判定全部记录")
    ap.add_argument("--selftest", action="store_true", help="规则自检（注入反证）")
    ap.add_argument("--report", metavar="OUT.md", help="写出可复算报告")
    # Q5：--data/--spec 原先没有 CLI 开关，注入坏数据只能改仓库里的文件再改回来，
    # 失败路径无法从 shell 里验证。加两个开关（默认值不变），坏数据可以直接指向 /tmp。
    ap.add_argument("--html", metavar="OUT.html", help="写出单页 HTML 报告（双击即可看）")
    ap.add_argument("--replay", metavar="ID", help="单条回放：讲清这条记录为什么判这个结果")
    ap.add_argument("--data", metavar="JSONL", help=f"记录文件（默认 {DATA.name}）")
    ap.add_argument("--spec", metavar="JSON", help=f"规则文件（默认 {SPEC.name}）")
    args = ap.parse_args()
    if not (args.check or args.selftest or args.report or args.html or args.replay):
        ap.error("需要 --check / --selftest / --report / --html / --replay 之一")
    try:
        spec_path = Path(args.spec) if args.spec else SPEC
        data_path = Path(args.data) if args.data else DATA
        spec = load_spec(spec_path)
        records = load_records(data_path)
        if args.selftest:
            return run_selftest(spec, records)
        if args.report:
            return run_report(spec, records, Path(args.report), spec_path, data_path)
        if args.html:
            return run_html(spec, records, Path(args.html), spec_path, data_path)
        if args.replay:
            return run_replay(spec, records, args.replay)
        run_check(spec, records, spec_path=spec_path, data_path=data_path)
        return 0
    except DataError as exc:
        print(f"DATA_ERROR {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
