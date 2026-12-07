# 质检判定 PoC（Day 1 可运行切片 · 已跑通）

[![selftest](https://github.com/aidless/qc-rules-poc/actions/workflows/selftest.yml/badge.svg)](https://github.com/aidless/qc-rules-poc/actions/workflows/selftest.yml) · 纯标准库，零依赖 · MIT

把自然语言质检条款编译成**可执行判定规则**，并让每条规则先过一遍**注入反证**。
合成数据、单文件、无依赖，`python3` 直接跑。

## 5 条命令

```bash
python3 qc_rules.py --selftest        # 每条规则必须抓到自己的注入反证、且不误伤边界对照
python3 qc_rules.py --check           # 判定 12 条记录，打印朴素 vs 权威的差距
python3 qc_rules.py --report out.md   # 落一份带输入 sha256 的可复算报告
python3 qc_rules.py --html out.html   # 单页 HTML 报告（车间主任不装 Python 也能看）
python3 qc_rules.py --replay P-1009   # 单条回放：这条为什么判「需升级评审」
python3 sql/qc_sql.py                 # 同一套规则用 SQL 再实现一次，与 Python 逐条对账

# 注入坏数据不必改动仓库文件：
python3 qc_rules.py --check --data /tmp/bad.jsonl   # 换记录文件
python3 qc_rules.py --check --spec /tmp/spec.json   # 换规则文件（指纹会跟着换，不盖仓库那份章）
```

退出码：`0` 正常 / `1` 自检失败或数据不自洽 / `2` 输入错误（缺字段、类型不对、id 重复、规则不可解释）。

## 它证明了什么

| | 结果 |
|---|---|
| 朴素判定（检测员签字即合格） | 合格 **11/12 = 91.7%** |
| 权威判定（跑全部 3 条规则） | 合格 **5/12 = 41.7%** |
| 漏判（朴素放行、规则判红） | **7** 条：P-1002/1003/1004/1008/1009/1011/1012 |
| 错杀（朴素判红、规则全过） | **1** 条：P-1010 |

一句话：**「签了字就算合格」这个代理判据，漏掉 7 个真问题、还错杀 1 个合格件。**
这正是「成效可量化」缺的那一环——不是模型不行，是判据没定义。

## 结构

```
qc_rules.py           引擎：声明式解释 field/op/threshold，不 eval 任何字符串
spec/qc_spec.json     规则即数据：每条带 quote（规范原文）+ inject/control（反证与对照）
data/records.jsonl    12 条合成记录
report.md             --report 产物（可复算，带输入指纹）
docs/report.html      --html 产物（单页，无外链依赖，双击可看）
docs/one-pager.pdf    一页方案书 PDF（A4 单页，字体子集已嵌入）
sql/qc_sql.py         同一套规则的第二份实现（SQLite），与 Python 逐条对账，含两条注入反证
docs/one-pager.md     一页方案书（背景/痛点/方案/验证/成效/边界）
notes/                五问报告 + 三张实机截图
```

规则文件可以被质检员直接改：加一条规则 = 在 JSON 里加一段，不用改代码。

## 边界（请优先读这一节）

- **合成数据**，不是任何真实企业规范；没有真实产线、没有真实客户。
- 3 条规则、12 条记录，是**切片不是系统**：没有数据库、没有 Web 界面、没有权限、没有多租户。
- 规则只覆盖「气孔直径 / 焊缝长度 / 返修次数」三个可量化维度；外观缺陷、内部缺陷等需要图像/超声的判定没做。
- 没有和大模型联动——**下一步**才是「自然语言规范 → 规则草案 → 人工确认」，现在是手写规则验证引擎。

## 反证（证明门能失败，不是装饰）

已实测三种破坏方式，均 exit 1 或被拒：

| 破坏方式 | 结果 |
|---|---|
| 把 QC-01 阈值从 2.0 调成 5.0（抓不到注入反证） | `FAIL QC-01 抓不到自己的注入反证` exit 1 |
| 把 QC-03 对照样本 rework_count 改成 5（误伤对照） | `FAIL QC-03 把边界内的对照样本判红了（假阳）` exit 1 |
| 规则集清空 | `DATA_ERROR ... 规则集为空等于什么都不判` exit 2 |
| 记录缺字段 | `DATA_ERROR 记录 P-BAD 缺字段 rework_count，规则 QC-03 无法判定` exit 2 |

输入侧 fail-closed 五条（都是 2026-12-04 五问③ 里找到并修的「静默错判」）：

| 坏输入 | 修复前 | 现在 |
|---|---|---|
| `porosity_mm: "2.6"` | `TypeError` traceback | `DATA_ERROR ... 不是数值（拿到 str='2.6'）` exit 2 |
| `inspector_signed: 1` | 静默判「未签字」，合格率悄悄从 91.7% 变 83.3% | `DATA_ERROR ... 不是布尔（拿到 int=1）` exit 2 |
| 两条记录同 `id` | 分母从 12 变 13 | `DATA_ERROR id P-1001 与第 1 行重复` exit 2 |
| 记录缺 `id` | 报告里 id 写成 `None` | `DATA_ERROR 缺 id 或 id 不是字符串` exit 2 |
| `--report` 父目录不存在 | `FileNotFoundError` traceback | 自动建目录 |

已知限制：`threshold_ref` 用浮点乘算阈值，只在 ratio 恰好二进制精确时无误差（0.5 / 0.25 / 0.75 / 0.95×整数基数实测均精确）。真实需要精度时应在数据层把单位整数化，不要靠换 `Decimal` 修判定层。详见 `notes/five-questions-2026-12-04.md` 第 3 问。
