# Python 静态分析警告跨版本跟踪

本项目面向 Python 开源软件中的静态分析警告，结合源码差异、重构信息和代码上下文建立跨版本警告对应关系，生成带有 TP/FP 标签及辅助修复信息的数据集。

## 数据集

实验覆盖 10 个开源项目、5 种静态分析工具、60 个源码快照和 299 份警告报告。

- **项目：** Ansible、Bandit、Celery、Django、Flask、NumPy、Pandas、Pydantic、Scikit-learn、Tornado。
- **工具：** Bandit、CodeQL、Horusec、Pylint、Semgrep。

| 数据集 | 跟踪方法 | 字段数 | 版本对数¹ |
| --- | --- | ---: | ---: |
| `all_warnings_lifecycle_v4.json` | 相邻版本生命周期链 | 20 | 249 |
| `all_warnings_direct.json` | 固定起点直接匹配 | 19 | 745 |

¹ 按项目、工具和可用版本计算。Celery 的 Pylint 有五个可用观测版本，其余组合有六个。

## 方法

### 两版本警告匹配

两种跟踪方法共用同一套匹配算法，以规则 ID、源码位置和代码片段为主要匹配依据。

| 匹配策略 | 描述 |
| --- | --- |
| Refactoring-aware | 使用 RefactoringMiner 提供的实体映射，结合位置与代码片段进行重构感知匹配。 |
| Exact | 在未变化的同路径文件中匹配规则与源码位置相同的警告。 |
| Location | 基于 Git Myers diff 的区间映射匹配警告位置。 |
| Snippet | 比较警告对应的精确源码片段。 |
| Hungarian | 对位置与片段候选进行全局一对一分配。 |
| Hash | 使用警告首 token 两侧的 100-token 方向上下文哈希，匹配剩余无歧义候选。 |

复杂重构（如 Extract、Inline、Split、Merge）使用精确片段和唯一候选关系进行补充匹配。

### 跨版本跟踪与标签

**Lifecycle：** 依次匹配相邻可用版本，将成功匹配的警告连接成生命周期链。链条中断时，将链中历史成员统一标为 TP；链条持续至最后一个观测版本时，将具有后续观测的历史成员统一标为 FP。

```text
v1:A → v2:C → v3:D → v4:未匹配     A、C、D = TP
v1:B → v2:E → … → v6:H           最后版本之前的链成员 = FP
```

**Direct：** 对每条警告，以其所在版本为固定匹配起点，依次与后续版本比较。首次无法匹配时标为 TP；持续匹配至最后一个观测版本时标为 FP。

两种方法均不对最后一个观测版本中的警告输出 TP/FP 标签。这里的 TP/FP 是基于匹配结果的启发式标签，而非人工验证的真值。

### 辅助修复分析

结合 Python AST 与 Git diff 分析警告消失时的代码变化，输出 `fixed`、`non_fix` 或 `unknown`。Lifecycle 在链尾中断时执行分析，并将结果关联至整条链。修复分析仅提供 TP 的辅助判断信息，不参与 TP/FP 标注。

## 数据格式

两份数据集均为 JSON 警告对象数组，每个对象表示一个版本中的警告实例。

| 字段 | 含义 |
| --- | --- |
| `id`, `tool`, `project_name`, `version`, `commit_id` | 原始警告标识及来源 |
| `rule_id`, `rule_name`, `message`, `cwe` | 规则与缺陷信息 |
| `path`, `line_number`, `slice` | 源码位置与代码切片 |
| `origin_version`, `disappeared_version` | 首次出现与消失的版本 |
| `label` | `true_positive` 或 `false_positive` |
| `fix_status`, `fix_reason`, `diff` | 辅助修复分析结果 |
| `match_types` | 成功匹配的策略序列 |
| `match_history` | 完整生命周期成员（仅 Lifecycle） |

Lifecycle 的 `match_history` 按版本顺序记录成员，`match_types` 与相邻成员之间的匹配关系一一对应。例如：

```json
{
  "match_history": [
    {"version": "bandit-1.7.6", "warning_id": "A"},
    {"version": "bandit-1.7.8", "warning_id": "C"},
    {"version": "bandit-1.7.9", "warning_id": "D"}
  ],
  "match_types": ["exact", "location_and_snippet"]
}
```

Direct 的 `match_types` 按固定起点与后续版本的成功匹配顺序记录，不包含 `match_history`。

## 快速开始

环境：Python 3.10+、Git、JDK 21 和支持 Python 的 RefactoringMiner（3.1+）。

```bash
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
```

- `matcher.py`：Lifecycle 主方法。
- `matcher_direct.py`：Direct 对照方法。
- `matching_algorithm.py`：两版本警告匹配核心。
- `refactoring_support.py`、`fix_analyzer.py`：重构检测与修复分析。
- `merge_results.py`：合并实验结果为警告数据集。

输入目录、完整实验及数据集生成命令见 [实验运行说明](RUN_COMPLETE_CN.md)。
