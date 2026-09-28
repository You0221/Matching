# Python 静态警告跨版本匹配

## 1. 数据集标签语义

- 每个版本中的 warning instance 独立追踪。
- 对 v1~v5 中的每条 warning，直接向所有后续采样版本继续寻找。
- 第一次在某个后续版本完全匹配不到时，按当前数据集定义标为 `true_positive`，并记录 `disappeared_version`。
- 若一直能匹配到观察窗口末尾，则标为 `false_positive`。
- v6 没有后续观察窗口，因此不输出 TP/FP 标签。
- `fix_status` 与 TP/FP 独立，只解释已经消失的 warning 是 `fixed / non_fix / unknown`。

## 2. Warning 统一表示与 ID

保留 Bandit、CodeQL、Horusec、Pylint、Semgrep 五个 converter。converter 统一输出路径、行范围、列、rule id、CWE 等字段。

- `original_id`：严格保留输入 JSON 的原始 id，不参与修改。
- `unique_id`：仅作为程序内部某个 warning instance 的主键。优先使用 `original_id`；发生重复时只给内部 `unique_id` 添加后缀。
- 跨版本是否为同一 warning 不由 `unique_id` 决定，而由 Exact / Location / Snippet / Hash 匹配决定。

## 3. 两版本 warning identity matching

### 3.1 文件分组

先按文件划分 warning。修改文件的 Hungarian 阶段再按 `rule_id` 划分候选子问题。

### 3.2 未修改文件：Exact

同路径文件内容完全相同时，按以下信息建立一一匹配：

- `rule_id`
- start/end line
- start/end column（工具提供时）

### 3.3 修改文件：Location + Snippet + Hungarian

同路径文件发生修改时：

1. Location matching：通过 `difflib.SequenceMatcher` 建立行区间映射，默认 offset 阈值为 3。
2. Snippet matching：warning 的 start/end line 对应源码片段完全相同才成立。
3. Location 与 Snippet 等权：Location=1，Snippet=1，同时满足=2。
4. 将所有候选放入 Hungarian assignment，进行全局一一匹配；行距离只用于同证据分数下的 tie-break。

## 4. Python 下的文件路径变化处理

仅处理一个确定性较高的情况：

- 旧路径在新版本消失；
- 新版本出现一个新路径；
- 两个文件完整内容完全一致（SHA-1 相同）；
- 且目标候选唯一。

满足时将其视为 pure file move/rename，并对映射后的文件继续执行 Exact 或 Location+Snippet+Hungarian。

后续若找到可靠 Python 重构检测工具再补充。

## 5. Hash fallback

- 只比较相同 `rule_id`；
- warning 上下文按原项目方式 token 化；
- 比较前 N token hash 或剩余 token hash，任一相同即认为 hash matching 成立；
- 对每个尚未匹配的 parent warning，按现有 child warning 顺序寻找**第一个尚未匹配且 hash 成立**的 warning；找到后停止。

## 6. Git diff


```text
source_code/<project>/diffs/
├── v1-v2.diff
├── v1-v3.diff
├── ...
└── v5-v6.diff
```

Fix analysis 使用这些**预生成 Git unified diff**。

流程：

```text
完整 vX-vY.diff
    -> 找到 warning 对应文件的 diff block
    -> 根据 AST repair scope 选择与旧版本行范围重叠的完整 Git hunk
    -> 将这个 diff snippet 直接交给 FixAnalyzer
    -> 同一个 snippet 写入最终 JSON 的 diff 字段
```

## 7. Fix Analysis

Fix 与 TP/FP 独立。当前使用 Python AST 分别定位：

- class
- function / async function
- assignment-like variable/field
- statement

主要判断逻辑：

- 文件被删除 -> `non_fix`；
- 上下文实体在新版本找不到 -> `non_fix`；
- warning 位于声明范围：声明发生修改 -> `fixed`，未修改 -> `non_fix`；
- repair scope 没有代码修改 -> `non_fix`；
- repair scope 只有删除且相关 hunk 没有 addition -> `non_fix`；
- 变量/字段相关 warning：对应标识符发生修改 -> `fixed`，否则 `non_fix`；
- 单行 warning 会继续检查 warning 行到函数末尾；
- 剩余存在非纯删除代码修改的情况 -> `fixed`；
- AST 无法解析或需要 Git diff 但对应 diff 无法获取 -> `unknown`。

最终 `fix_reason` 记录原因，例如：

- `警告对应的声明发生代码修改`
- `估计修复范围内没有代码修改`
- `相关变量/字段 x 发生代码修改`
- `函数/修复范围内存在非纯删除的代码修改`

## 9. 主要文件

| 文件 | 作用 |
|---|---|
| `matcher.py` | 六版本追踪、TP/FP 标签、Fix 调度、结果输出 |
| `matching_algorithm.py` | Exact / Location / Snippet / Hungarian / Hash 两版本匹配 |
| `匹配算法.py` | 兼容旧 import 的包装 |
| `Warning_group.py` | 文件候选分组 |
| `diff_matcher.py` | Location 的行区间映射 |
| `diff_generator.py` | 读取预生成 Git diff、抽取 repair-scope hunk、纯文件移动检测 |
| `fix_analyzer.py` | Python AST fix/non-fix/unknown 分析 |
| `path_utils.py` | 路径、行号、line range 统一处理 |
| `project_config.py` | 工具、项目、commit 顺序 |
| `cwe_mapper.py` | CWE 映射 |
| `tests/test_refactor.py` | 核心回归测试 |

## 10. 输入结构

```text
<base_path>/
├── warning_set/
│   └── <tool>/<project>/*.json
├── source_code/
│   └── <project>/
│       ├── <project-version-1>/...
│       ├── ...
│       ├── <project-version-6>/...
│       └── diffs/
│           ├── v1-v2.diff
│           ├── v1-v3.diff
│           └── ...
└── results/
```

## 11. 运行

```bash
pip install -r requirements.txt
python matcher.py --base-path "D:/your/dataset/root"
```

只跑部分工具/项目：

```bash
python matcher.py --base-path "D:/your/dataset/root" \
  --tools bandit semgrep \
  --projects ansible django
```

## 12. 输出

`results/<tool>/<project>/`：

- 每个可评估版本的 `*_simplified.json`
- `project_all_warnings.json`
- `statistics.json`
- `matching_summary.json`
- `version_manifest.json`

