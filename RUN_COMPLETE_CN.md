# 实验运行说明

## 1. 环境与输入

安装 Python 3.10+、Git、JDK 21 及支持 Python 的 RefactoringMiner（3.1+），在项目代码目录执行：

```bash
python -m pip install -r requirements.txt
```

`--base-path` 指向包含源码快照和静态分析报告的数据根目录。以 Bandit 项目为例：

```text
dataset/
├── source_code/
│   └── bandit/
│       ├── bandit-1.7.6/
│       ├── bandit-1.7.8/
│       ├── ...
│       └── diffs/
│           ├── v1-v2.diff
│           └── ...
└── warning_set/
    └── bandit/
        └── bandit/
            ├── bandit_bandit-1.7.6.json
            ├── bandit_bandit-1.7.8.json
            └── ...
```

报告路径为 `warning_set/<tool>/<project>/<tool>_<project>-<version>.json`，源码快照与项目级 Git diff 位于 `source_code/<project>/`。版本顺序及 commit ID 见 `project_config.py`。Direct 使用全部可用版本对的 diff；Lifecycle 使用相邻可用观测版本对的 diff。CWE 映射表由代码目录下的五个 Excel 文件提供。

## 2. 运行实验

以下命令中的 `dataset` 和 RefactoringMiner 路径替换为实际位置。Windows 使用 `bin/RefactoringMiner.bat`，Linux/macOS 使用 `bin/RefactoringMiner`。

### Lifecycle：相邻版本生命周期链

```bash
python matcher.py --base-path dataset --strict --preflight-only --output-dir results_preflight_lifecycle
python matcher.py --base-path dataset --strict --refactoring-miner /path/to/RefactoringMiner/bin/RefactoringMiner --refactoring-timeout 1200 --output-dir results_lifecycle_v4
```

### Direct：固定起点直接匹配

```bash
python matcher_direct.py --base-path dataset --strict --preflight-only --output-dir results_preflight_direct
python matcher_direct.py --base-path dataset --strict --refactoring-miner /path/to/RefactoringMiner/bin/RefactoringMiner --refactoring-timeout 1200 --output-dir results_direct
```

默认运行全部十个项目与五种工具。常用可选参数：

| 参数 | 用途 |
| --- | --- |
| `--projects bandit flask` | 指定项目 |
| `--tools bandit pylint` | 指定静态分析工具 |
| `--java <path>` | 指定 Java 可执行文件 |
| `--refactoring-cache-dir <path>` | 指定重构映射缓存目录 |
| `--refactoring-timeout 1200` | 单个重构检测版本对的超时秒数 |
| `--strict` | 启用完整输入检查与严格重构检测 |

消融实验可通过 `--no-refactoring` 禁用重构感知匹配：

```bash
python matcher.py --base-path dataset --strict --no-refactoring --output-dir results_lifecycle_no_refactoring
```

## 3. 结果与数据集生成

每次运行在 `--output-dir` 指定的目录生成 `all_warnings.json`、`run_report.json` 以及按工具和项目划分的警告记录与统计信息。相同项目版本对的重构结果由五种工具共享。

完整实验结果可合并为仅包含警告对象的 JSON 数组：

```bash
python merge_results.py --mode lifecycle --root results_lifecycle_v4 --output all_warnings_lifecycle_v4.json
python merge_results.py --mode direct --root results_direct --output all_warnings_direct.json
```

`merge_results.py` 支持全项目统一运行目录和按项目划分的运行目录。它读取完整实验报告与警告汇总，并输出统一的公开数据格式：Lifecycle 为 20 字段，Direct 为 19 字段。

## 4. 测试

```bash
python -m unittest discover -s tests -v
```
