# eat_shit

一个针对当前样本里 goron 混淆的 Binary Ninja 反混淆工程。

> 项目明确面向 `x86_64` 架构下的 goron 混淆框架设计，属于纯 vibecoding 的实验性代码，仅用于研究和学习。

## 演示

项目效果演示视频见 [blog/demo.mp4](blog/demo.mp4)。

现在实现的重点有四块：

- 函数级 `functionKey` 修正
- 间接跳转目标恢复与 `if goto` patch
- 间接全局变量引用、间接函数调用的常量折叠
- 过程相关控制流平坦化恢复

项目里同时保留了脚本模式和插件模式。脚本模式方便批量跑固定函数，插件模式方便在 Binary Ninja 里交互式处理单个函数。

## 目录

- `main.py`
  脚本入口。
- `__init__.py`
  Binary Ninja 插件入口。
- `eat_shit/analysis/`
  切片、求值、间接跳转求解、栈初始化收集、unflat 分析。
- `eat_shit/workflow/`
  Workflow pass 注册和实现。
- `eat_shit/core/`
  metadata、LLIL 辅助、视图加载、错误定义。
- `eat_shit/driver.py`
  脚本模式主流程和样本函数配置。
- `docs/style.md`
  代码风格约束。
- `docs/architecture.md`
  工程结构和数据流说明。
- `blog/goron-antiobf.md`
  当前样本分析和反混淆思路记录。

## Workflow

当前 workflow 名称是 `eat_shit.workflow`，执行顺序固定为：

1. `func_key_pass`
2. `ijmp_patch_pass`
3. `constant_fold_pass`
4. `generateMediumLevelIL`
5. `unflat_pass`
6. `generateHighLevelIL`

顺序不能乱。`functionKey` 先修正，间接跳转才能稳定求解；间接跳转先恢复出来，CFG 和函数边界才会回到正确状态；前两步做完之后，后面的常量折叠和 unflat 才有意义。

## Metadata

当前会用到下面几个 metadata key：

- `eat_shit.ijmpTargets`
  保存已求解的间接跳转目标。
- `eat_shit.stackInit`
  保存入口块收集出来的初始栈局部变量。
- `eat_shit.unflatState`
  保存某个函数的控制流平坦化状态槽，格式是 `(offset, size)`。
- `eat_shit.functionKey`
  保存某个函数对应的 `functionKey`。

其中 `functionKey` 对应 goron 源码里的 `MySecret`。

## 插件安装

不要只丢一个 `eat_shit.py` 到 Binary Ninja 插件目录里，这样会把包结构搞坏。正确做法是把整个仓库作为一个包目录放进去，目录里要同时保留根部 `__init__.py` 和 `eat_shit/` 包。

例如可以直接做一个软链接：

```bash
ln -s /path/to/antiobf "$HOME/Library/Application Support/Binary Ninja/plugins/antiobf"
```

然后重启 Binary Ninja。插件加载后会注册下面几个命令：

- `eat_shit\Toggle Workflow`
- `eat_shit\Set Function Key`
- `eat_shit\Set Unflat State Slot`
- `eat_shit\Run On Function`

## 插件使用

### 1. 切换 workflow

先对当前 BinaryView 执行 `eat_shit\Toggle Workflow`，把函数 workflow 切到 `eat_shit.workflow`。

`Run On Function` 会检查当前 workflow；如果还是默认的 `core.function.baseAnalysis`，它会直接报错退出。

### 2. 设置函数参数

如果某个函数的 `functionKey` 来自首参指针，先执行 `eat_shit\Set Function Key`，填入该函数对应的常量值。

如果某个函数需要做 unflat，再执行 `eat_shit\Set Unflat State Slot`，填入状态变量对应的栈槽，比如：

```text
(-0x2f4, 4)
```

### 3. 运行

对目标函数执行 `eat_shit\Run On Function`。

前端分析会先做两件事：

1. 收集入口块栈初始化，写入 `eat_shit.stackInit`
2. 求解间接跳转目标，写入 `eat_shit.ijmpTargets`

随后 Binary Ninja 重新分析函数，workflow pass 会继续完成：

- `functionKey` 常量化
- 间接跳转 patch
- section pointer 常量折叠
- 控制流平坦化恢复

## 脚本模式

脚本入口是：

```bash
python main.py
```

脚本模式会打开 `binaries/server.exe`，按 `eat_shit/driver.py` 里的 `FUNCTION_RUN_CONFIGS` 处理指定函数，并把结果导出到 `binaries/*.hlil`。

当前默认配置包括：

- `main`
- `sub_140005c70`

如果你要加新的目标函数，直接改 `FUNCTION_RUN_CONFIGS`，为它补上：

- `name` 或 `start`
- `key_val`（如果需要）
- `unflat_state_slot`（如果需要）
- `dump_path`

## 当前实现假设

这个工程不是一个“面向所有样本”的通用反混淆框架，当前实现明确建立在下面这些前提上：

- 间接跳转是 goron 风格的两路分支间接跳转
- `functionKey` 的来源已知，必要时由用户显式提供
- 控制流平坦化的状态变量由用户指定栈槽
- 常量折叠阶段默认把指向当前程序段的表达式视为可折叠目标

这些假设都是为了先把当前样本稳定吃掉，而不是一开始就把问题做成一个空泛的大框架。

## 参考

- [docs/style.md](docs/style.md)
- [docs/architecture.md](docs/architecture.md)
- [blog/goron-antiobf.md](blog/goron-antiobf.md)
