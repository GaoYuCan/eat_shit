# 工程结构

正式实现放在 `eat_shit/` 包里，根目录只保留两个入口：

- `main.py`：脚本模式入口。
- `__init__.py`：Binary Ninja 插件入口。

## 模块分工

- `eat_shit/analysis/slice.py`
  负责通用反向切片，处理 use-def、phi 回溯、块侧标记、环检测。
- `eat_shit/analysis/simulator.py`
  负责表达式求值、分支模拟，以及常量折叠阶段的静态求值。
- `eat_shit/analysis/ijmp_solver.py`
  基于切片和模拟求解间接跳转的两个目标地址。
- `eat_shit/analysis/stack_init.py`
  收集入口块初始化的栈局部变量。
- `eat_shit/analysis/unflat.py`
  负责分发器识别、case 出口求解和 unflat patch 规划。
- `eat_shit/workflow/func_key_pass.py`
  把入口块内从首参指针读取 key 的表达式改成常量。
- `eat_shit/workflow/ijmp_patch_pass.py`
  把已求解的间接跳转改成 `if goto`。
- `eat_shit/workflow/constant_fold_pass.py`
  把能求成 section pointer 的表达式折叠成 `CONST_PTR`。
- `eat_shit/workflow/unflat_pass.py`
  读取状态槽配置，恢复 case 之间的直接 CFG。
- `eat_shit/workflow/registry.py`
  注册 workflow 和 pass。

## 数据流

脚本模式或插件命令先做前端分析：

1. 收集入口块栈局部变量。
2. 求解间接跳转目标并写入 metadata。
3. 触发重分析。

workflow 分两段执行：

1. `func_key_pass`
2. `ijmp_patch_pass`
3. `constant_fold_pass`
4. 生成 MLIL / HLIL
5. `unflat_pass`

这样 LLIL、MLIL、HLIL 都会直接反映 patch 结果。

## Metadata

- `eat_shit.ijmpTargets`
  保存 `jump_addr -> {cmp_addr, t0, t1}`。
- `eat_shit.stackInit`
  保存 `fn_start -> {(offset, size): value}` 的序列化结果。
- `eat_shit.unflatState`
  保存 `fn_start -> {offset, size}`，只描述当前函数的状态槽配置。
- `eat_shit.functionKey`
  保存 `fn_start -> key_value`，供 `func_key_pass` 把 `*rcx` 读改成常量。
