# 不透明谓词 + 间接跳转混淆的反混淆思路

对 `binaries/server.exe::main` 的 51 条间接跳转做 CFG 恢复 + IL patch，
最终把 HLIL 从「嵌套 6 层混淆 switch」还原为「`while (true) switch (state)` 状态机」。

## 1. 混淆形态

每条间接跳转的模板大致是：

```
; 计算 rdx：不透明谓词 CMP → 在两个常量中选一个
;   cond = (var_2f4 s< K)
;   if cond: rdx = A  else: rdx = B        （A、B 是真常量）
cmp    dword ptr [rsp+0x...], K
cmovs  rdx, <const>                          ← 条件选取
mov    rdx, <const>                          ← 默认值
...
; 查跳转表
mov    r8, [data_140033c28 + rdx*8 + OFF]   ← 一张固定常量表
...
jmp    r8                                    ← 间接跳转
```

也就是说：

- **真分支条件** 是那个 `cmp`（显式 CMP，或 `TEST` + 隔空 flag），结果 0/1；
- **真两个后继** 藏在常量表里，`rdx` 的值只有两个可能，各自从表里查出一个目标地址；
- `data_140033c28` 是 `.data` 段上的混淆常量表，虽然段权限是 RW，但在反混淆路径上等价于 RO，可以直接读字节。

`main` 里有 51 条这种结构，互相嵌套，BN 默认 CFG 里「整个函数只有 1 个 basic block」。

## 2. 总体流水线

```mermaid
flowchart LR
  A[bn.load<br/>workflow=antiobf.patchOpaque] --> B[collect_entry_cookies<br/>entry 块的栈常量初始化]
  B --> C[restore_cfg<br/>逐条 resolve 间接跳转]
  C --> D[store_metadata<br/>antiobf.opaqueJumps = 51 条<br/>jump_addr → cmp_addr/t0/t1<br/>antiobf.entryCookies = fn→cookies]
  D --> E[fn.reanalyze<br/>update_analysis_and_wait]
  E --> F[workflow activity<br/>patchopaque._action]
  F --> G[ssa.replace_expr<br/>jump → if cmp goto T1 else goto T0]
  G --> H[workflow activity<br/>resolveconsts._action]
  H --> I[ssa.replace_expr<br/>K-decrypt 子树 → CONST_PTR]
  I --> J[BN 自动重建<br/>LLIL / MLIL / HLIL]
  J --> K[dump_hlil<br/>create_database]
```

三个模块分工：

- **`main.py`** — 驱动 + 求解器 + workflow 编排。前端：收集入口 cookies + 正向找未
  resolved 的 jump + 反向切片 + CFG 感知正向模拟 → 得到 `(T0, T1, cmp_def)` →
  `set_user_indirect_branches` 把两条后继接上，让 BN 能 lift 出真 LLIL SSA → 累积
  `opaque_jumps` 表 → 连同 `cookies` 一起存进 bv metadata → 触发 workflow。
  workflow 的 clone / register activity / insert 也在 `main.register_workflow()` 里做。
- **`patchopaque.py`** — Workflow activity `extension.patchOpaque`。读
  `antiobf.opaqueJumps`，在 LLIL SSA form 上把每条
  `jump(reg_ssa)` 替换成 `if (cmp_ssa_expr) goto T1 else goto T0`。
- **`resolveconsts.py`** — Workflow activity `extension.resolveConsts`。读
  `antiobf.entryCookies` 作为求值器种子，fold 所有能全链路求值到 section pointer
  的子表达式为 `CONST_PTR`。未出现在 metadata 里的函数直接跳过（即 gate）。

写成 workflow 是为了**后续直接拷到 `~/.binaryninja/plugins/` 即变持久化插件**：
bndb 里有 metadata，load 时两个 activity 自动跑、自动 patch，不用再跑 `main.py`。

## 3. 前端：间接跳转求值（`main.py`）

### 3.1 入口栈常量（cookies）

`main` 的 entry 块里有一串 `mov [rsp+X], imm32/imm64`，是后续反复用的 magic number。
`collect_entry_cookies` 只扫 entry 块、收集静态 `LLIL_STORE_SSA(const_addr, const_val)`，
写进 `cookies : dict[(offset, size), value]`。这份 cookie 表既被当前驱动里的
`SsaEvaluator` 消费（反向切片 + 正向模拟时作为栈 load 的取值来源），也会被持久化到
bv metadata key `antiobf.entryCookies`，供后面的 `resolveconsts` 活动复用。

**策略限制**：只扫 entry 块。反混淆没「全局栈建模」这一说 —— 函数边界都是不稳的。
多值冲突时 fail-loud。后续 `_load` 只认这张表里的地址，命中就返回常量、miss 就 raise。

### 3.2 反向切片 `_slice`

从间接跳转的目标寄存器（比如 `r8#k`）出发，DFS post-order 往上走：

- 遇到 `LLIL_SET_REG_SSA` / `LLIL_SET_FLAG_SSA` def：把 `src` 里的 SSA reg/flag 递归进去；
- 遇到 `LLIL_REG_PHI` / `LLIL_FLAG_PHI`：**`_trace_if_for_phi` 找 phi 所在块每条
  `incoming_edges` 上溯到共同的 `LLIL_IF`**（穿透中间 `LLIL_GOTO`，结构有异常立刻 fail-loud），
  把 `LLIL_IF.condition`（CMP）的依赖递归进切片，并记下每个中间块属于 IF 的 true 还是 false 侧；
- 遇到 CMP-like 操作（`LLIL_CMP_*` / `LLIL_FLAG_COND` / `LLIL_FLAG_GROUP`）：停下，这条 def
  就是「分支源」，其 src 不再下探。

**环**：一个 `inprog` 集合检测 SSA 自回环，命中直接 raise。

**输出**：`list[(sr, defn, reach)]`，`reach ∈ {always, true, false}`，DFS post-order 保留。

> `reach` 怎么标：def 所在 `il_basic_block.start` 如果在 `_trace_if_for_phi` 收集的
> `cond_blocks` 里，就拿对应的 `true` / `false`；否则 `always`。
> DFS post-order 保证 phi.src[0] 子树先于 src[1] 子树 emit —— 这是后面「phi 取最新绑定的 src」
> 正确性的前提，**不需要额外按 instr_index 排序**。

### 3.3 双分支模拟 `_simulate`

切片是**路径无关**的结构化结果，把「cmp=0」和「cmp=1」两个宇宙各正向执行一遍：

```python
def _simulate(insns, final_il, branch):
    env     = {"rsp": STACK_BASE, **cookies}      # SSA-versioned keys
    env_seq = {k: 0 for k in env}                 # 绑定顺序计数器
    seq     = itertools.count(1)

    def bind(k, v):
        env[k] = v
        env_seq[k] = next(seq)

    for sr, defn, reach in insns:
        # CFG 过滤：cmp=0 时只跑 always / false 侧的 def
        if reach == "true"  and branch == 0: continue
        if reach == "false" and branch == 1: continue
        key = ssa_key(sr)

        if defn.operation in (LLIL_REG_PHI, LLIL_FLAG_PHI):
            # phi(a, b) → env 中 key 存在的候选里选 env_seq 最大的那个（最新赋值）
            present = [(env_seq[ssa_key(s)], s) for s in defn.src if ssa_key(s) in env]
            if not present:
                raise AntiObfError("phi 所有 src 都没 bind，slice/reach 有 bug")
            _, chosen = max(present)
            bind(key, env[ssa_key(chosen)])
            continue

        src = defn.src
        if src.operation in BRANCH_SRC:
            # CMP def：直接把当前分支值 bind 进去
            bind(key, branch)
        else:
            bind(key, _ev(src, env))

    return _ev(final_il, env)
```

几个关键点：

- **`env` 的 key 是 `(name, version)`** —— SSA 版号进 key，`rdx#7` 和 `rdx#8` 不互相覆盖。
- **phi 语义**：「两个都存在取最新赋值的，只有一个取那个，零个 fail-loud」—— DFS 顺序保证
  最新赋值那个就是当前 `branch` 实际走过的路径。
- **CMP def**：`bind(key, branch)` 直接把 0 或 1 写进去；后续 `AND/OR/XOR/cmov`
  都用这个 0/1 继续算，最终从跳转表里 load 出真正的 `T0` / `T1`。

### 3.4 `eval_jump_dest` 收尾

```python
cmp_def = 切片里唯一满足 src.operation ∈ BRANCH_SRC 的 def    # 0 条或 ≥2 条 fail-loud
T0 = _simulate(insns, jump.dest, branch=0)
T1 = _simulate(insns, jump.dest, branch=1)
if T0 == T1: fail-loud
return T0, T1, cmp_def
```

`cmp_def` 的 `address` 存进 `antiobf.opaqueJumps`（**不存 SSA `(kind,name,version)`**
——flag `cond:N` 在 reanalyze 后 SSA 版号会漂，address 不漂）。

### 3.5 增量 BFS

`_next_ijmp` 每次调用都重新扫 `fn.llil.ssa_form`，找第一个**没** resolved 过
（address 不在 `resolved` 集合）的 `LLIL_JUMP` / `LLIL_JUMP_TO` basic block 终结符。

每 resolve 一条就立刻 `set_user_indirect_branches(addr, [(arch, T0), (arch, T1)])`
+ `update_analysis_and_wait()`，让 BN 把新的两条后继接进 CFG、lift 更多代码。
这样下一轮 BFS 就能看到新的 jump。循环 51 次后函数从「1 block」长成「107 block」。

## 4. 后端：LLIL SSA Patch（`patchopaque.py`）

### 4.1 Workflow 注册（在 `main.py` 里统一做）

```python
# main.register_workflow()
wf = bn.Workflow("core.function.baseAnalysis").clone(WORKFLOW_NAME)  # "antiobf.patchOpaque"
wf.register_activity(bn.Activity(configuration=patchopaque.activity_configuration(),
                                 action=patchopaque.action))
wf.register_activity(bn.Activity(configuration=resolveconsts.activity_configuration(),
                                 action=resolveconsts.action))
wf.insert("core.function.generateMediumLevelIL",
          [patchopaque.ACTIVITY_NAME, resolveconsts.ACTIVITY_NAME])
wf.register()
```

- `patchopaque.py` / `resolveconsts.py` 里**只**定义 `ACTIVITY_NAME`、
  `activity_configuration()` 与 `action(ctx)`，不做任何注册；
- 注册、插入顺序、workflow 生命周期统一由 `main.register_workflow()` 负责 ——
  后续若要拷到 `~/.binaryninja/plugins/` 做持久化插件，也只需把这一小块复制成
  BN 的 `PluginCommand` / `register_workflow` 入口即可。

插入点选 `core.function.generateMediumLevelIL` **之前**，这样 patch 在 SSA 上做完、
MLIL 才开始生成，所有更高层 IL 自然反映出新的 CFG。

### 4.2 CMP LUT（地址索引）

```python
def _build_cmp_lut(ssa):
    # addr → [LLIL_SET_{FLAG,REG,REG_PARTIAL,REG_SPLIT}_SSA whose src is CMP-like]
```

`antiobf.opaqueJumps` 里存的是 `cmp_addr`，在 workflow 里用地址反查真实 SSA def。
**为什么不存 `(kind,name,version)`**：`fn.reanalyze()` 之后 SSA 版号（特别是合成
`cond:N` flag）会漂移；地址稳。

CMP-like op 集合是整个项目的共享定义 `ssautil.BRANCH_SRC`，`patchopaque.py` 里以
`CMP_OPS` 别名使用，同一批 op 在求解器（`main.py`）和 patcher（`patchopaque.py`）
之间不会出现不一致。

### 4.3 Label 绑定（这步是坑）

`ssa.if_expr(cond, t_label, f_label)` 要两个 `LowLevelILLabel`，每个 label 的 `operand`
必须是目标 IL 指令的 **instruction index**。

- `ssa.add_label_for_address(arch, addr)` + `get_label_for_address`：post-lift 用的话
  `operand` 是个 label 计数器（默认 7），不是 instruction index —— patch 之后 IF 两边都指向
  index 7 的垃圾地址，要么 HLIL 回退到 switch 视图、要么 BN 后续 pass 直接段错误。
- 正确做法：**自己算 instruction index，手动 set `.operand`**：

```python
def _make_label(il_idx: int) -> bn.LowLevelILLabel:
    lbl = bn.LowLevelILLabel()
    lbl.operand = il_idx        # ctypes struct field，直接赋值即可
    return lbl

t1_idx = ssa.get_instruction_start(t1_addr, arch)   # 注意：addr 在前，arch 在后
t0_idx = ssa.get_instruction_start(t0_addr, arch)
```

两个「顺手踩的坑」也记一下：

- `get_instruction_start` 的签名是 `(addr, arch=None)`，不是 `(arch, addr)`；传错会在
  workflow 上下文里抛出莫名其妙的 `'int' object has no attribute 'handle'`。
- `LowLevelILLabel()` 本身要在一个线程一致的上下文里构造，在 workflow activity 里构造没问题。

### 4.4 Patch

```python
cond_expr = ssa.copy_expr(cmp_def.src)                # 克隆 CMP 表达式子树
new_expr  = ssa.if_expr(cond_expr, _make_label(t1_idx), _make_label(t0_idx))
ssa.replace_expr(jmp_ssa.expr_index, new_expr)        # 就地替换
```

原来的 `rdx = phi(...)`、`r8 = [table + rdx*8]`、`jump(r8)` 这些都还在 SSA form 里；
`replace_expr` 只改 terminator 那一条。没有 use 的前置表达式会被 BN 的 DCE 淡化，
有残留也只是 dead store，不影响 HLIL 可读性。

## 5. 效果

```
// main @ 0x140001000  hlil_blocks=76  mlil_blocks=211  llil_blocks=107

while (true)
    switch (var_2f4)
        case 0x9b47b2b2:                                  // 初始 state
            int32_t rdx = var_18 - 0x25b025a1
            if (rax != 0)                                 // WSAStartup 返回
                rdx = var_18 - 0x53b6daa0
            var_2f4 = rdx

        case 0x85ef1f3:
            var_1c8 = WSASocket(2, 1, 6, -0x51ef6acc)
            int32_t rdx_5 = var_18 + 0x556bf0ba
            if (var_1c8 == -1)                            // socket 失败
                rdx_5 = var_18 - 0x62ecdc7c
            var_2f4 = rdx_5

        ... 24 个 case ...

        case 0xb2775880:
            break                                         // 唯一出口

return zx.q(var_24)
```

- Patch 前：51 个间接跳转 + 嵌套 6 层的 `switch (data_140033c28 + rdx*8)`。
- Patch 后：26 个 case 的一级 dispatcher，每个 case 一个简短的 `if (real_cond) rdx = X;
  var_2f4 = rdx` —— 也就是原始状态机被 Tigress / OLLVM 风格的 control-flow flattening
  压平之前的样子。

HLIL 输出在 `binaries/server.exe.main.hlil`，由 `main.py` 末尾的 `dump_hlil` 自动写出。

## 6. 常量解密（`resolveconsts.py`）

### 6.1 混淆形态

CFG 修好后，HLIL 里还剩两种「加密形的常量」：

**Callee 两层 IAT 解密**：

```c
// patch 前
int32_t var_1dc_1 = (*(data_140033c20 - 0x51ef6a9c) - 0x51ef6acc)(0x7f000001, ...)
```

对应 asm：

```
mov  rcx, [data_140033c20]     ; L1 指针：= L2_base + K
mov  edx, 0xdc1facc8           ; MAGIC
sub  edx, [rsp+cookie_off]     ; edx = MAGIC - cookie  → edx = -K (32-bit 补码)
movsxd r9, edx                 ; r9 = sext(edx) = -K (64-bit)
mov  rcx, [rcx + r9]           ; L2 slot：= real_api + K
add  rcx, r9                   ; rcx = real_api + K + (-K) = real_api
call rcx
```

解出 K 之后两层 IAT（L1 → L2 → api）就塌了。

**数据指针偏移**：

```c
// patch 前
sub_140008760(data_140033c80 - 0x51ef6acc, data_140033c38 - 0x51ef67ff)
```

每条 call 里的字符串 / 全局地址都是 `raw_const - K_i`，`K_i` 可以跟 call 一样是函数本地
cookie 算出来的，也可以是另一个常量加密。

**K 不是全局固定**：

- 每个函数有自己的 K，甚至同函数内多个 K（`main` 里同时看到 `-0x51ef6acc`、`-0x51ef67ff`）。
- K 的来源：
  1. 函数自身入口块硬编码 cookie（`mov [rsp+off], 0x2e0f1794` 这种） —— 本阶段支持；
  2. caller 通过参数传 cookie 进来 —— 本阶段 fail-loud 跳过，留给插件让用户手工指定；
  3. 全局运行时状态（某个 `.data` 里的 flag） —— 不是真正的 K，这类函数根本没 K 解密需求。

### 6.2 思路

**不 pattern-match K，pattern-match 形状**。每个 SSA 子表达式丢进一个静态求值器，只要能
全链路折到一个常量、并且这个常量正好落在某个 section 里（`.text` / `.data` / `.rdata`
都算），就把这整个子表达式替换成 `LLIL_CONST_PTR(val)`。

求值器 `ConstEval`：

- **种子**：`rsp#0 = STACK_BASE`（同前端）；入口块里 `STORE_SSA(stack_addr, const)` 的值
  来自 bv metadata `antiobf.entryCookies` —— **直接复用** `main.collect_entry_cookies`
  的产物，activity 自己不再扫一遍。metadata 里没这个函数 → 直接跳过，天然形成 gate：
  只有前端 `restore_cfg` 处理过的函数才会被 fold（本阶段只对 `main` 跑）。
- **递归**：`LLIL_CONST/CONST_PTR` 直接给值；`LLIL_REG_SSA` 追 `get_ssa_reg_definition`，
  命中 `LLIL_SET_REG_SSA` / `LLIL_SET_REG_SSA_PARTIAL`（只接受 4B zero-extend 的 x86-64
  语义）继续追；`LLIL_REG_PHI` 要求所有 incoming 值相等，否则 raise `SkipEval`；
  `LLIL_LOAD_SSA` 从常量地址读 `.text/.data/.rdata`，栈地址查 `cookies`；
  `ADD/SUB/MUL/AND/OR/XOR/LSL/LSR/ASR/SX/ZX/NEG/NOT/LOW_PART` 正常算，结果按 `il.size` 截断。
- **失败路径**：任何不在白名单上的 op、未定义的 SSA reg、找不到的栈槽、phi 值不一致、
  load 地址不在 section —— 统统 raise `SkipEval`，调用者 try/except 吞掉，对应子表达式
  不 fold。**绝不猜**。

### 6.3 Rewrite Pass

```python
def visit(il):
    if il.operation == LLIL_CONST_PTR: return         # 已经是终点
    try: val = ev.eval(il)
    except SkipEval: val = None
    if val is not None and bv.get_sections_at(val & MASK64):
        sites.append((il.expr_index, il.size or 8, val & MASK64))
        return                                        # 整棵子树替换成 const_ptr
    for operand in il.operands:
        if isinstance(operand, bn.LowLevelILInstruction):
            visit(operand)
```

**top-down**：先试 fold 父节点，成功就不下探 —— 这样 `SUB(CONST_PTR(data), CONST(K))`
会被整体替换成单个 `CONST_PTR(data-K)`，而不是先把 `CONST(K)` 当常量留着、再在下一轮
fold 父 SUB。

**一轮不够**：`LOAD(LOAD(L1_ptr) + SX(-K)) + SX(-K)` 要两轮才能剥干净：第一轮把内层
`LOAD(L1) + SX(-K)` fold 成 L2 slot 的 `CONST_PTR`；第二轮外层 `LOAD(L2) + SX(-K)` fold
成真 API `CONST_PTR`。所以 `_action` 里跑到不变点（`MAX_ROUNDS = 8` 做防线）。

### 6.4 Workflow 接入

`main.register_workflow()` 在 `antiobf.patchOpaque` workflow 里把两个 activity
按顺序接进 pipeline：

```python
wf.insert("core.function.generateMediumLevelIL",
          [patchopaque.ACTIVITY_NAME, resolveconsts.ACTIVITY_NAME])
#          "extension.patchOpaque" , "extension.resolveConsts"
```

- `patchOpaque` 先跑 —— 间接跳转换成 `if goto`，CFG 完整；
- `resolveConsts` 后跑 —— 在「完整 CFG 的 SSA」上做 fold，每个函数独立一套
  `cookies` / `reg_cache`，跑到不变点。

两个 activity 都在 MLIL 生成**之前**，所以 HLIL 直接反映 fold 后的样子。

### 6.5 效果

`main` 一次调用里扫 107 个 LLIL SSA block，**362 次 fold、2 轮收敛**：

```c
// 前
(*(data_140033c20 - 0x51ef6a9c) - 0x51ef6acc)(0x7f000001, 0xae109534, ...)
// 后
htonl(0x7f000001)

// 前
sub_140008760(data_140033c80 - 0x51ef6acc, data_140033c38 - 0x51ef67ff)
// 后
sub_140008760(0x14003563c, 0x1400277b0)
```

所有 WinSock API（`WSAStartup` / `socket` / `bind` / `listen` / `accept` / `htonl`
/ `htons` / `closesocket` / `WSACleanup`）都直出符号名，所有 `.data` / `.rdata`
字符串指针都落成真地址。

**残留的 `-0x51ef6acc`**（比如 `sub_14000aba0(0x1400355e0, -0x51ef6acc)` 里第二个参数）
不是 main 内部未解的加密，是 caller→callee 的**参数**：`sub_14000aba0` 是个字符串
解密辅助函数，它需要被显式告知用哪个 K 来 decode 参数 1 指向的 blob。这属于「cookie 来源 = caller 参数」，
本阶段明确跳过，后面做成插件时加一条「手动为 `sub_14000aba0` 指定 cookie」即可。

## 7. 文件布局

| 文件 | 角色 |
|---|---|
| `main.py` | 求解器 / 驱动 / workflow 注册。跑一次就把 bndb、metadata、HLIL dump 全产出 |
| `patchopaque.py` | 间接跳转 patch activity（`extension.patchOpaque`）。消费 `antiobf.opaqueJumps` |
| `resolveconsts.py` | 常量解密 activity（`extension.resolveConsts`）。消费 `antiobf.entryCookies` |
| `ssautil.py` | 共享常量和小工具（`STACK_BASE` / `BINOPS` / `UNOPS_SAMESIZE` / `BRANCH_SRC` / `mask` / `sx` / `is_stack` / `ssa_key` / `load_global`） |
| `binaries/server.exe.bndb` | BN 数据库。带 `antiobf.opaqueJumps` / `antiobf.entryCookies` + user_indirect_branches |
| `binaries/server.exe.main.hlil` | 反混淆后的 `main` HLIL 源文 |

> metadata key 命名风格统一为 `antiobf.<camelCase>`，owner 模块单一定义（`patchopaque.OPAQUE_JUMPS_KEY`
> / `resolveconsts.ENTRY_COOKIES_KEY`），`main.py` 通过 import 使用，不再重复字符串。

## 8. 后续可做

- **状态号折叠**：`var_18 + K` 都是 `0x2e0f1794 + K` 的常数，进一步折叠可以让
  `var_2f4 = <literal>` 直接看出状态转移。现在 `resolveConsts` 只 fold 指向 section
  的 pointer 常量，不 fold 纯 integer —— 扩展一个「数值折叠模式」即可（代价：要面对
  「任何常数都 fold」导致的可读性下降，所以默认 off）。
- **Devirtualize**：把 `case X: body; var_2f4 = Y` 改写成 `X: body; goto Y`，彻底打平。
- **Caller-传 cookie 的扩展**：插件 UI 加一条「把 cookie 值 pin 到函数参数」，
  把 `_compute_reg` 里「undefined SSA reg」这条失败路径改成「先查 user-pinned
  cookie 表，命中就当成 `CONST`」。这样 `sub_14000aba0` 这种 helper 就能跟着被 fold。
- **泛化到整个 binary**：目前 `main.py` 只对 `main` 跑 CFG 恢复，
  但 `resolveConsts` 是**全 binary** 自动跑的（workflow 对每个函数都触发）；
  其它函数只要入口栈 cookie 够齐全，同样会被折。后续把前端 `restore_cfg`
  改成对 `bv.functions` 迭代即可。
