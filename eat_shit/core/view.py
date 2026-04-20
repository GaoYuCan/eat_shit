from pathlib import Path

import binaryninja as bn


def load_view(binary: Path, bndb: Path, workflow: str | None = None) -> bn.BinaryView:
    path = bndb if bndb.exists() else binary
    options = {"analysis.workflows.functionWorkflow": workflow} if workflow else {}
    bv = bn.load(str(path), update_analysis=False, options=options)
    bv.update_analysis_and_wait()
    if path is binary:
        bv.create_database(str(bndb))
    return bv


def dump_hlil(fn: bn.Function, path: Path) -> None:
    hlil = fn.hlil
    if hlil is None or hlil.root is None:
        print(f"[!] {fn.name}: no HLIL root, skip dump")
        return
    header = f"// {fn.name} @ {hex(fn.start)}"
    header += f"  hlil_blocks={len(hlil.basic_blocks)}  mlil_blocks={len(fn.mlil.basic_blocks)}"
    header += f"  llil_blocks={len(fn.basic_blocks)}\n"
    body = str(hlil.root)
    path.write_text(header + body + "\n")
    print(f"[+] HLIL dumped: {path}")
