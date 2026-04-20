import binaryninja as bn

from . import constant_fold_pass, func_key_pass, ijmp_patch_pass, unflat_pass


WORKFLOW_NAME = "eat_shit.workflow"
_PRE_MLIL_MODULES = (func_key_pass, ijmp_patch_pass, constant_fold_pass)
_PRE_HLIL_MODULES = (unflat_pass,)


def register_workflow() -> None:
    if bn.Workflow(WORKFLOW_NAME).registered:
        return

    wf = bn.Workflow("core.function.baseAnalysis").clone(WORKFLOW_NAME)
    for module in _PRE_MLIL_MODULES + _PRE_HLIL_MODULES:
        wf.register_activity(
            bn.Activity(
                configuration=module.activity_configuration(),
                action=module.activity_action(),
            )
        )
    wf.insert("core.function.generateMediumLevelIL", [module.ACTIVITY_NAME for module in _PRE_MLIL_MODULES])
    wf.insert("core.function.generateHighLevelIL", [module.ACTIVITY_NAME for module in _PRE_HLIL_MODULES])
    wf.register()
