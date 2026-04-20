import binaryninja as bn

from . import constant_fold_pass, ijmp_patch_pass


WORKFLOW_NAME = "eat_shit.workflow"
_ACTIVITY_MODULES = (ijmp_patch_pass, constant_fold_pass)


def register_workflow() -> None:
    if bn.Workflow(WORKFLOW_NAME).registered:
        return

    wf = bn.Workflow("core.function.baseAnalysis").clone(WORKFLOW_NAME)
    for module in _ACTIVITY_MODULES:
        wf.register_activity(
            bn.Activity(
                configuration=module.activity_configuration(),
                action=module.activity_action(),
            )
        )
    wf.insert("core.function.generateMediumLevelIL", [module.ACTIVITY_NAME for module in _ACTIVITY_MODULES])
    wf.register()
