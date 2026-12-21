"""Stage native synthetic publications for the offline P0 scorer.

Set P2_SYNTHETIC_MATRIX_DIR to a fresh directory under .local to retain
the seven case publications from test_p2_matrix*.py. For each arm,
concatenate <arm>/*/case.jsonl into <arm>/labels.jsonl and pass the two
manifests to utils/tier-eval.py with --compare and --synthetic.
"""

import json
import os
from pathlib import Path
from shutil import copyfile


def record_case(tmp_path, *, capability, arm, result, labels, source_rows, case_id=None, hunt_id=None,
                sidecars=None):
    case_id = case_id or capability
    destination = Path(os.environ.get("P2_SYNTHETIC_MATRIX_DIR", tmp_path / ".local" / "matrix")).resolve()
    if ".local" not in destination.parts or arm not in ("baseline", "candidate"):
        raise ValueError("Synthetic evaluation captures require a .local directory and a known arm")
    arm_root = destination / arm
    folder = arm_root / case_id
    folder.mkdir(parents=True, exist_ok=True)
    if isinstance(result, dict):
        result_path = folder / "publication.json"
        result_path.write_text(json.dumps(result, ensure_ascii=False), encoding="utf-8")
    else:
        result_path = folder / Path(result).name
        copyfile(result, result_path)
    for relative, source in (sidecars or {}).items():
        path = folder / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        copyfile(source, path)
    scope = folder / "scope.json"
    scope.write_text(json.dumps(source_rows, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
    case = {
        "capability": capability, "case_id": case_id, "result": str(result_path.relative_to(arm_root)),
        "scope": str(scope.relative_to(arm_root)), "findings": labels,
    }
    if hunt_id:
        case["hunt_id"] = hunt_id
    # One manifest fragment per test keeps captures independent under parallel pytest.
    (folder / "case.jsonl").write_text(json.dumps(case) + "\n", encoding="utf-8")
