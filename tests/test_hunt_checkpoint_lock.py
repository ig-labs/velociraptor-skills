"""Colliding CLI writers must leave the last accepted checkpoint intact."""
import asyncio
import subprocess
import sys

import pytest

from vraptor.analyze import coordinator, saved
from vraptor.hunt import live
from vraptor.hunt.checkpoint_lock import HuntPublicationBusy, hunt_lock


def test_cross_process_writer_excludes_update_specialized_and_saved_summary(tmp_path):
    root = tmp_path / "hunts" / "H.example"
    path = root / "analysis" / "hunt-analysis-state.json"
    path.parent.mkdir(parents=True)
    path.write_bytes(b"accepted generation")
    code = """from pathlib import Path
import sys
from vraptor.autoruns.publication import hunt_lock
with hunt_lock(Path(sys.argv[1])):
    print("ready", flush=True)
    sys.stdin.readline()
"""
    with subprocess.Popen(
        [sys.executable, "-c", code, str(root)], stdin=subprocess.PIPE,
        stdout=subprocess.PIPE, text=True,
    ) as process:
        try:
            assert process.stdout.readline().strip() == "ready"
            with pytest.raises(HuntPublicationBusy):
                coordinator.analyze_hunt_flows(None, hunt_root=root, update=True)
            with pytest.raises(HuntPublicationBusy):
                live.analyze_live_hunt(None, hunt_root=root)
            with pytest.raises(HuntPublicationBusy):
                asyncio.run(saved.summarize(path, execution=None, limits=None))
            assert path.read_bytes() == b"accepted generation"
            with hunt_lock(root.with_name("H.other")):
                pass
        finally:
            process.stdin.close()
            process.wait(timeout=10)

    with hunt_lock(root):
        assert path.read_bytes() == b"accepted generation"
