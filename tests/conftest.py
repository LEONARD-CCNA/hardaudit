import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))

from systems import Tree, hardened, weak  # noqa: E402

from hardaudit import audit  # noqa: E402


@pytest.fixture
def tree(tmp_path):
    return Tree(tmp_path / "root")


@pytest.fixture
def weak_tree(tmp_path):
    return weak(tmp_path / "weak")


@pytest.fixture
def hard_tree(tmp_path):
    return hardened(tmp_path / "hard")


def statuses(system, **kw):
    rep = audit.run(system, **kw)
    return {f.id: f for f in rep.findings}, rep


IS_ROOT = os.geteuid() == 0
