import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from helpers.common.ui import Helper
from helpers.macos.checks import collect, COMMANDS

if __name__ == '__main__':
    if sys.platform != 'darwin':
        raise SystemExit('Run this helper on macOS.')
    Helper('macos', collect, COMMANDS).run()
