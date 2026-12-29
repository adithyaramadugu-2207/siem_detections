"""One command for all nine platform directories. No cloud credentials required."""
from pathlib import Path
import subprocess
import sys

root = Path(__file__).resolve().parents[1]
if sys.flags.optimize:
    raise RuntimeError('Checks require Python assertions. Disable optimization.')
commands = [
    ['check_rules.py'],
    ['kill-chain/verify.py'],
    ['attack/build.py', '--check'],
    ['secops/catalog.py'],
    ['secops/test_release.py'],
    ['examples/secops/blocked_logins_then_success/test_cases.py'],
    *[[p.relative_to(root).as_posix()] for p in sorted((root / 'attack').glob('test*.py'))],
    ['translations/test_audit.py'],
    ['translations/headers.py'],
    ['translations/build.py'],
    ['translations/test_translations.py'],
    ['translations/test_native.py'],
    ['translations/test_cre.py'],
]
for cmd in commands:
    subprocess.run([sys.executable, '-B', *cmd], cwd=root, check=True)
print(len(commands), 'checks passed across nine platform directories')
