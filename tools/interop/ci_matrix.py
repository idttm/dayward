"""Run the complete matrix against the binaries built by Protocol validation."""
import json
import subprocess
import sys
from pathlib import Path

root = Path(__file__).resolve().parents[2]
build = root / '.build'
build.mkdir(exist_ok=True)
rust_bin = root / 'ports' / 'rust' / 'target' / 'release'
swift_bin = subprocess.check_output(['swift', 'build', '--show-bin-path'], cwd=root, text=True).strip()
commands = {
    'python': [sys.executable, 'tools/interop/python_adapter.py'],
    'typescript': ['node', 'ports/typescript/test/interop-adapter.ts'],
    'go': [str(build / 'go-interop')],
    'kotlin': ['java', '-cp', 'ports/kotlin/build/install/dayward-kotlin/lib/*', 'dayward.interop.MainKt'],
    'swift': [str(Path(swift_bin) / 'DaywardInterop')],
    'rust': [str(rust_bin / 'dayward-interop')],
}
config = build / 'interop-commands.json'
config.write_text(json.dumps(commands))
subprocess.run([sys.executable, 'tools/interop/matrix.py', '--commands', str(config),
                '--output', str(build / 'interop-matrix.json')], cwd=root, check=True)

gates = {
    'python': {'argv': [sys.executable, '-m', 'dayward.conformance', '--vectors', '{vectors}', '--json']},
    'typescript': {'argv': ['node', 'conformance/run.ts'], 'cwd': 'ports/typescript'},
    # -v: without it `go test` hides a passing package's stdout, including its receipt.
    'go': {'argv': ['go', 'test', '-v', '-count=1', '-run=TestConformance', './conformance'], 'cwd': 'ports/go'},
    'kotlin': {'argv': ['java', '-cp', 'ports/kotlin/build/install/dayward-kotlin/lib/*', 'dayward.conformance.MainKt', '{vectors}']},
    'rust': {'argv': [str(rust_bin / 'dayward-conformance'), '{vectors}']},
}
gate_config = build / 'gate-commands.json'
gate_config.write_text(json.dumps(gates))
subprocess.run([sys.executable, 'tools/interop/gate_regressions.py', '--commands', str(gate_config),
                '--output', str(build / 'gate-regressions.json')], cwd=root, check=True)
