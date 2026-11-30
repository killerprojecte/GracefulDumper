"""Integration checks, deliberately separate from single-image inference.

Requires the developer's repository/build environment. Never imported by the tool.
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


def replace_symbol(source, symbol, replacement):
    escaped = re.escape(symbol)
    match = re.search(r'^import!\(' + escaped + r'\(.*?;[^\n]*', source, re.M)
    if not match:
        match = re.search(r'^pub const ' + escaped + r'\b[^\n]*', source, re.M)
    if match:
        return source[:match.start()] + replacement + source[match.end():]
    match = re.search(r'^pub unsafe fn ' + escaped + r'\b', source, re.M)
    if not match:
        raise ValueError('unknown replacement symbol: ' + symbol)
    start = source.index('{', match.end())
    depth, end = 0, None
    # These generated/current FFI wrappers contain no raw strings. Remove comments
    # and quoted string contents for brace balancing, preserving character offsets.
    body = source[start:]
    masked = re.sub(r'//[^\n]*|/\*[\s\S]*?\*/|"(?:\\.|[^"\\])*"', lambda m: ' ' * len(m[0]), body)
    for offset, char in enumerate(masked):
        depth += (char == '{') - (char == '}')
        if depth == 0:
            end = start + offset + 1
            break
    if end is None:
        raise ValueError('unbalanced function: ' + symbol)
    return source[:match.start()] + replacement + source[end:]


def compile_snippets(repo, report):
    original = {p: (repo / p).read_bytes() for p in ('il2cpp/src/ffi.rs', 'proto-gen/src/lib.rs')}
    with tempfile.TemporaryDirectory(prefix='locator-rust-', dir=repo / 'target') as tmp:
        root = Path(tmp)
        for name in ('Cargo.toml', 'Cargo.lock', 'rust-toolchain.toml'):
            shutil.copy2(repo / name, root / name)
        for name in ('il2cpp', 'launcher', 'proto-gen', 'dumpcs-gen'):
            shutil.copytree(repo / name, root / name)
        applied = []
        for target in original:
            path = root / target
            text = path.read_text(encoding='utf-8')
            for e in report['functions'] + report['layout'] + report['protocol']:
                if e['target_file'] == target and e.get('replacement_source'):
                    if e['status'] != 'unique_candidate' or e['compatibility'] != 'manual_review':
                        raise ValueError('unsafe replacement emitted')
                    if target == 'proto-gen/src/lib.rs':
                        text, count = re.subn(r'^const ' + re.escape(e['symbol']) + r'\b[^\n]*', lambda _: e['replacement_source'], text, flags=re.M)
                        if count != 1:
                            raise ValueError('protocol symbol not found')
                    else:
                        text = replace_symbol(text, e['symbol'], e['replacement_source'])
                    applied.append(e['symbol'])
            path.write_text(text, encoding='utf-8')
        env = dict(os.environ, CARGO_TARGET_DIR=str(repo / 'target' / 'locator-rust-check'))
        run = subprocess.run(['cargo', 'check', '--workspace', '--release', '--offline', '--manifest-path', str(root / 'Cargo.toml')], env=env, text=True, capture_output=True)
        if run.returncode:
            raise RuntimeError(run.stdout + run.stderr)
        print(f'PASS Rust replacement compilation: {len(applied)} blocks in isolated source copy')
    for name, expected in original.items():
        if (repo / name).read_bytes() != expected:
            raise RuntimeError('source file changed: ' + name)
    print('PASS original FFI/protocol sources unchanged')


def isolate(repo, dll, expected_report):
    with tempfile.TemporaryDirectory(prefix='locator-isolation-') as tmp:
        root = Path(tmp)
        shutil.copytree(repo / 'tools' / 'zzz_locator', root / 'zzz_locator', ignore=shutil.ignore_patterns('__pycache__'))
        shutil.copy2(repo / 'tools' / 'zzz_locator.py', root / 'zzz_locator.py')
        runner = r'''
import os,sys,runpy
from pathlib import Path
sys.dont_write_bytecode=True
root=Path(sys.argv[1]).resolve()
dll=Path(sys.argv[2]).resolve()
allowed=(root,Path(sys.base_prefix).resolve())
for p in sys.path:
    if p and ('site-packages' in p): allowed += (Path(p).resolve(),)
def audit(event,args):
    if event in ('subprocess.Popen','os.system'):
        raise PermissionError('subprocesses forbidden during inference')
    if event=='ctypes.dlopen' and args[0] and Path(str(args[0])).resolve()==dll:
        raise PermissionError('executing target DLL forbidden')
    if event!='open' or not args or isinstance(args[0],int): return
    path=Path(args[0]).resolve()
    mode=args[1] if len(args)>1 else 'r'
    if path==dll:
        if mode and any(c in str(mode) for c in 'wax+'):raise PermissionError('DLL is read only')
        return
    if not any(path==a or a in path.parents for a in allowed):
        raise PermissionError('unexpected inference file access: '+str(path))
sys.addaudithook(audit)
sys.path.insert(0,str(root))
sys.argv=[str(root/'zzz_locator.py'),'analyze','--dll',str(dll),'--out',str(root/'output')]
runpy.run_path(str(root/'zzz_locator.py'),run_name='__main__')
'''
        run = subprocess.run([sys.executable, '-I', '-c', runner, str(root), str(dll)], cwd=root, capture_output=True, text=True, encoding='utf-8', errors='replace')
        if run.returncode:
            raise RuntimeError(run.stdout + run.stderr)
        actual = json.loads((root / 'output' / 'report.json').read_text(encoding='utf-8'))
        for key in ('input', 'functions', 'layout', 'protocol'):
            if actual[key] != expected_report[key]:
                raise AssertionError('isolated inference differs: ' + key)
        print('PASS isolated single-DLL analysis: no source/Git/old DLL/dump reads, no target execution; same replacements')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo', type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument('--report', type=Path, required=True)
    parser.add_argument('--isolate', action='store_true')
    parser.add_argument('--compile', action='store_true')
    args = parser.parse_args()
    report = json.loads(args.report.read_text(encoding='utf-8'))
    repo = args.repo.resolve()
    if args.isolate:
        isolate(repo, Path(report['input']['path']), report)
    if args.compile:
        compile_snippets(repo, report)
    if not args.isolate and not args.compile:
        parser.error('select --isolate and/or --compile')


if __name__ == '__main__':
    main()
