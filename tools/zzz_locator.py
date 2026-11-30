#!/usr/bin/env python3
"""Single-DLL static locator. Run with --help; never loads target native code."""
import argparse
import sys
from pathlib import Path


def main(argv=None):
    parser = argparse.ArgumentParser(description='仅输入新 DLL，离线定位 IL2CPP 入口并生成供人工复制的 Rust 替换块。')
    sub = parser.add_subparsers(dest='command', required=True)
    command = sub.add_parser('analyze', help='分析一个 x64 GameAssembly.dll；不需要旧 DLL、源码或 dump')
    command.add_argument('--dll', required=True, type=Path, help='待分析 DLL（只读，不执行）')
    command.add_argument('--out', type=Path, default=Path('target/locator-report'), help='报告输出目录')
    args = parser.parse_args(argv)
    input_path = args.dll.resolve()
    for name in ('report.json', 'report.html', 'ffi.replace.rs', 'proto-names.replace.rs'):
        if (args.out / name).resolve() == input_path:
            parser.error('输出文件与输入 DLL 路径重合；请选择其他 --out 目录')
    try:
        from zzz_locator.engine import analyze
        from zzz_locator.report import write_report
        from pefile import PEFormatError
    except ImportError as exc:
        parser.exit(2, f'缺少依赖：{exc}；请运行 python -m pip install -r tools/requirements-locator.txt\n')
    try:
        report = analyze(args.dll)
        files = write_report(report, args.out)
    except (OSError, ValueError, PEFormatError) as exc:
        parser.exit(2, f'分析失败：{exc}\n')
    functions = report['functions']
    code = sum(bool(e.get('replacement_source')) for e in functions)
    layout = sum(bool(e.get('replacement_source')) for e in report['layout'])
    print(f'DLL SHA256: {report["input"]["sha256"]}')
    print(f'耗时 {report["analysis"]["seconds"]:.3f}s；入口替换块 {code}/{len(functions)}；布局替换块 {layout}/{len(report["layout"])}')
    for e in functions:
        candidates = ', '.join(f'0x{c["rva"]:X}' for c in e['candidates']) or '—'
        print(f'{e["symbol"]}: {e["status"]} / {e["compatibility"]} {candidates}')
    print('注意：仅离线候选，须人工复核；未识别项保持 UNRESOLVED，不能将产物整文件覆盖到源码。')
    for path in files:
        print(path)
    return 0


if __name__ == '__main__':
    sys.exit(main())
