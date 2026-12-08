"""Offline verification of an R2 backup. Standard-library Python 3.11+ only."""
import argparse
import hashlib
import json
from pathlib import Path
import sys


def verify(root, allow_demo=False):
    root = Path(root).resolve()
    summary = json.loads((root / 'summary.json').read_text(encoding='utf-8'))
    if summary.get('demo') and not allow_demo:
        raise ValueError('这是模拟备份，仅含占位说明，不是真实对象内容。')
    if summary.get('status') != 'completed' or not summary.get('listing_complete'):
        raise ValueError('备份未完整完成；请在原工具中继续或重试失败项。')
    count = 0
    with (root / 'manifest.jsonl').open(encoding='utf-8') as manifest:
        for line in manifest:
            item = json.loads(line)
            if item.get('status') != 'done' or not item.get('sha256'):
                raise ValueError('存在未完成对象：' + item['key'])
            rel = Path(item['local_path'])
            if rel.is_absolute() or '..' in rel.parts:
                raise ValueError('清单包含非法本地路径')
            path = root / rel
            current = root
            for part in rel.parts:
                current = current / part
                if current.is_symlink() or getattr(current, 'is_junction', lambda:False)():
                    raise ValueError('备份包含符号链接或目录联接')
            if not path.resolve().is_relative_to(root):
                raise ValueError('对象路径超出备份目录')
            size = item.get('metadata', {}).get('demo_placeholder_bytes', item['size']) if item.get('demo') else item['size']
            if path.stat().st_size != size:
                raise ValueError('文件大小不匹配：' + item['key'])
            h = hashlib.sha256()
            with path.open('rb') as f:
                for chunk in iter(lambda:f.read(1024*1024), b''):
                    h.update(chunk)
            if h.hexdigest() != item['sha256']:
                raise ValueError('SHA-256 不匹配：' + item['key'])
            count += 1
    if count != summary.get('total_objects'):
        raise ValueError('清单对象数量不匹配，可能缺失或截断')
    return count


def main():
    parser = argparse.ArgumentParser(description='离线核验 R2 备份内容和清单，不连接云端')
    parser.add_argument('directory', nargs='?', default=str(Path(__file__).resolve().parent))
    parser.add_argument('--allow-demo', action='store_true', help='仅验证模拟占位文件，不将其视为真实备份')
    args = parser.parse_args()
    try:
        count = verify(args.directory, args.allow_demo)
        print(('模拟占位文件' if args.allow_demo else '备份') + f'校验通过：{count} 个对象。')
    except Exception as exc:
        print('校验失败：' + str(exc), file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
