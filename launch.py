"""Cross-platform local launcher; only the standard library is needed initially."""
import argparse
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import venv
import webbrowser

ROOT = Path(__file__).resolve().parent


def python_path(root=ROOT):
    return root / '.venv' / ('Scripts/python.exe' if os.name == 'nt' else 'bin/python')


def installed(python):
    try:
        return subprocess.run([str(python), '-c', 'import fastapi, uvicorn, boto3, cryptography'],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0
    except OSError:
        return False


def status(port):
    """Recognize this app without using proxies for loopback requests."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(f'http://127.0.0.1:{port}/openapi.json', timeout=1) as r:
            if json.load(r).get('info', {}).get('title') == 'R2 文件管家':
                return 'ready'
    except (OSError, ValueError, urllib.error.URLError):
        pass
    with socket.socket() as sock:
        sock.settimeout(.3)
        return 'occupied' if sock.connect_ex(('127.0.0.1', port)) == 0 else 'free'


def prepare():
    python = python_path()
    if not python.exists():
        print('Creating local Python environment... / 正在创建 Python 环境', flush=True)
        # A copied venv from another OS must not be reused.
        if (ROOT / '.venv').exists():
            raise RuntimeError('已有 .venv 与当前系统不兼容。请将其重命名后重试，不要复制其他系统的虚拟环境。')
        venv.EnvBuilder(with_pip=True).create(ROOT / '.venv')
    if not installed(python):
        print('Installing dependencies (first run requires Internet)... / 首次安装依赖需要联网', flush=True)
        env = os.environ.copy()
        if sys.platform == 'darwin' and Path('/etc/ssl/cert.pem').is_file():
            env.setdefault('PIP_CERT', '/etc/ssl/cert.pem')
        subprocess.run([str(python), '-m', 'pip', 'install', '-r', str(ROOT / 'requirements.txt')],
                       cwd=ROOT, env=env, check=True)
        if not installed(python):
            raise RuntimeError('依赖检查失败，请查看上方安装信息。')
    return python


def main():
    parser = argparse.ArgumentParser(description='R2 文件管家一键启动')
    parser.add_argument('--no-browser', action='store_true', help='不自动打开浏览器')
    args = parser.parse_args()
    if sys.version_info < (3, 11):
        raise RuntimeError('请安装 Python 3.11 或更高版本。')
    os.chdir(ROOT)
    port = int(os.environ.get('R2_PORT', '8765'))
    if not 1 <= port <= 65535:
        raise RuntimeError('R2_PORT 必须介于 1 和 65535。')
    url = f'http://127.0.0.1:{port}/'
    current = status(port)
    if current == 'ready':
        print('工具已经运行：' + url, flush=True)
        if not args.no_browser:
            webbrowser.open(url)
        return
    if current == 'occupied':
        raise RuntimeError(f'端口 {port} 被其他程序占用，请关闭占用程序，或设置 R2_PORT 后重试。')
    python = prepare()
    print('本地地址：' + url + '\n关闭本窗口或按 Ctrl+C 停止服务。', flush=True)
    process = subprocess.Popen([str(python), '-m', 'uvicorn', 'r2manager.app:app',
                                '--host', '127.0.0.1', '--port', str(port)], cwd=ROOT)
    def open_when_ready():
        deadline = time.monotonic() + 60
        while process.poll() is None and time.monotonic() < deadline:
            if status(port) == 'ready':
                if not args.no_browser and not webbrowser.open(url):
                    print('无法自动打开浏览器，请手动访问：' + url, flush=True)
                return
            time.sleep(.3)
        if process.poll() is None:
            print('启动耗时较长，请查看服务日志并手动访问：' + url, flush=True)
    threading.Thread(target=open_when_ready, daemon=True).start()
    try:
        result = process.wait()
        if result:
            raise RuntimeError('服务启动失败，请查看上方日志。')
    except KeyboardInterrupt:
        pass
    finally:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=8)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


if __name__ == '__main__':
    try:
        main()
    except (Exception, KeyboardInterrupt) as exc:
        print('\n启动失败：' + str(exc), file=sys.stderr)
        sys.exit(1)
