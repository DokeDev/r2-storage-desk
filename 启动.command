#!/bin/sh
cd "$(dirname "$0")" || exit 1
if command -v python3 >/dev/null 2>&1; then
    python3 launch.py "$@"
elif [ -x .venv/bin/python ]; then
    .venv/bin/python launch.py "$@"
else
    echo '未找到 Python。请先安装 Python 3.11 或更高版本：https://www.python.org/downloads/'
    printf '按回车键关闭窗口...'
    read -r answer
    exit 1
fi
result=$?
if [ "$result" -ne 0 ]; then
    printf '\n启动失败，按回车键关闭窗口...'
    read -r answer
fi
exit "$result"
