@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"
where py >nul 2>nul
if not errorlevel 1 (
    py -3 launch.py %*
    goto done
)
where python >nul 2>nul
if not errorlevel 1 (
    python launch.py %*
    goto done
)
if exist ".venv\Scripts\python.exe" (
    ".venv\Scripts\python.exe" launch.py %*
    goto done
)
echo 未找到 Python。请先安装 Python 3.11 或更高版本，并勾选 Add Python to PATH。
echo https://www.python.org/downloads/
pause
exit /b 1
:done
if errorlevel 1 (
    echo.
    echo 启动失败，请查看上方错误信息。
    pause
    exit /b 1
)
endlocal
