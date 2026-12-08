"""Native folder dialogs run in a separate process, never in a web worker's GUI thread."""
import base64
import os
import logging
from pathlib import Path
import subprocess
import sys
import threading
from fastapi import HTTPException
from pydantic import BaseModel, Field

PICKER_LOCK = threading.Lock()

MAC_SCRIPT = """
ObjC.import('AppKit');
ObjC.import('Foundation');
function run() {
    var app = $.NSApplication.sharedApplication;
    app.setActivationPolicy($.NSApplicationActivationPolicyAccessory);
    app.activateIgnoringOtherApps(true);
    var panel = $.NSOpenPanel.openPanel;
    panel.canChooseFiles = false;
    panel.canChooseDirectories = true;
    panel.allowsMultipleSelection = false;
    panel.canCreateDirectories = true;
    panel.title = '选择 R2 备份文件夹';
    var initial = $.NSProcessInfo.processInfo.environment.objectForKey('R2_PICKER_INITIAL');
    panel.directoryURL = $.NSURL.fileURLWithPath(initial);
    if (panel.runModal == $.NSModalResponseOK) {
        return ObjC.unwrap(panel.URL.path);
    }
    return '';
}
"""

WINDOWS_SCRIPT = '''
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
Add-Type -AssemblyName System.Windows.Forms
[System.Windows.Forms.Application]::EnableVisualStyles()
$dialog = New-Object System.Windows.Forms.FolderBrowserDialog
$dialog.Description = '选择 R2 备份文件夹'
$dialog.ShowNewFolderButton = $true
$dialog.SelectedPath = $env:R2_PICKER_INITIAL
try {
    if ($dialog.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
        [Console]::Out.Write($dialog.SelectedPath)
    }
} finally {
    $dialog.Dispose()
}
'''


class FolderChoice(BaseModel):
    initial_path: str = Field(default='', max_length=2000)


def choose_folder(initial_path):
    initial = Path(initial_path).expanduser() if initial_path else Path.home()
    if not initial.is_absolute():
        initial = Path.home()
    while not initial.is_dir() and initial != initial.parent:
        initial = initial.parent
    env = os.environ.copy()
    env['R2_PICKER_INITIAL'] = str(initial.resolve())
    if sys.platform == 'darwin':
        command = ['/usr/bin/osascript', '-l', 'JavaScript', '-e', MAC_SCRIPT]
    elif sys.platform == 'win32':
        powershell = str(Path(os.environ.get('SystemRoot', r'C:\Windows')) / 'System32' / 'WindowsPowerShell' / 'v1.0' / 'powershell.exe')
        encoded = base64.b64encode(WINDOWS_SCRIPT.encode('utf-16le')).decode('ascii')
        command = [powershell, '-NoLogo', '-NoProfile', '-STA', '-EncodedCommand', encoded]
    else:
        raise HTTPException(400, '系统文件夹选择目前支持 Windows 和 Mac，请在本机启动工具后使用。')
    result = subprocess.run(command, env=env, capture_output=True, timeout=180, check=True)
    # osascript adds one line terminator; PowerShell writes the exact path.
    value = result.stdout.decode('utf-8').removesuffix('\n').removesuffix('\r') if sys.platform == 'darwin' else result.stdout.decode('utf-8-sig')
    if not value:
        return None
    folder = Path(value)
    if not folder.is_absolute() or not folder.is_dir():
        raise HTTPException(400, '选中的文件夹不可用，请重新选择。')
    return str(folder.resolve())


def install(app):
    @app.post('/api/local/folder-picker')
    def pick_folder(x:FolderChoice):
        if not PICKER_LOCK.acquire(blocking=False):
            raise HTTPException(409, '文件夹选择窗口已打开，请先完成或取消选择。')
        try:
            path = choose_folder(x.initial_path)
            return {'cancelled': path is None, 'path': path}
        except HTTPException:
            raise
        except subprocess.TimeoutExpired:
            raise HTTPException(408, '选择文件夹超时，请再次点击“选择文件夹”。') from None
        except Exception as exc:
            logging.getLogger(__name__).warning('Native folder dialog failed (%s)',type(exc).__name__)
            raise HTTPException(400, '无法打开系统文件夹选择窗口。请在运行工具的电脑上操作，并检查系统是否允许启动该窗口。') from None
        finally:
            PICKER_LOCK.release()
