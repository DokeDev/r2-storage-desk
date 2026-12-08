import base64
from pathlib import Path
import subprocess
import pytest
from test_manager import env
import r2manager.folder_picker as picker


def test_mac_folder_selection_passes_path_as_data(tmp_path,monkeypatch):
    selected=tmp_path/'中文 文件夹';selected.mkdir()
    initial=tmp_path/'quote " $(); folder';initial.mkdir()
    seen=[]
    def run(command,**kwargs):
        seen.append((command,kwargs))
        return subprocess.CompletedProcess(command,0,(str(selected)+'/'+'\n').encode(),b'')
    monkeypatch.setattr(picker.sys,'platform','darwin');monkeypatch.setattr(picker.subprocess,'run',run)
    assert picker.choose_folder(str(initial))==str(selected.resolve())
    command,kwargs=seen[0]
    assert command==['/usr/bin/osascript','-l','JavaScript','-e',picker.MAC_SCRIPT]
    assert kwargs['env']['R2_PICKER_INITIAL']==str(initial.resolve())
    assert str(initial) not in command[-1]
    assert kwargs['timeout']==180 and kwargs['check']


def test_windows_dialog_is_sta_and_preserves_unicode(tmp_path,monkeypatch):
    selected=tmp_path/'备份 空格';selected.mkdir();seen=[]
    def run(command,**kwargs):
        seen.append((command,kwargs))
        return subprocess.CompletedProcess(command,0,str(selected).encode('utf-8'),b'')
    monkeypatch.setattr(picker.sys,'platform','win32');monkeypatch.setattr(picker.subprocess,'run',run)
    assert picker.choose_folder(str(tmp_path))==str(selected.resolve())
    command,kwargs=seen[0]
    assert '-STA' in command and '-NoProfile' in command
    decoded=base64.b64decode(command[-1]).decode('utf-16le')
    assert decoded==picker.WINDOWS_SCRIPT and 'FolderBrowserDialog' in decoded
    assert str(tmp_path) not in decoded


def test_cancel_and_unusable_selection(tmp_path,monkeypatch):
    monkeypatch.setattr(picker.sys,'platform','darwin')
    monkeypatch.setattr(picker.subprocess,'run',lambda *a,**k:subprocess.CompletedProcess(a[0],0,b'\n',b''))
    assert picker.choose_folder(str(tmp_path)) is None
    monkeypatch.setattr(picker.subprocess,'run',lambda *a,**k:subprocess.CompletedProcess(a[0],0,b'/nonexistent-r2-picker-test\n',b''))
    with pytest.raises(picker.HTTPException):picker.choose_folder(str(tmp_path))


def test_picker_api_auth_cancel_lock_and_errors(env,monkeypatch,tmp_path):
    m,c=env
    monkeypatch.setattr(picker,'choose_folder',lambda p:str(tmp_path))
    url='/api/local/folder-picker'
    r=c.post(url,json={'initial_path':''})
    assert r.status_code==200 and r.json()=={'cancelled':False,'path':str(tmp_path)}
    assert c.post(url,headers={'x-csrf-token':'wrong'},json={}).status_code==403
    monkeypatch.setattr(picker,'choose_folder',lambda p:None)
    assert c.post(url,json={}).json()=={'cancelled':True,'path':None}
    picker.PICKER_LOCK.acquire()
    try:assert c.post(url,json={}).status_code==409
    finally:picker.PICKER_LOCK.release()
    def timeout(p):raise subprocess.TimeoutExpired('native-folder-dialog',180)
    monkeypatch.setattr(picker,'choose_folder',timeout)
    assert c.post(url,json={}).status_code==408
    assert not picker.PICKER_LOCK.locked()
    def error(p):raise subprocess.CalledProcessError(1,'native-dialog',stderr='must-not-leak-private-path')
    monkeypatch.setattr(picker,'choose_folder',error)
    r=c.post(url,json={});assert r.status_code==400 and 'must-not-leak' not in r.text
    assert not picker.PICKER_LOCK.locked()
