# PyInstaller build configuration for the Windows desktop application.
from pathlib import Path
from PyInstaller.utils.hooks import collect_data_files, collect_entry_point
project_root=Path(SPECPATH)
datas=collect_data_files("certifi")+[(str(project_root/"packaging"/"ipverity.png"),"packaging"),(str(project_root/"src"/"ipverity"/"assets"/"cypherx-samii-logo.jpg.b64"),"ipverity/assets")]
keyring_datas, keyring_hiddenimports = collect_entry_point("keyring.backends")
datas += keyring_datas
icon_file=project_root/"packaging"/"ipverity.ico"
version_file=project_root/"packaging"/"version_info.txt"
a=Analysis(["src/ipverity/__main__.py"],pathex=[str(project_root/"src")],binaries=[],datas=datas,hiddenimports=keyring_hiddenimports,hookspath=[],hooksconfig={},runtime_hooks=[],excludes=["tkinter"],noarchive=False)
pyz=PYZ(a.pure)
exe=EXE(pyz,a.scripts,[],exclude_binaries=True,name="IPVerity",icon=str(icon_file),version=str(version_file),debug=False,bootloader_ignore_signals=False,strip=False,upx=True,console=False,disable_windowed_traceback=False)
coll=COLLECT(exe,a.binaries,a.datas,strip=False,upx=True,upx_exclude=[],name="IPVerity")
