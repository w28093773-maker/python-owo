@echo off
chcp 65001 >nul
echo ===== DiskScout 打包成 exe =====
where py >nul 2>nul
if errorlevel 1 (
  echo 找不到 Python。請先到 https://www.python.org/downloads/ 安裝,
  echo 安裝時務必勾選 "Add python.exe to PATH",再重新執行這個檔案。
  pause
  exit /b 1
)
py -m venv .venv || goto :fail
call .venv\Scripts\activate.bat
python -m pip install --upgrade pip || goto :fail
pip install -r requirements.txt pyinstaller || goto :fail
pyinstaller --noconfirm --clean --onefile --windowed --name DiskScout ^
  --add-data "diskscout\data;diskscout\data" ^
  --collect-submodules send2trash run_gui.py || goto :fail
echo.
echo 完成!請到 dist 資料夾,雙擊 DiskScout.exe 即可使用。
pause
exit /b 0
:fail
echo 打包失敗,請把上面的錯誤訊息貼給我。
pause
exit /b 1
