# DiskScout 空間清理小幫手

## 取得 exe(二選一,都不用懂程式)

**方法 A:自己電腦上打包(約 3 分鐘)**
1. 安裝 Python 3.10 以上(https://www.python.org/downloads/ ,安裝時勾選 *Add python.exe to PATH*)
2. 解壓縮本資料夾,雙擊 `build_exe.bat`
3. 完成後到 `dist\DiskScout.exe`,雙擊即可使用

**方法 B:GitHub 自動打包(不用裝 Python)**
1. 把整個資料夾上傳到你的 GitHub 儲存庫
2. 進入 Actions → Build DiskScout.exe → Run workflow
3. 跑完後在頁面底部下載 `DiskScout-windows`,裡面就是 exe

## 直接用 Python 執行(不打包)
    pip install -r requirements.txt
    python run_gui.py

## 安全設計
- 預設只讀取檔案資訊;清理一律「移到資源回收筒」
- 🟡/⚪ 項目清理前會再確認一次
- 系統關鍵路徑(Windows、System32、WinSxS、Program Files、pagefile.sys…)寫死保護,規則檔也無法覆蓋
- 重複檔每組至少保留一份,且「建議保留」只是建議

## 自訂規則
規則在 `diskscout/data/default_rules.yaml`,可直接新增。測試:`python -m pytest tests`
