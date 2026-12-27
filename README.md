# QR Reader RS

**繁體中文** | [English](README.en.md)

[![License: GPL-3.0-or-later](https://img.shields.io/badge/license-GPL--3.0--or--later-blue.svg)](LICENSE) ![Platform: Windows](https://img.shields.io/badge/platform-Windows%2010%20%7C%2011-0078D4) ![Rust](https://img.shields.io/badge/Rust-MSVC-orange)

以 Rust 撰寫的 Windows 離線 QR Code 辨識程式。視窗中間是**真正透明、可點穿的掃描框**，把 QR Code 移到框內就會自動辨識，結果顯示在下方。仿冒網址、同形字等手法會以紅框標示並說明原因。

<table>
  <tr>
    <td><img src="docs/preview-scan.png" width="360" alt="辨識到仿冒網址"></td>
    <td><img src="docs/preview-help.png" width="360" alt="說明與元件清單（SBOM）"></td>
  </tr>
  <tr>
    <td align="center">偵測到仿冒網址（深色主題）</td>
    <td align="center">說明與 SBOM 面板（淺色主題）</td>
  </tr>
</table>

> 以上為由程式的繪製程式碼輸出的**設計預覽圖**，視窗後方為示意畫面。本程式刻意排除於螢幕擷取之外，避免解碼出的密鑰被錄下，因此無法實際截圖（見[安全設計](#安全設計)）。

## 下載

到 [Releases](https://github.com/ppundsh/QR-Reader-RS/releases) 下載免安裝的單一執行檔。

檔名為 `qr-reader-rs-<版本>-windows-x64-portable.exe`，另附：

- `SHA256SUMS.txt`：所有資產的 SHA-256
- `SHA256SUMS.txt.sig`：CI 的 minisign 簽章，公鑰為 `assets/updater.pub`
- `SHA256SUMS.txt.asc`：維護者的 YubiKey（OpenPGP）簽章，金鑰指紋為 `285277E73AC252D94DEC0E56411F3603EC032043`
- `qr-reader-rs-<版本>-source.zip`：對應的原始碼（GPL-3.0），內含 `LICENSE` 與 `THIRD-PARTY-LICENSES.txt`
- `qr-reader-rs-<版本>-sbom.cdx.json`：CycloneDX SBOM

執行檔、原始碼、SBOM 與 `SHA256SUMS.txt` 有 GitHub 建置來源證明（provenance attestation）。將下載的檔案放在同一個資料夾，在該處執行：

```powershell
# 1. SHA256SUMS.txt 由維護者核准
Invoke-WebRequest https://github.com/ppundsh.gpg -OutFile owner.gpg; gpg --import owner.gpg
gpg --verify SHA256SUMS.txt.asc SHA256SUMS.txt
# 2. SHA256SUMS.txt 由 CI 簽章（rsign：cargo install rsign2 --version 0.7.0 --locked）
Invoke-WebRequest https://raw.githubusercontent.com/ppundsh/QR-Reader-RS/main/assets/updater.pub -OutFile updater.pub
rsign verify -p updater.pub -x SHA256SUMS.txt.sig SHA256SUMS.txt
# 3. 執行檔的雜湊與 SHA256SUMS.txt 相同
Get-FileHash .\qr-reader-rs-<版本>-windows-x64-portable.exe -Algorithm SHA256
# 4. 執行檔由本 repo 的 GitHub Actions 建置
gh attestation verify .\qr-reader-rs-<版本>-windows-x64-portable.exe -R ppundsh/QR-Reader-RS
```

v0.1.1 與更早的版本檔名不同，也沒有 minisign 簽章，請依該版本 Release 頁面的步驟驗證。

程式完全離線、沒有自動更新，新版本請到 Releases 查看。

## 功能

| | |
|---|---|
| 透明掃描框 | 以 window region 挖洞，框內真的透明、滑鼠可點穿；背景執行緒約每 160ms 解碼框內畫面（含反色 QR） |
| 模糊視窗 | 擷取視窗**後方**的畫面（本視窗已排除於擷取之外），縮小、模糊並加上底色，只畫在掃描框以外。不使用 DWM Acrylic，因為它不受 window region 限制，會把掃描框也霧化。Windows 10 2004 以前改為純色背景。跟隨系統深淺色。 |
| 複製全部 | 複製圖示或 `Ctrl+C` |
| 只複製密鑰 | 內容含 `secret=` 時出現鑰匙圖示（`Ctrl+Shift+C`），只複製 `secret=` 到 `&` 之間的值；`%XX` 會解碼，`?secret=`／`&secret=` 優先於 `client_secret=` 之類。解碼後含控制字元或空白時不提供 |
| 清除結果 | 垃圾桶圖示或 `Delete`；同時清掉仍留在剪貼簿的複製內容 |
| OCR base64 | 標題列的掃描器圖示或 `Ctrl+R`：對掃描框內的畫面做一次離線文字辨識（Windows 內建 OCR），整段當 base64 解碼（忽略空白與換行）。容易認錯的字元（`0/O/o`、`1/l/I/i`、`5/S/s`、`8/B`、`2/Z/z`、`6/G`、`9/g/q`、`+/t`、`//l/I`）會依替換處數由少到多自動嘗試，最多 4096 種或 1 秒；有多種可讀解讀時用 `›` 或 `Ctrl+N` 切換 |
| 貼上 base64 | 標題列的貼上圖示或 `Ctrl+V`：讀取剪貼簿文字一次並整段解碼（不做字元替換），上限 16 KB |
| 非文字結果 | 解出來不是 UTF-8 文字（或含控制字元）時不顯示內容，只顯示大小與「未經驗證」；磁片圖示或 `Ctrl+S` 以系統的「另存新檔」對話框存檔，不預設檔名或副檔名 |
| 剪貼簿清除 | 30 秒後清除，只在內容仍是本程式放的時候 |
| 密鑰自動清除 | `otpauth://` 或含 `secret=` 的內容顯示 30 秒後自動從畫面與記憶體清除；複製時倒數重新計算並與剪貼簿同步 |
| 說明與 SBOM | `?` 或 `F1`。開啟時掃描框暫時關閉，面板使用整個視窗：使用說明＋本專案授權（GPL-3.0 聲明與全文連結）＋完整元件清單＋第三方授權全文，捲軸可拖曳 |
| 釘選 | 預設最上層，以圖釘圖示或 `Ctrl+T` 切換 |
| 捲動 | 滑鼠滾輪、捲軸，或 `↑`／`↓`（一行）與 `PageUp`／`PageDown`（一頁）；說明開啟時捲動說明，否則捲動結果 |
| 介面語言 | 跟隨 Windows 顯示語言：任何中文地區顯示繁體中文，其他語言顯示英文 |
| 視窗大小 | 最小 220 × 440 DIP；窄視窗時標題列按鈕與文字自動精簡 |

## 安全設計

**仿冒網址偵測**（紅框，可疑字元以紅底底線標示）

- 同形字：西里爾／希臘／亞美尼亞字母、帶重音的拉丁字母（`é` → `e`）、全形字、`ℓ`、`ı` 等，逐字列出 Unicode 編號與「看起來像哪個英文字」
- 同一網域片段混用多種文字
- Punycode `xn--` 解碼後顯示真正字形
- `https://google.com@evil.com` 型的 @ 偽裝（指出實際前往的主機）
- 十進位／十六進位／八進位 IP、反斜線、假分隔符號（`。` `∕`）、% 編碼主機、非標準連接埠、未加密 `http://`
- 危險協定：`javascript:`、`vbscript:`、`data:`、`file:`、UNC `\\server`、`ms-msdt:` 等 `ms-*`、`search-ms:` 等，含 `java\tscript:` 與全形協定名稱
- 一般文字、名片、行事曆、簡訊等內容中夾帶的網址也會檢查；簡訊、郵件、付款等 URI 的參數先還原一次 % 編碼再檢查；網頁網址的路徑或參數中的另一個網址不另外檢查
- 網域後直接接中文等文字（例如 `https://example.com，歡迎`）時，若在任何標點處，或這些文字與英文字母相接處截斷，都得不到另一個可能存在的主機，視為一般文字；點號後接英文單字（例如 `。Welcome`）或現有的中日韓頂級網域（例如 `。公司`）時列為危險。句號（`。`、`｡`）之後，`。公司地址` 與少數常見單字（LINE、Wi-Fi、USB、OK、FAX、Thanks）視為文字，中文句子後的其他英文單字直接接中文（例如 `，歡迎。Email請洽客服`）時列為注意，並顯示該單字；其他點號之後（例如 `.公司地址`、`.cc謝謝`）列為危險，韓文句子後的點號，在後面接諺文或英文單字時比照句號（常見單字除外）
- 沒有路徑的網址後未以空白分隔而直接接含「@」的文字（例如電子郵件地址或社群帳號）時，會因「@」列為危險：瀏覽器會把「@」之前的內容當成帳號

**注入與其他攻擊**

- 從不開啟或執行任何內容，只顯示文字
- 不可見字元、文字方向覆寫（U+202E，Trojan Source）、Unicode 標籤字元（ASCII smuggling，會解出隱藏文字）、不屬於 emoji 的變體選擇符以 `⟦U+XXXX⟧` 顯示，**複製時自動移除**
- 內容像系統指令（`powershell`、`| iex`、`mshta`、`curl | sh` 等）時警告不要貼到終端機（ClickFix 詐騙）
- 剪貼簿內容標記為不進入 Win+V 歷程、雲端剪貼簿與剪貼簿監控程式；清除時比對剪貼簿序號，不會刪到你之後複製的內容
- 清除結果、密鑰到期、關閉程式時，解碼字串先以 0 覆寫再釋放；掃描執行緒只保留上一筆內容的雜湊值
- 例外：Windows OCR 與 QR 解碼元件（`rqrr`）的內部緩衝區無法由本程式覆寫
- `WDA_EXCLUDEFROMCAPTURE`：截圖、錄影、遠端畫面都看不到本視窗
- 純 Rust 解碼器（`rqrr`），包在 `catch_unwind` 中；資料上限 8 KB、顯示上限 8000 字
- base64：嚴格解碼（標準字母表、只接受標準寫法），輸入上限 16 KB；字元替換有次數與時間上限，最多保留 64 個文字候選；解出的文字與 QR 內容一樣經過上面的安全分析
- 剪貼簿只在按下貼上時讀取一次，不監聽；OCR 文字、剪貼簿文字與解碼結果用完即以 0 覆寫
- DLL 劫持防護：程式匯入的 DLL 以連結選項 DependentLoadFlags `0x800` 限定只從 System32 載入；`d2d1.dll`／`dwrite.dll` 明確從 System32 載入；`SetDefaultDllDirectories(System32)`，並移除目前目錄搜尋
- 程序緩解策略：禁止遠端／低完整性映像、優先 System32、停用舊式擴充點（AppInit_DLLs 等）、Heap 損毀即終止
- 編譯：ASLR、高熵 ASLR、DEP、Control Flow Guard（MSVC）、靜態 CRT
- 完全離線：沒有任何網路程式碼或網路相關相依套件

## 編譯

雙擊 **`build.cmd`**，它會執行 `scripts\build-windows.ps1`：

1. 檢查 Rust 與 MSVC Build Tools（預設工具鏈不是 MSVC 時，本次建置改用 `stable-x86_64-pc-windows-msvc`）
2. 沒有 `.cargo\config.toml` 時由 `cargo-config.toml` 建立（Control Flow Guard、靜態 CRT、只從 System32 載入 DLL）；已存在但內容不同時停止並說明做法
3. 由 `cargo tree` 重新產生 SBOM：`sbom.tsv`（嵌入程式、顯示在說明面板）與 `sbom.cdx.json`（CycloneDX 1.5，給弱點掃描工具用）；並由 `cargo metadata` 收集所有編進 exe 的元件（含 Rust 標準函式庫）授權全文，產生 `THIRD-PARTY-LICENSES.txt`（同樣嵌入程式）。沒有變動就不改寫
4. `cargo deny check`（規則在 `deny.toml`）：RustSec 弱點公告、只允許 GPL-3.0 相容的授權白名單、禁止任何網路／TLS 套件、只接受 crates.io 來源。沒裝 cargo-deny 時略過並提示，CI 一定會執行，有問題時也不會建立 Release
5. `cargo test`（含 SBOM 與 `Cargo.lock` 一致性檢查），再 `cargo build --release`
6. 複製到 `dist\qr-reader-rs.exe` 並顯示 SHA-256，完整紀錄寫入 `checks.log`

| 參數 | |
|---|---|
| `-InstallMissing` | 用 winget 自動安裝缺少的 Rust／VS 2022 Build Tools，並安裝 cargo-deny |
| `-Run` | 建置完直接啟動 |
| `-SkipTests` | 略過 `cargo test` |
| `-SkipDeny` | 略過 `cargo deny check`（例如離線時） |

手動編譯：`cargo build --release`（需 MSVC 工具鏈，以及勾選「使用 C++ 的桌面開發」的 Build Tools）。

## 版號與發布

採用[語意化版本](https://semver.org/lang/zh-TW/)。版號以 `Cargo.toml` 為準，`build.rs` 會把它填入 exe 的版本資訊與 manifest（`app.rc`／`app.manifest` 為範本）；`Cargo.lock` 與 `sbom.cdx.json` 中的版號一併更新。

發布流程：

1. 維護者推送以 YubiKey 簽章的公開 commit 與 tag `vX.Y.Z`。
2. [`.github/workflows/release.yml`](.github/workflows/release.yml) 分四個階段執行，完成後建立**草稿** Release，使用者看不到：
   - **build**：確認 tag 由 [`assets/release-approvers.pub`](assets/release-approvers.pub) 的金鑰簽章、版號一致；執行 cargo-deny、測試與建置；確認 SBOM 與授權聲明為最新；檢查執行檔的強化選項。此階段沒有任何金鑰。
   - **sign**：經維護者在 GitHub 核准後，以 minisign 簽署 `SHA256SUMS.txt`。私鑰只在此階段使用，此階段不執行專案程式碼。
   - **attest**：產生建置來源證明。
   - **publish**：以 `assets/updater.pub` 驗證簽章，通過後建立草稿。
3. 維護者在本機驗證草稿的簽章、SHA-256 與建置來源證明，以 YubiKey 簽署 `SHA256SUMS.txt`，再公開發布。

此流程從 v0.2.1 開始使用。

專案的發行設定在 `release.config.psd1`。[`.github/workflows/ci.yml`](.github/workflows/ci.yml)：推送到 `main` 與 PR 時自動建置、測試並執行 clippy。

## 簽章

| 金鑰 | 位置 | 用途 |
|---|---|---|
| OpenPGP（Ed25519） | 維護者的 YubiKey | 公開 commit、`v*` tag、核准發布（`SHA256SUMS.txt.asc`） |
| minisign（Ed25519） | GitHub Environment `release` 的 secret | CI 簽署 `SHA256SUMS.txt`（`SHA256SUMS.txt.sig`） |

公開 `main` 的 commit 與 `v*` tag 必須由 `assets/release-approvers.pub` 的金鑰簽章，由 `.githooks/pre-push` 檢查；日常開發的 commit 不簽章，也不推送。YubiKey 的簽章槽建議設為必須觸碰：`ykman openpgp keys set-touch sig on`。

## 需求

Windows 10 1809 以上；模糊背景與「不被截圖」需 Windows 10 2004 以上（Windows 11 皆可）。OCR 需要已安裝含「光學字元辨識」的語言（優先使用英文，否則使用 Windows 的使用者語言）。

## 專案結構

```
assets/app.ico        應用程式圖示
app.rc                範本：圖示與版本資訊（MinGW 版也在此嵌入 manifest）
app.manifest          範本：Per-Monitor-V2 DPI、asInvoker
.github/workflows/    CI 與發行
sbom.tsv              元件清單（自動產生，嵌入程式）
sbom.cdx.json         CycloneDX SBOM（自動產生）
deny.toml             cargo-deny 規則（弱點、授權、禁用套件、來源）
THIRD-PARTY-LICENSES.txt  第三方授權全文（自動產生，嵌入程式）
licenses/rust-std/    Rust 標準函式庫授權（產生上面那份時使用）
.githooks/            commit 訊息格式、機密掃描、推送規則
assets/release-approvers.pub  可核准發布的 YubiKey 公鑰
assets/updater.pub    minisign 公鑰，用於驗證 SHA256SUMS.txt.sig
release.config.psd1   發行設定（repo、檔名、版號位置）
src/analysis.rs       內容安全分析（平台無關，有單元測試）
src/confusables.rs    同形字對照表
src/punycode.rs       RFC 3492 解碼
src/decode.rs         QR 解碼（rqrr）
src/b64.rs            base64 解碼、OCR 易混淆字元替換、文字判定
src/sbom.rs           SBOM 解析與一致性測試
src/i18n.rs           介面語言（繁體中文／英文）
src/win/mod.rs        視窗、Direct2D 繪製、操作
src/win/status.rs     狀態列與提示的文字
src/win/capture.rs    掃描執行緒（擷取視窗後方畫面：解碼＋模糊背景）
src/win/clipboard.rs  剪貼簿（寫入、30 秒清除、貼上時讀取）
src/win/ocr.rs        離線 OCR（Windows.Media.Ocr）
src/win/save.rs       另存新檔對話框
src/win/hardening.rs  程序強化
src/win/sys.rs        從 System32 載入 DLL
src/win/testing.rs    僅供測試：不顯示視窗的測試環境
src/win/render_tests.rs  僅供測試：輸出 README 預覽圖與各狀態的檢查圖片
scripts/              build-windows.ps1 建置；release-manifest.ps1 發行資產與雜湊；verify-exe.ps1 執行檔強化檢查，test-verify-exe.ps1 為其測試；run-checks.ps1 全套檢查
.dev-standards.json   dev-standards 專案設定
docs/                 README 預覽圖；docs/releases/ 為發行紀錄
```

## 授權

**GNU General Public License v3.0 or later（`GPL-3.0-or-later`）**，見 [LICENSE](LICENSE)。本程式不提供任何擔保。

第三方元件清單見 [`sbom.tsv`](sbom.tsv)／[`sbom.cdx.json`](sbom.cdx.json)，其授權全文見 [`THIRD-PARTY-LICENSES.txt`](THIRD-PARTY-LICENSES.txt)（皆為 MIT／Apache-2.0／Zlib／ISC／Unicode-3.0 等與 GPLv3 相容的授權）；兩者也都內嵌在程式的說明面板。
