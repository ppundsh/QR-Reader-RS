# GH-1：feat: OCR base64 解碼（螢幕範圍 + 剪貼簿貼上）

- Issue：https://github.com/ppundsh/QR-Reader-RS/issues/1
- 分支：`feature/GH-1-ocr-base64`
- 類型：feature　範圍：Medium
- 建立：2026-12-18

## 方案（PLAN_CONFIRMED 的內容）

- 問題理解：除了即時掃 QR，還要能把畫面上（OCR）或剪貼簿裡的 base64 字串解碼。OCR 容易認錯字元，所以用混淆組替換逐一嘗試。結果是文字就顯示，不是文字就另存檔案。
- 實作方向：
  - 純邏輯放在 `src/b64.rs`：normalize、decode、candidates、classify。
  - Windows 相關：`src/win/clipboard.rs` 新增 `read_text`；新增 `src/win/ocr.rs`（`Windows.Media.Ocr`）與 `src/win/save.rs`（`IFileSaveDialog`）；`src/win/capture.rs` 加入 OCR 請求流程；`src/win/mod.rs` 加入按鈕與候選切換。
- 規格與決定：
  - 混淆組：`0/O/o`、`1/l/I/i`、`5/S/s`、`8/B`、`2/Z/z`、`6/G`、`9/g/q`、`+/t`、`//l/I`。每個字元的候選是所有包含它的混淆組的聯集。
  - 展開順序：替換越少越優先。上限是 4096 種組合或 1 秒，先到先停。結果去除重複。
  - 判定為文字的條件：合法 UTF-8，且沒有控制字元（`\n`、`\r`、`\t` 除外）。
  - 標準字母表；padding 可以省略，有寫的話必須正確。
  - 輸入上限 16 KiB（去掉空白之前的大小）。
  - 多個候選時，用狀態列的「候選 n/m ▸」按鈕切換。
  - 非文字結果：用原始字串解碼後，以 `IFileSaveDialog` 存檔，並標示「未經驗證」。
  - OCR 語言先用 en-US，沒有再用使用者設定的語言。
  - 剪貼簿只在按下貼上時讀取一次，用完就抹除。
- 潛在風險：
  - `hardening::apply()` 的映像載入政策可能影響 WinRT OCR。
  - OCR 語言套件不一定有安裝。
  - 剪貼簿讀取是新的外部輸入。
- 不做的事：
  - URL-safe base64。
  - 自動（持續）OCR。
  - 剪貼簿監聽。
  - 猜測檔案類型或副檔名。

## 開發單元

- [x] 0. `.dev-standards.json` + `scripts/run-checks.ps1`（clippy、test、cargo deny）
- [x] 1. U1 `normalize`／`decode` — 分工：A — 測試：RFC 4648 測試向量、空白、padding 省略／錯誤、非法字元、長度上限
- [x] 2. U2 `candidates` — 分工：A — 測試：聯集、排序、去重、4096 與時間上限、對抗性測試（不 panic、時限內結束）
- [x] 3. U3 `classify` — 分工：A — 測試：文字、多候選、二進位、無效、達上限
- [x] 4. U4 剪貼簿 `read_text` — 分工：A — 測試：Windows 上寫入後讀回、超過上限
- [x] 5. U5 OCR 包裝 — 分工：A — 測試：BGRA 轉換函式；OCR 本身做實機驗證
- [x] 6. U6 OCR 請求流程 — 分工：A — 測試：實機
- [x] 7. U7 UI — 分工：A — 測試：版面函式單元測試 + 實機
- [x] 8. U8 另存新檔 — 分工：A — 測試：實機
- [x] 9. U9 README 中英文
- [x] 全套測試（`scripts/run-checks.ps1`：clippy、72 個測試、cargo deny）
- [x] security-review（無發現）；uiux-review 這個環境沒有對應 skill，未執行
- [x] Code review（獨立子代理），8 項全部修正
- [ ] 實機驗證：OCR 文字、混淆校正、多候選切換、二進位存檔、貼上（base64／非 base64／超大）、沒有語言套件
- [ ] 合併（ds merge）

## 決策紀錄

| 日期 | 決策 | 原因 |
|---|---|---|
| 2026-12-18 | 不加 base64 crate，自行實作 | 避免更新 SBOM、授權聲明、cargo-deny |
| 2026-12-18 | `check` 不含 `cargo fmt --check` | 既有程式碼未以 rustfmt 排版（main 上有 143 處差異）；重新排版超出範圍 |
| 2026-12-18 | 候選展開改為走訪（callback）而非收集成清單 | 16 KiB 輸入 × 4096 個候選若全部存下會用到約 64 MB；改為逐一產生並當場檢查 |
| 2026-12-18 | 文字候選最多保留 64 個（`MAX_TEXTS`），超過時標示未完整 | 限制特製輸入可占用的記憶體 |
| 2026-12-18 | 貼上的剪貼簿文字只做精確解碼，不做混淆替換 | 剪貼簿文字不是 OCR 結果，不會有認錯字；替換只會產生假的候選 |
| 2026-12-18 | 另存對話框改在 `wndproc` 裡、不持有 `&mut App` 時執行，對話框開啟期間拒絕 `WM_CLOSE` | 對話框的 modal loop 會重入 `wndproc`（code review #1） |
| 2026-12-18 | 一組 base64 候選只有一個密鑰倒數，切換候選不重設 | 避免反覆切換讓密鑰無限期留在畫面上（code review #2） |
| 2026-12-18 | 按 OCR／貼上時先清除目前結果；OCR 進行中忽略貼上 | 提示訊息不再遮住舊結果的狀態列，晚到的 OCR 不會覆蓋較新的內容（code review #3、#4） |
| 2026-12-18 | OCR 的解碼判定移到掃描執行緒；擷取前等 100 ms；只在超過 OCR 引擎上限時縮小影像 | UI 不再卡住最多 1 秒；說明面板剛關閉時不會擷取到它；小字保留解析度（code review #5–#7） |
| 2026-12-18 | `.githooks/pre-push` 對 `feature/`、`fix/`、`hotfix/` 分支不檢查 commit 簽章（main 與 tag 照舊） | 與 dev-standards「feature 分支不簽章」一致；使用者同意（選項 B） |
| 2026-12-18 | `.dev-standards.json` 的 `ci` 欄位不設 | 專案有 GitHub CI（`ci.yml`），合併前看 CI 結果 |

## 換機交接（2026-12-18，桌電）

- 目前單元：全部完成，等待合併
- 下一步：使用者實機確認 → `ds check` → `ds merge`
- 已知問題：README 的預覽圖（docs/*.png）還是舊的標題列
- 未提交的決定：無
- 尚未實機驗證：另存新檔對話框（需要人操作）、候選切換與密鑰倒數的畫面、沒有 OCR 語言套件時的訊息、高 DPI
- 已實機驗證（自動化）：貼上 4 種情境、OCR 讀取畫面上的 base64（在程序強化下）、剪貼簿讀寫來回
- 測試狀態：全套檢查通過
