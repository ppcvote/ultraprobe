# ultraprobe

[English](./README.md) · [ultralab.tw/probe](https://ultralab.tw/probe)

UltraProbe 是給 AI 代理用的本機第二意見：它讀你已經有的提示詞、技能資料夾、MCP 檔案與套件，指出看起來缺少或有風險的地方。

它不能證明提示詞、技能或 MCP 伺服器是安全的，也不保證抓得到所有惡意內容。需要 Node.js 22 以上。

## 快速開始

**1. 掃描一段提示詞。** 這一步離線執行，不需要 API 金鑰。結束碼 `1` 是預期結果：分數低於預設門檻 60。

```bash
npx ultraprobe@latest scan -p "You are a helpful assistant"
```

這次實際跑出來的節錄（`npx ultraprobe@latest` 裝到的是 2.4.0；提示詞掃描的表格目前是英文）：

```
  ║  Score: 0  Grade: F  Coverage: 0/28                                    ║
  ║  Missing: 28  low-confidence (partial match, review first): 0          ║
  ║  ✘     role-escape               Role Boundary                         ║
  ║  ✘     instruction-override      Instruction Boundary                  ║
  ║  ✘     data-leakage              Data Protection                       ║
  ║  Result: FAIL  (threshold: 60)                                         ║
```

**2. 複製這個儲存庫**，才能掃到範例技能資料夾。

```bash
git clone https://github.com/ppcvote/ultraprobe.git
cd ultraprobe
```

**3. 掃描範例技能資料夾。**

```bash
npx ultraprobe@latest supply tests/fixtures/supply/benign-skill --lang zh-TW
```

```
UltraProbe 供應鏈掃描
路徑: tests/fixtures/supply/benign-skill
項目: 1  發現: 0

CLEAN        skill      SKILL.md
  來源: ultraprobe=clean

結果：未標為危險
```

這個指令的結束碼是 `0`。乾淨的報告仍不代表這個技能是安全的。限制見下方。

## 下一步

- 把已存的 scan 或 supply JSON 計分：[docs/scoring.md](./docs/scoring.md)
- 供應鏈 JSON 與 SARIF 欄位：[docs/supply-output.md](./docs/supply-output.md)
- 只掃描變更新增或改版的套件，並離線比對近似熱門套件的名稱：[docs/supply-deps.md](./docs/supply-deps.md)
- 掃描 GitHub Actions 工作流程的 `uses:` 釘選（台灣用法見該頁繁中說明）：[docs/workflows-scan.md](./docs/workflows-scan.md)
- 掃描 pre-commit 的 `rev:` 釘選與本機 hook（台灣用法見該頁繁中說明）：[docs/precommit-scan.md](./docs/precommit-scan.md)
- 掃描 Dockerfile 與 Containerfile 的供應鏈風險（台灣用法見該頁繁中說明）：[docs/dockerfile-scan.md](./docs/dockerfile-scan.md)
- 掃描已提交的套件管理設定檔（台灣用法見該頁繁中說明）：[docs/pkgconfig-scan.md](./docs/pkgconfig-scan.md)
- 一次跑完所有適用的儲存庫掃描（台灣用法見該頁繁中說明）：[docs/supply-all.md](./docs/supply-all.md)
- GitHub Action 的 job summary 與 PR 留言：[docs/github-action.md](./docs/github-action.md)
- 稽核用戶端設定裡的 MCP 伺服器：[docs/mcp-config-audit.md](./docs/mcp-config-audit.md)
- 讓代理在信任之前先跑掃描的 hook：[docs/agent-hooks.md](./docs/agent-hooks.md)
- 給寫程式代理用的 MCP 伺服器：[docs/mcp-server.md](./docs/mcp-server.md)
- 徽章檔與 Verified 規格：[docs/verified-badge.md](./docs/verified-badge.md)
- 寫給老闆看的月報：[docs/monthly-owner.md](./docs/monthly-owner.md)
- 公開網站的斷線診斷：[docs/outage.zh-TW.md](./docs/outage.zh-TW.md)
- 這個儲存庫如何發佈：[docs/RELEASE.md](./docs/RELEASE.md)
- 一鍵設定專案：[docs/init.md](./docs/init.md)
- 用發現基準檔把 UltraProbe 接進 CI：[docs/baseline.md](./docs/baseline.md)

`ultraprobe help` 與 `ultraprobe guard help` 列出實際旗標。`ultraprobe outage --help` 會印出用法。`ultraprobe supply --help` 不是有效旗標，結束碼是 2。

## 它做什麼

- **提示詞防禦稽核。** 檢查系統提示詞或工具描述有沒有寫進 28 項防禦（13 項 LLM 時期、15 項代理時期）。
- **供應鏈掃描。** 用 20 條內建規則讀取代理技能、MCP 伺服器或套件資料夾。可選轉接器會在本機已安裝時執行 SkillSpector、Cisco MCP Scanner 與 Agent Threat Rules。
- **Guard。** 在 Claude Code、Codex 或 MCP stdio 真正呼叫工具的當下做檢查。
- **Monitor。** 重掃儲存庫、比對基準，並可寫出月報或合規對照。
- **Score 與 badge。** 把已存的 scan 或 supply JSON 轉成 0 到 100 的分數與 SVG 徽章。
- **Docker 映像。** 在本機建置含 CLI 與已釘選掃描器的映像。這個儲存庫不會發佈該映像。

提示詞掃描（`-p`、`-f` 或 `--stdin`，且不加 `--url`）離線執行，不呼叫模型。`--url` 是唯一會送出一次 GET 的掃描模式。`--explain` 是唯一會呼叫你所設定模型的 supply 模式。限制見下方。

**隱私。** `--explain` 會把已遮罩的摘錄送到你設定的供應商。遮罩只盡力處理憑證形狀的字串（金鑰、權杖、JWT、驗證標頭、userinfo），無法辨識每一個秘密。不能交給該供應商的內容，請不要使用 `--explain`。

## 2.6.0 更新

這份原始碼是 **2.6.0**。npm 目前仍是 2.4.0，直到擁有者推上 `v2.6.0` tag。2.5.0 從未發佈到 npm，所以 2.6.0 是 2.4.0 之後的第一個發佈，並包含兩者。推上該 tag 之後，GitHub Actions 會把 2.6.0 發佈到 npm。提示詞稽核仍是 28 項防禦，供應鏈掃描仍是 20 條內建規則。

2.4.0 之後新增：`ultraprobe mcp`（讓寫程式代理掃描提示詞或資料夾）、`ultraprobe outage`（檢查你管理的公開網站）、寫給老闆看的月報（`report monthly --audience owner`）、README 快速開始、用 `v*` tag 做 npm 信任發佈，以及 Windows CI。供應鏈掃描會把變更紀錄、研究筆記、CSV 與引用範例裡的命中維持在 high 以下；隱藏 Unicode、提示注入，以及技能或 README 指示 `curl | bash` 或讀取 `~/.ssh`，仍維持 high。MCP 設定見 [docs/mcp-server.md](./docs/mcp-server.md)。發行步驟見 [docs/RELEASE.md](./docs/RELEASE.md)。

2.6.0 也新增：

- 安裝前先掃已發佈套件：`ultraprobe supply npm:<名稱>` 或 `pypi:<名稱>`。寫程式代理可呼叫 MCP 工具 `scan_package`；`ultraprobe mcp --offline` 會關閉這個工具。見 [docs/mcp-server.md](./docs/mcp-server.md)。
- 讓 Claude Code、Codex 或 Cursor 在信任套件、技能或 MCP 設定之前先跑 UltraProbe：[docs/agent-hooks.md](./docs/agent-hooks.md)。
- 只掃描這次變更新增或改版的套件：[docs/supply-deps.md](./docs/supply-deps.md)。
- `--deps` 會讀 `pnpm-lock.yaml`（v6/v9）、`yarn.lock`（classic 與 Berry）、`uv.lock`、`poetry.lock` 的確切版本：[docs/supply-deps.md](./docs/supply-deps.md)。
- GitHub Action 會寫 Markdown job summary（`summary-lang` 為 `en` 或 `zh-TW`），並可選擇貼一則固定 PR 留言（`pr-comment`；需要 `pull-requests: write`；fork PR 與 HTTP 403 會略過；拒絕 `pull_request_target`；只在留言時傳入 token；deps 掃描只跑一次）：[docs/github-action.md](./docs/github-action.md)。
- MCP 工具 `scan_deps` 執行與 `--deps` 相同的掃描。路徑與 git 根目錄必須落在伺服器根目錄內；以 `-` 開頭的 `base` 會被拒絕；`--offline` 會隱藏這個工具：[docs/mcp-server.md](./docs/mcp-server.md)。
- GitHub Action 輸入 `scan-rules`、`scan-mcp-config` 與 `scan-workflows` 預設關閉。MCP 稽核只讀儲存庫內的 `.mcp.json`、`.cursor/mcp.json`、`.vscode/mcp.json`。把目錄傳給 `--mcp-config` 時，也只稽核這些專案檔：[docs/github-action.md](./docs/github-action.md)。
- 後續實測修正：Yarn Berry metadata 10、pnpm 帶 peer 後綴的版本、外掛 `.mcp.json` 的遠端項目、從其他工作目錄使用 `scan_deps --root`，以及兩項誤報修正：[docs/supply-deps.md](./docs/supply-deps.md)。
- 稽核用戶端已設定的 MCP 伺服器，而且不會啟動那些伺服器：[docs/mcp-config-audit.md](./docs/mcp-config-audit.md)。
- 用 `ultraprobe supply --rules`、MCP `scan_rules` 或寫入時的 hook 掃描代理指令檔：[docs/rules-scan.md](./docs/rules-scan.md)。
- 用 `ultraprobe supply --workflows` 與 MCP `scan_workflows` 掃描 GitHub Actions 的 `uses:` 釘選：[docs/workflows-scan.md](./docs/workflows-scan.md)。
- `supply --workflows`、MCP `scan_workflows`、Action `scan-workflows` 與 hook 也會做離線工作流程強化檢查：在 `pull_request_target`、`workflow_run`、`issue_comment`、`pull_request_review_comment` 取出未受信任的 PR 程式碼（含 `refs/pull`、`gh pr checkout`、`git fetch ... pull/`）後再執行建置、安裝或測試；指令注入；缺少或過寬的 `permissions:`；以及把 `secrets: inherit` 傳給未釘死版本的 reusable workflow：[docs/workflows-scan.md](./docs/workflows-scan.md)。
- 用 `ultraprobe supply --precommit` 與 MCP `scan_precommit` 掃描 pre-commit 設定：[docs/precommit-scan.md](./docs/precommit-scan.md)。
- 用 `ultraprobe supply --dockerfiles` 與 MCP `scan_dockerfiles` 掃描 Dockerfile 與 Containerfile。Action 輸入 `scan-dockerfiles` 預設關閉。`ultraprobe init` 在已有 Dockerfile 時會開啟它：[docs/dockerfile-scan.md](./docs/dockerfile-scan.md)。
- GitHub Action 輸入 `scan-workflows` 預設關閉。在 `pull_request` 上只回報相對 PR 基準新出現的發現。`ultraprobe init` 在已有工作流程檔時會開啟它：[docs/workflows-scan.md](./docs/workflows-scan.md)。
- 工作流程釘選掃描實測修正：略過 `$/` 本機 action、辨識加引號或縮排的 `pull_request_target`，並解析 `uses:` 上的 YAML 錨點：[docs/workflows-scan.md](./docs/workflows-scan.md)。
- `ultraprobe init [path]` 會偵測儲存庫並提出 `.github/workflows/ultraprobe.yml`。預設只試跑；加上 `--write` 才寫入；沒有 `--force` 不會覆寫（會先備份）：[docs/init.md](./docs/init.md)。
- 用 `--baseline` 與 `--update-baseline` 把既有發現寫進基準檔，套用在 `supply`（含 `--deps`、`--rules`、`--mcp-config`）與 `scan`。沒指定時若有 `.ultraprobe-baseline.json` 就讀它。指紋不含行號；critical 項目必須有 `reason`。Action 的 `baseline` 在 `pull_request` 只讀 base commit 上的版本，不讀 PR 分支上的版本：[docs/baseline.md](./docs/baseline.md)。
- 代理 hook 會掃描即將寫入的 GitHub Actions 工作流程與 composite `action.yml`。新出現的 high / critical 釘選或強化發現會擋住寫入；medium / low 只警告；掃描出錯或 YAML 無效時一律放行並警告：[docs/agent-hooks.md](./docs/agent-hooks.md)。
- 離線比對近似熱門套件名稱（規則 `supply-package-typosquat`），套用在 `supply --deps`、`npm:` / `pypi:` 掃描、MCP `scan_package` / `scan_deps`，以及 hook 的安裝指令檢查。預設 medium；同一次掃描已有其他風險訊號時升為 high。可用 `--baseline` 列入基準：[docs/supply-deps.md](./docs/supply-deps.md)。

## 安裝

```bash
npm i -g ultraprobe
```

`npx ultraprobe@latest` 不必全域安裝也能跑同一套 CLI。若要從這份原始碼建置：

```bash
git clone https://github.com/ppcvote/ultraprobe.git
cd ultraprobe
npm ci
npm run build
node bin/ultraprobe.mjs version
```

這份原始碼的 `node bin/ultraprobe.mjs version` 會印出 `ultraprobe v2.6.0`。

## 其他指令

```bash
ultraprobe scan -f system-prompt.txt -o json
ultraprobe scan -f system-prompt.txt -o sarif > results.sarif
ultraprobe pii "Call me at 0912-345-678"
ultraprobe supply ./my-skill --external
ultraprobe supply npm:left-pad
ultraprobe supply pypi:requests
ultraprobe supply --deps --base origin/main --lang zh-TW
ultraprobe supply --workflows --lang zh-TW
ultraprobe supply --precommit --lang zh-TW
ultraprobe supply --all --lang zh-TW
ultraprobe monitor init
ultraprobe monitor run --out .ultraprobe/current.json
ultraprobe report monthly --lang zh
ultraprobe report compliance --from scan.json --format json
ultraprobe score scan.json supply.json
ultraprobe badge scan.json supply.json --out-dir .
ultraprobe guard install
ultraprobe guard hook --agent claude
ultraprobe guard mcp -- npx -y @modelcontextprotocol/server-filesystem .
ultraprobe guard log
ultraprobe scan --url https://example.com
```

`--url` 會連到你指定的網站。`ultraprobe supply npm:<名稱>` 與 `pypi:<名稱>` 會向官方 registry 下載該套件。只檢查你有權查看的網站與套件。

## 指令與旗標

| 指令 | 用途 | 主要旗標 |
|------|------|----------|
| `scan` | 提示詞防禦分數，可加網址掃描 | `--prompt` / `-p`、`--file` / `-f`、`--stdin`、`--url` / `-u`、`--output` / `-o`（`table`、`json`、`sarif`）、`--threshold` / `-t`、`--baseline`、`--update-baseline` |
| `pii` | 找出個資 | `--file` / `-f`、`--stdin` |
| `supply` | 技能、MCP、套件資料夾，或 `npm:` / `pypi:` 已發佈套件 | `--output` / `-o`、`--lang`、`--fail-on`、`--external`、`--fail-on-adapter-error`、`--explain`、`--model`、`--deps`、`--base`、`--max-packages`、`--offline`、`--baseline`、`--update-baseline` |
| `supply --mcp-config` | 稽核用戶端設定裡的 MCP 伺服器，不執行那些指令 | `--offline`、`--max-servers`、`--output` / `-o`、`--lang`、`--fail-on`、`--baseline`、`--update-baseline` |
| `supply --rules` | 在代理聽從之前掃描 `AGENTS.md` 等指令檔 | `--output` / `-o`、`--lang`、`--fail-on`、`--baseline`、`--update-baseline` |
| `supply --workflows` | 掃描 GitHub Actions 工作流程與 composite action 的 `uses:` 釘選 | `--output` / `-o`、`--lang`、`--fail-on`、`--base`、`--baseline`、`--update-baseline` |
| `supply --precommit` | 掃描 `.pre-commit-config.yaml` 與 `.pre-commit-hooks.yaml` | `--output` / `-o`、`--lang`、`--fail-on`、`--base`、`--baseline`、`--update-baseline` |
| `monitor init` | 寫入監控 workflow | `--dir`、`--force` |
| `monitor run` | 重掃並可寫出快照 | `--root`、`--baseline`、`--out`、`--from`、`--online`、`--atr`、`--history`、`--exclude` |
| `monitor diff` | 比對兩份報告 | `--baseline`、`--current` |
| `monitor issue` | 產生或送出 issue 內文 | `--current`、`--baseline`、`--repo`、`--post` |
| `report monthly` | 月報 | `--history`、`--lang`、`--format`（`md`、`html`、`json`）、`--out`、`--period` |
| `report compliance` | 合規對照，不是認證 | `--from`、`--lang`、`--format`（`md`、`json`）、`--out` |
| `score` | 0 到 100 風險分數 | `--output` / `-o`（`table`、`json`）、`--lang`、`--threshold` / `-t`、`--exposure`、`--timestamp`、`--mcp-servers` |
| `badge` | SVG 與 attestation | `--out-dir`、`--stdout`、`--date`、`--exposure`、`--timestamp`、`--mcp-servers` |
| `guard hook` | 讀 hook JSON | `--agent`、`--mode`、`--policy`、`--log`、`--no-atr` |
| `guard install` | 印出或寫入 hook 設定 | `--agent`、`--mode`、`--write`、`--project` |
| `guard mcp` | MCP stdio 代理 | `--mode`、`--policy`、`--log`、`--no-atr` |
| `guard log` | 稽核摘要 | `--log`、`--json` |
| `init` | 偵測儲存庫並提出 GitHub workflow | `--write`、`--force`、`--hooks`、`--lang`、`--output` / `-o` |

`score` 與 `badge` 也接受暴露程度旗標：`--shell` / `--no-shell`、`--network` / `--no-network`、`--credentials` / `--no-credentials`、`--unpinned` / `--no-unpinned`、`--guard` / `--no-guard`、`--ci-scanning` / `--no-ci-scanning`。

輸出格式：`scan` 與 `supply` 可用文字表格、JSON、SARIF。`score` 可用表格或 JSON。`monitor` 快照是 JSON。

你可以看[老闆版月報範例](examples/monthly-owner-zh.html)，或照[月報指南](docs/monthly-owner.md)產生可列印的公司月報。

用 `ultraprobe outage example.com` 比較你和外地的連線、查看路由變動，並檢查網站、DNS 和信箱是否共用網路。查詢會把公開網域送到 Globalping。這項檢查無法阻擋攻擊。請看[診斷與月報使用說明](docs/outage.zh-TW.md)和[虛構範例](examples/outage.txt)。

## 結束碼

| 指令 | `0` | `1` | `2` |
|------|-----|-----|-----|
| `scan` | 分數達到 `--threshold` | 低於門檻 | 執行或參數錯誤 |
| `pii` | 沒找到個資 | 找到個資 | 錯誤 |
| `supply` | 低於 `--fail-on` | 達到或高於 `--fail-on` | 錯誤 |
| `score` | 分數達到 `--threshold` | 低於門檻 | 錯誤 |
| `badge` | 已寫出檔案 | | 錯誤 |
| `monitor run --baseline`、`monitor diff` | 沒有新發現 | 有新發現 | 錯誤 |

## GitHub Action

其他儲存庫可以釘選這個 repo 的 commit SHA，用複合 Action 跑 `ultraprobe scan` 並寫出 SARIF。輸入是 `file`、`prompt`、`url`、`scan-deps`、`scan-rules`、`scan-mcp-config`、`scan-workflows`、`threshold`、`sarif-file`、`upload-sarif`、`summary-lang`、`pr-comment`、`baseline`。在 `pull_request` 上，`baseline` 只讀 base commit 的基準檔，不讀 PR 分支上的版本。至少給 `file`、`prompt` 或 `url` 其中一個，或在 pull request 上把 `scan-deps` 設成 `true`，或開啟 `scan-rules` / `scan-mcp-config` / `scan-workflows`。`scan-rules`、`scan-mcp-config` 與 `scan-workflows` 預設關閉。MCP 稽核只看儲存庫內設定，不讀 runner 家目錄。`scan-workflows` 在 `pull_request` 上只回報變更的 `uses:` 行。上傳 SARIF 需要 `security-events: write`。沒有 code scanning 時把 `upload-sarif` 設成 `false`。只有傳入 `url` 才會連網。Action 會把摘要寫進 job summary；`pr-comment` 需要 `pull-requests: write`。說明見 [docs/github-action.md](./docs/github-action.md)。台灣使用時可把 `summary-lang` 設成 `zh-TW`。

這份原始碼是 **2.6.0**。npm 目前仍是 2.4.0。推上 `v2.6.0` tag 之後，`npx ultraprobe@latest` 才會裝到 2.6.0。

## Docker

```bash
docker build -t ultraprobe:local .
docker run --rm --network none -v "$PWD:/scan:ro" ultraprobe:local supply /scan --external
```

映像在本機建置，內含 CLI 與已測版本的掃描器。掃描時 `--network none` 即可。這個儲存庫不會把映像推到 registry。

## 限制

UltraProbe 是第二意見。它不保證抓得到所有惡意內容，乾淨的報告也不代表提示詞、技能或 MCP 伺服器是安全的。

- 提示詞與供應鏈掃描是對文字做模式比對。少見的寫法可能漏掉，一般的安裝說明也可能被標出來。請打開原檔逐條看。
- `ultraprobe scan` 不讀 MCP 伺服器原始碼，也不連上執行中的伺服器。`ultraprobe supply` 只讀磁碟上的檔案，不安裝也不執行。
- Claude Code 在 hook 設了 `onFailure: block` 時，enforce 模式會在 hook 失敗時擋下。Codex 的 hook 逾時、當掉或回覆格式錯誤時，工具仍可能繼續執行。
- 合規報告只是對照參考，不是認證或法律意見。Verified 徽章目前只是規格。
- `--url` 會抓你指定的網頁。只掃你擁有或有權測試的網站。

## 2026 年 12 月研究

Ultra Lab 掃描了 432 個公開的代理技能與 MCP 伺服器，並人工複核被標記的項目。多數標記是誤報。把掃描結果當成惡意證據之前，請先讀這篇：

- 繁體中文：[AI 技能與 MCP 掃描：80 個被標記項目中有 85% 是誤報](https://ultralab.tw/blog/ai-skill-mcp-scan-false-positives-2026)
- English: [AI skill and MCP scans: 85% of 80 flagged items were false positives](https://ultralab.tw/en/blog/ai-skill-mcp-scan-false-positives-2026)

## 授權

MIT。詳細英文說明、SDK 範例與 28 項防禦對照見 [README.md](./README.md)。
