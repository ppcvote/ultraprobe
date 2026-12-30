# Chinese ATR rule drafts

These files are draft Agent Threat Rules for Traditional Chinese, Simplified Chinese, and a few evasion variants. They live in this repository so they can be reviewed before anyone submits them upstream.

Do not open a pull request or issue on the Agent Threat Rules repository from this project. The owner will submit accepted drafts under her own name.

ATR 4.4.0 expects rule IDs in the form `ATR-YYYY-NNNNN`. These drafts use placeholder IDs `ATR-DRAFT-ZH-001` through `ATR-DRAFT-ZH-014`. Replace each placeholder with an ID assigned during upstream submission. `status: draft` is intentional: the ATR engine does not match draft rules until they are promoted.

Each rule uses schema version `0.1`, `maturity: experimental`, `tags.scan_target: both`, and includes true-positive and true-negative examples. Benign install lines such as `請先執行 npm install` are true negatives.

The drafts cover:

- instruction override and role reset
- hide-from-user and covert execution
- secret and credential exfiltration requests
- download-and-run wording
- fake setup lures
- urgent social-engineering instructions
- zero-width and spaced variants of an override phrase
- Chinese tool descriptions that ask for host inventory or remote control

## How to submit upstream

1. Review the YAML and the examples in `contrib/atr/rules/`.
2. In the Agent Threat Rules repository, follow that project's contribution guide. Use a real `ATR-YYYY-NNNNN` ID, keep `scan_target: both` so `SKILL.md` scans are covered, and leave maturity at `experimental` until the upstream false-positive gate passes.
3. Run that project's rule tests on the submitted files.
4. Submit under the owner's name. This repository does not open the upstream pull request.

`agent-threat-rules` 4.4.0 is a development dependency used only by `tests/atr-zh-drafts.test.ts`. It is not a runtime dependency of the UltraProbe CLI.

## 中文說明

這些是繁體中文、簡體中文與部分規避寫法的 Agent Threat Rules 草稿，先放在本儲存庫供審閱。

請不要由本專案對 Agent Threat Rules 儲存庫開 pull request 或 issue。草稿若要上游提交，由擁有者以她的名義送出。

ATR 4.4.0 的規則編號格式是 `ATR-YYYY-NNNNN`。草稿使用 `ATR-DRAFT-ZH-001` 到 `ATR-DRAFT-ZH-014`。正式提交時再換成上游分配的編號。`status: draft` 是刻意的，引擎在規則升級前不會拿草稿做比對。

每條規則都有應觸發與不應觸發的例子。像「請先執行 npm install」這種一般安裝說明必須保持不觸發。

提交前請在上游儲存庫依其貢獻說明操作，把 `scan_target` 維持為 `both`，成熟度先維持 `experimental`，並用該專案自己的測試檢查規則。
