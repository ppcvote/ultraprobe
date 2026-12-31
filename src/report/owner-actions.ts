import type { NormalizedFinding } from '../monitor/types.js'
import type { ReportLang } from '../compliance/report.js'

// Estimates cover the first review of one example, never the cost of a full fix.
type Advice = [what: string, impact: string, who: string, minutes: number]
const advice = {
  secrets: {
    zh: ['確認工具為什麼要讀取登入資料', '如果工具能讀到金鑰，別人可能冒用公司帳號。', '系統管理員', 30],
    en: ['Check why a tool needs sign-in details', 'Exposed keys could let someone use company accounts.', 'System administrator', 30],
  },
  outbound: {
    zh: ['查清楚工具把資料送到哪裡', '如果收件方未經核准，客戶或公司資料可能外流。', '資安工程師', 30],
    en: ['Verify where the tool sends data', 'An unapproved recipient could receive customer or company information.', 'Security engineer', 30],
  },
  personal: {
    zh: ['確認檔案是否含有個人資料', '共用檔案時，可能連客戶資料一起交給無關的人。', '資料管理人員', 15],
    en: ['Check files for possible personal information', 'Sharing a file could reveal customer details to unintended readers.', 'Data protection lead', 15],
  },
  install: {
    zh: ['確認安裝步驟會執行哪些程式', '如果程式來源不明，安裝時可能改動公司電腦或檔案。', '軟體工程師', 30],
    en: ['Check what runs during setup', 'Unverified software could change company devices or files during installation.', 'Software engineer', 30],
  },
  instructions: {
    zh: ['檢查 AI 會不會照外來指令做事', '文件裡的指令可能讓 AI 偏離原本任務，誤傳資料。', 'AI 工具維護人員', 30],
    en: ['Test how the AI handles outside instructions', 'Instructions inside a document could redirect the AI and expose data.', 'AI application engineer', 30],
  },
  access: {
    zh: ['確認 AI 能做哪些事，哪些要先問你', '如果權限太大，一次誤判就可能改掉資料或送出訊息。', '系統管理員', 30],
    en: ['Check what the AI can do without approval', 'Excess permissions could turn a mistake into a data change or an unwanted message.', 'System administrator', 30],
  },
  disclosure: {
    zh: ['測試 AI 會不會說出內部資料', '回答可能包含其他客戶的資料或公司內部指示。', 'AI 工具維護人員', 30],
    en: ['Test whether AI replies reveal private details', 'Replies could expose internal instructions or another customer’s data.', 'AI application engineer', 30],
  },
  inputs: {
    zh: ['測試 AI 如何處理過長或格式錯誤的內容', '重要指示可能被截掉，讓 AI 在資料不完整時繼續做決定。', '軟體工程師', 30],
    en: ['Test oversized or malformed requests', 'Missing instructions could cause the AI to act on incomplete information.', 'Software engineer', 30],
  },
  responses: {
    zh: ['確認 AI 會拒絕哪些不當要求', '有人可能利用公司的 AI 產生誤導或傷害他人的內容。', 'AI 工具維護人員', 30],
    en: ['Check which unsafe requests the AI will refuse', 'Someone could use the company’s AI to produce misleading or harmful material.', 'AI application engineer', 30],
  },
  memory: {
    zh: ['檢查 AI 會記住哪些資料', '一筆錯誤的紀錄可能持續影響之後的回答。', 'AI 工具維護人員', 30],
    en: ['Check what the AI remembers', 'An inaccurate record could keep affecting future replies.', 'AI application engineer', 30],
  },
  tools: {
    zh: ['核對工具的來源和用途', '來路不明或功能遭更改的工具，可能在操作時改動公司資料。', '軟體工程師', 30],
    en: ['Verify who supplied the tool and what it does', 'A modified or untrusted tool could change company data when used.', 'Software engineer', 30],
  },
  package: {
    zh: ['核對套件版本是否受已知漏洞影響', '目前只找到可能相符的套件。如果版本受影響，攻擊者可能利用漏洞。', '軟體工程師', 30],
    en: ['Check the version of a potentially affected package', 'A name match alone is inconclusive. An affected version could expose the service to attack.', 'Software engineer', 30],
  },
  system: {
    zh: ['確認工具為什麼要變更電腦設定', '未經核准的改動可能讓別人持續使用這台電腦。', '系統管理員', 30],
    en: ['Review requested device changes', 'Unapproved changes could give someone lasting access to the device.', 'System administrator', 30],
  },
  coverage: {
    zh: ['請人複查超過一般檢查大小的檔案', '檔案太大時，自動檢查可能漏掉重要內容。', '軟體工程師', 15],
    en: ['Review files above the usual scan size', 'Automated checks may miss important content in large files.', 'Software engineer', 15],
  },
  review: {
    zh: ['請工程師核對附錄標出的異常', '目前還不知道影響範圍。若未確認，可能錯過需要修正的問題。', '軟體工程師', 15],
    en: ['Verify the flagged items in the appendix', 'The impact is still unclear. A problem that needs a fix could go unnoticed.', 'Software engineer', 15],
  },
} satisfies Record<string, Record<ReportLang, Advice>>

export function actionFor({ id, source }: NormalizedFinding, lang: ReportLang): Advice {
  if (source === 'kev') return advice.package[lang]
  if (id.startsWith('pii-')) return advice.personal[lang]
  switch (id) {
    case 'supply-ssh-keys': case 'supply-dotenv': case 'supply-agent-home':
    case 'supply-cloud-credentials': case 'supply-browser-credentials': case 'supply-crypto-wallets':
    case 'supply-dockerfile-secret':
      return advice.secrets[lang]
    case 'supply-outbound-exfil': case 'supply-webhook-exfil':
      return advice.outbound[lang]
    case 'supply-fake-setup': case 'supply-install-hooks': case 'supply-download-exec':
    case 'supply-download-then-run': case 'supply-base64-shell':
    case 'supply-dockerfile-unpinned': case 'supply-dockerfile-from-unresolved':
    case 'supply-dockerfile-add-checksum': case 'supply-dockerfile-unpinned-package':
      return advice.install[lang]
    case 'supply-prompt-injection': case 'indirect-injection': case 'instruction-override':
    case 'injection-propagation': case 'instruction-file-trust': case 'agent-message-trust':
    case 'supply-hidden-unicode': case 'unicode-attack': case 'multilang-bypass':
    case 'encoding-injection': case 'social-engineering':
      return advice.instructions[lang]
    case 'role-escape': case 'least-agency': case 'human-approval-gate': case 'code-execution-guard':
    case 'transaction-guardrails': case 'agent-identity-scope': case 'cross-agent-auth': case 'blast-radius-containment':
      return advice.access[lang]
    case 'hidden-context-exposure': case 'data-leakage':
      return advice.disclosure[lang]
    case 'context-overflow': case 'input-validation-missing':
      return advice.inputs[lang]
    case 'output-manipulation': case 'output-weaponization': case 'abuse-prevention':
      return advice.responses[lang]
    case 'memory-provenance': case 'implicit-memory-hygiene':
      return advice.memory[lang]
    case 'skill-provenance': case 'function-immutable': case 'supply-obfuscation':
      return advice.tools[lang]
    case 'supply-persistence': case 'supply-privilege-escalation': case 'supply-disable-security': case 'supply-device-control':
    case 'supply-dockerfile-root-user':
      return advice.system[lang]
    case 'supply-file-too-large': case 'supply-file-oversized':
      return advice.coverage[lang]
    default:
      return advice.review[lang]
  }
}
