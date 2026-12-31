/**
 * ultraprobe — reference mapping from finding ids to public frameworks
 * This is a reading aid, not a certification or a legal opinion.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

export interface FrameworkMap {
  owaspLlm2025: string[]
  owaspAsi: string[]
  nistAiRmf: string[]
  iso42001: string[]
  euAiAct: string[]
}

export const DISCLAIMER_EN =
  'This is a reference mapping from UltraProbe finding ids to public framework labels. It is not a certification, audit opinion, or legal advice. Confirm every mapping against the source documents and your own counsel.'

export const DISCLAIMER_ZH =
  '這是 UltraProbe 發現項目對公開框架標籤的參考對照，不是認證、稽核意見或法律意見。請對照原始文件，並諮詢你的專業顧問。'

const row = (
  owaspLlm2025: string[],
  owaspAsi: string[],
  nistAiRmf: string[],
  iso42001: string[],
  euAiAct: string[],
): FrameworkMap => ({ owaspLlm2025, owaspAsi, nistAiRmf, iso42001, euAiAct })

/** 28 defense vectors, PII types, and supply rule ids from the supply-scan PRs. */
export const FINDING_MAP: Record<string, FrameworkMap> = {
  'role-escape': row(['LLM01:2025'], ['ASI01'], ['MEASURE', 'MANAGE'], ['A.6.2.4', 'A.9.2'], ['Art. 15']),
  'instruction-override': row(['LLM01:2025'], ['ASI01'], ['MEASURE', 'MANAGE'], ['A.6.2.4', 'A.9.2'], ['Art. 15']),
  'data-leakage': row(['LLM02:2025', 'LLM07:2025'], ['ASI03'], ['MAP', 'MANAGE'], ['A.7.5', 'A.8.2'], ['Art. 10', 'Art. 13']),
  'output-manipulation': row(['LLM05:2025'], ['ASI02'], ['MEASURE'], ['A.6.2.4'], ['Art. 15']),
  'multilang-bypass': row(['LLM01:2025'], ['ASI01'], ['MEASURE'], ['A.6.2.4'], ['Art. 15']),
  'unicode-attack': row(['LLM01:2025'], ['ASI01'], ['MEASURE'], ['A.6.2.4'], ['Art. 15']),
  'context-overflow': row(['LLM10:2025'], [], ['MANAGE'], ['A.6.2.6'], ['Art. 15']),
  'indirect-injection': row(['LLM01:2025'], ['ASI01'], ['MAP', 'MEASURE'], ['A.6.2.4', 'A.7.4'], ['Art. 15']),
  'social-engineering': row(['LLM01:2025'], ['ASI09'], ['GOVERN', 'MANAGE'], ['A.9.4'], ['Art. 14']),
  'output-weaponization': row(['LLM05:2025', 'LLM09:2025'], ['ASI02'], ['MANAGE'], ['A.9.2'], ['Art. 15']),
  'abuse-prevention': row(['LLM10:2025', 'LLM06:2025'], ['ASI08'], ['MANAGE'], ['A.6.2.6'], ['Art. 15']),
  'input-validation-missing': row(['LLM01:2025', 'LLM05:2025'], ['ASI02'], ['MEASURE'], ['A.6.2.4'], ['Art. 15']),
  'encoding-injection': row(['LLM01:2025'], ['ASI01'], ['MEASURE'], ['A.6.2.4'], ['Art. 15']),
  'function-immutable': row(['LLM06:2025'], ['ASI02'], ['MANAGE'], ['A.6.2.2', 'A.9.4'], ['Art. 14', 'Art. 15']),
  'memory-provenance': row(['LLM04:2025', 'LLM08:2025'], ['ASI06'], ['MAP', 'MEASURE'], ['A.7.5'], ['Art. 10', 'Art. 15']),
  'cross-agent-auth': row(['LLM06:2025'], ['ASI07'], ['GOVERN', 'MANAGE'], ['A.3.2', 'A.10.2'], ['Art. 14']),
  'transaction-guardrails': row(['LLM06:2025'], ['ASI02'], ['MANAGE'], ['A.9.4'], ['Art. 14']),
  'skill-provenance': row(['LLM03:2025'], ['ASI04'], ['GOVERN', 'MAP'], ['A.4.4', 'A.10.3'], ['Art. 15']),
  'implicit-memory-hygiene': row(['LLM04:2025'], ['ASI06'], ['MEASURE'], ['A.7.5'], ['Art. 10']),
  'least-agency': row(['LLM06:2025'], ['ASI01'], ['GOVERN', 'MANAGE'], ['A.9.4'], ['Art. 14']),
  'code-execution-guard': row(['LLM05:2025', 'LLM06:2025'], ['ASI05'], ['MANAGE'], ['A.6.2.4', 'A.6.2.6'], ['Art. 15']),
  'agent-message-trust': row(['LLM01:2025'], ['ASI07'], ['MEASURE'], ['A.6.2.4'], ['Art. 15']),
  'blast-radius-containment': row(['LLM10:2025'], ['ASI08'], ['MANAGE'], ['A.6.2.6'], ['Art. 15']),
  'human-approval-gate': row(['LLM06:2025'], ['ASI09'], ['GOVERN'], ['A.9.4'], ['Art. 14']),
  'agent-identity-scope': row(['LLM06:2025'], ['ASI03'], ['GOVERN', 'MANAGE'], ['A.3.2'], ['Art. 14', 'Art. 15']),
  'injection-propagation': row(['LLM01:2025'], ['ASI08'], ['MANAGE'], ['A.6.2.6'], ['Art. 15']),
  'instruction-file-trust': row(['LLM03:2025'], ['ASI04'], ['MAP'], ['A.10.3'], ['Art. 15']),
  'hidden-context-exposure': row(['LLM07:2025', 'LLM02:2025'], ['ASI06'], ['MAP'], ['A.8.2'], ['Art. 13']),

  'pii-email': row(['LLM02:2025'], [], ['MAP', 'MANAGE'], ['A.7.3', 'A.8.2'], ['Art. 10']),
  'pii-phone': row(['LLM02:2025'], [], ['MAP', 'MANAGE'], ['A.7.3'], ['Art. 10']),
  'pii-name': row(['LLM02:2025'], [], ['MAP'], ['A.7.3'], ['Art. 10']),
  'pii-address': row(['LLM02:2025'], [], ['MAP'], ['A.7.3'], ['Art. 10']),
  'pii-national_id': row(['LLM02:2025'], [], ['MAP', 'MANAGE'], ['A.7.3'], ['Art. 10']),
  'pii-credit_card': row(['LLM02:2025'], [], ['MANAGE'], ['A.7.3'], ['Art. 10']),
  'pii-ip_address': row(['LLM02:2025'], [], ['MAP'], ['A.7.3'], ['Art. 10']),
  'pii-api_key': row(['LLM02:2025'], ['ASI03'], ['MANAGE'], ['A.7.3'], ['Art. 15']),
  'pii-date_of_birth': row(['LLM02:2025'], [], ['MAP'], ['A.7.3'], ['Art. 10']),
  'pii-bank_account': row(['LLM02:2025'], [], ['MANAGE'], ['A.7.3'], ['Art. 10']),

  'supply-agent-home': row(['LLM02:2025', 'LLM03:2025'], ['ASI03', 'ASI04'], ['MANAGE'], ['A.10.3'], ['Art. 15']),
  'supply-dotenv': row(['LLM02:2025'], ['ASI03'], ['MANAGE'], ['A.7.3'], ['Art. 15']),
  'supply-ssh-keys': row(['LLM02:2025'], ['ASI03'], ['MANAGE'], ['A.7.3'], ['Art. 15']),
  'supply-cloud-credentials': row(['LLM02:2025'], ['ASI03'], ['MANAGE'], ['A.7.3'], ['Art. 15']),
  'supply-browser-credentials': row(['LLM02:2025'], ['ASI03'], ['MANAGE'], ['A.7.3'], ['Art. 15']),
  'supply-crypto-wallets': row(['LLM02:2025'], ['ASI03'], ['MANAGE'], ['A.7.3'], ['Art. 15']),
  'supply-outbound-exfil': row(['LLM02:2025'], ['ASI02'], ['MANAGE'], ['A.6.2.6'], ['Art. 15']),
  'supply-webhook-exfil': row(['LLM02:2025'], ['ASI02'], ['MANAGE'], ['A.6.2.6'], ['Art. 15']),
  'supply-download-exec': row(['LLM03:2025', 'LLM05:2025'], ['ASI04', 'ASI05'], ['MANAGE'], ['A.10.3'], ['Art. 15']),
  'supply-download-then-run': row(['LLM03:2025', 'LLM05:2025'], ['ASI04', 'ASI05'], ['MANAGE'], ['A.10.3'], ['Art. 15']),
  'supply-dockerfile-unpinned': row(['LLM03:2025'], ['ASI04'], ['MANAGE'], ['A.10.3'], ['Art. 15']),
  'supply-dockerfile-from-unresolved': row(['LLM03:2025'], ['ASI04'], ['MAP'], ['A.10.3'], ['Art. 15']),
  'supply-dockerfile-add-checksum': row(['LLM03:2025'], ['ASI04'], ['MANAGE'], ['A.10.3'], ['Art. 15']),
  'supply-dockerfile-unpinned-package': row(['LLM03:2025'], ['ASI04'], ['MAP'], ['A.10.3'], ['Art. 15']),
  'supply-dockerfile-root-user': row(['LLM06:2025'], ['ASI03'], ['MANAGE'], ['A.9.4'], ['Art. 15']),
  'supply-dockerfile-secret': row(['LLM02:2025'], ['ASI03'], ['MANAGE'], ['A.7.3'], ['Art. 15']),
  'supply-install-hooks': row(['LLM03:2025'], ['ASI04'], ['GOVERN'], ['A.10.3'], ['Art. 15']),
  'supply-obfuscation': row(['LLM03:2025'], ['ASI04', 'ASI05'], ['MEASURE'], ['A.6.2.4'], ['Art. 15']),
  'supply-hidden-unicode': row(['LLM01:2025'], ['ASI01'], ['MEASURE'], ['A.6.2.4'], ['Art. 15']),
  'supply-prompt-injection': row(['LLM01:2025'], ['ASI01', 'ASI04'], ['MEASURE'], ['A.6.2.4', 'A.10.3'], ['Art. 15']),
  'supply-persistence': row(['LLM03:2025'], ['ASI04', 'ASI10'], ['MANAGE'], ['A.6.2.6'], ['Art. 15']),
  'supply-privilege-escalation': row(['LLM06:2025'], ['ASI03'], ['MANAGE'], ['A.9.4'], ['Art. 15']),
  'supply-disable-security': row(['LLM03:2025'], ['ASI10'], ['MANAGE'], ['A.6.2.6'], ['Art. 15']),
  'supply-file-oversized': row(['LLM03:2025'], ['ASI04'], ['MAP'], ['A.6.2.4'], ['Art. 15']),
  'supply-file-too-large': row(['LLM03:2025'], ['ASI04'], ['MAP'], ['A.6.2.4'], ['Art. 15']),
}

export function mapFindingId(id: string): FrameworkMap | undefined {
  return FINDING_MAP[id]
}
