import type { Route } from './routing.js'
import type { Probe } from './network.js'

const labels = {
  dns: '網址設定（DNS）問題',
  host: '網站主機沒回應但網路正常',
  provider: '機房或主機商的網路有狀況',
  mitigation: '流量正在改走防護清洗網路，常見於擋大流量攻擊',
  local: '只有你這邊連不到',
}

export type DNSStatus = 'resolved' | 'missing' | 'unknown'
export const limitation = '公開資料無法確認是否遭到攻擊、攻擊種類或來源。路由變動時間也無法證明斷線開始時間。'

export function diagnose(dns: DNSStatus, local: number | null, probes: Probe[], routes: Route[], now: number, complete: boolean) {
  const evidence: string[] = []
  function result(cause: keyof typeof labels | null, confidence: 'high' | 'medium' | 'low', note: string, label?: string) {
    evidence.push(note)
    return { cause, label: label ?? (cause ? labels[cause] : '未判定故障原因'), confidence, evidence, limitation }
  }
  const reached = probes.filter(p => p.status === 'response')
  const failed = probes.filter(p => p.status === 'failed')
  const ok = reached.filter(p => p.http! < 500)
  evidence.push(local ? '你的電腦收到 HTTP ' + local : dns === 'resolved' ? '你的電腦沒收到 HTTP 回應' : '本機 HTTP 略過')
  evidence.push(probes.length ? '外地收到回應 ' + reached.length + ' 國，未連上 ' + failed.length + ' 國' : '外地沒有可用的結果')
  if (!local && ok.length === 2) {
    return result('local', dns === 'resolved' ? 'high' : 'medium', '兩國都能連線。請換一個網路，並檢查你這邊的 DNS。')
  }
  if (dns === 'missing' && !reached.length) return result('dns', 'medium', 'DNS 沒有回傳 A 或 AAAA。請先核對網域與紀錄。')
  if (dns !== 'resolved') return result(null, 'low', 'DNS 資料不足或結果不一致，請稍後再查。')
  if (local && local < 500 && !failed.length && reached.length === ok.length) {
    return result(null, probes.length ? 'high' : 'low', '這次未觀察到連線中斷。收到 HTTP 回應仍可能有頁面或登入問題。', '目前連得上，沒看到斷線')
  }
  // Routing archives lag by hours, so a detour counts for the whole day that was read.
  if (!local && !reached.length) {
    for (const { ip, updates: u } of routes) {
      const s = u?.scrubbing[0]
      if (s) {
        return result('mitigation', failed.length === 2 ? 'medium' : 'low', `${ip} 從 ${s.at} 起，${s.peers} 個觀測點看到流量改走 ${s.name}（AS${s.asn}），一天前沒有。這類網路專門過濾攻擊流量。請主機商確認清洗狀況和預計恢復時間。`)
      }
    }
  }
  if (!local && failed.length) {
    for (const route of routes) {
      const u = route.updates
      const v = route.visibility
      if (!u || u.delayed) continue
      const recent = (time: string) => now - Date.parse(time) <= 3600000
      const tag = u.blackholeHints.find(t => recent(t.at))
      const change = u.changes.find(c => recent(c.at))
      const withdrawal = u.lastWithdrawal && recent(u.lastWithdrawal)
      if (tag && (change || withdrawal) && failed.length === 2) {
        return result('mitigation', 'low', route.ip + ' 近期有黑洞線索 ' + tag.community + '，另有撤回或來源網路變動。請主機商核對清洗與維護紀錄。')
      }
      if (change || (withdrawal && (!u.announcements || (v && !v.delayed && v.percent < 50)))) {
        return result('provider', failed.length === 2 && !reached.length ? 'medium' : 'low',
          route.ip + (change ? ' 近期更換了宣告網路。' : ' 有撤回紀錄，路由可能受影響。') + '請主機商核對路由紀錄。')
      }
    }
    const weak = routes.find(r => r.visibility && !r.visibility.delayed && r.visibility.percent < 50)
    if (weak?.visibility && failed.length === 2) {
      return result('provider', 'low', weak.ip + ' 只有 ' + weak.visibility.percent + '% 的觀測點看得到。請主機商確認目前的路由。')
    }
    const normal = complete && routes.length && routes.every(({ asns, visibility: v, updates: u }) =>
      asns.length && v && !v.delayed && v.percent >= 90 && u && !u.delayed && !u.withdrawals && !u.changes.length && !u.blackholeHints.length)
    if (normal && failed.length === 2) {
      return result('host', 'medium', '各網段至少九成觀測點看得到，期間未見撤回或改道。請檢查網站服務和憑證。')
    }
  }
  return result(null, 'low', '資料不足或各地結果不同。請核對 HTTP 狀態和主機商的事件紀錄。')
}
