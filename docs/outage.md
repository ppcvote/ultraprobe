# Is the site down for everyone?

[繁體中文](outage.zh-TW.md) · [Fictional terminal output](../examples/outage.txt)

Use a public site you manage. Globalping measurements are public. This diagnostic and resilience check cannot block attacks. Contact your hosting provider or traffic scrubbing service for protection.

```sh
ultraprobe outage example.com
ultraprobe outage https://example.com --json --out outage.json
ultraprobe report monthly --audience owner --outage outage.json --format html --out monthly.html
```

The terminal summary is in Traditional Chinese. Bare domains use HTTPS. The check uses the site root for both local and remote comparisons. It drops paths, queries and fragments. Credentials, IP literals, nonstandard ports and private addresses are rejected. It sends one local GET with no redirects or retries, then uses the status code without reading the page. An HTTP error still means a server answered.

Add `--private` to skip Globalping, so no outside probe learns which hostname you are checking. The result then rests on your computer and RIPEstat routing data, with lower confidence.

Globalping receives the hostname. One anonymous HTTP measurement requests one HEAD each from Japan and the US. IPv4 is preferred when available. HEAD may behave differently from GET. The CLI checks remaining free tests first, skips the measurement below two or when quota is unknown, and never retries creation. It waits a second between polls. Missing results and service limits appear in the notes. They do not count as failed connections.

## Reading the result

The JSON object has `kind: "ultraprobe-outage"`, a UTC `checkedAt`, `domain`, root `url`, `dns`, local HTTP status or null, `probes`, `probeIpVersion`, `routes`, `diagnosis`, `health` and `notes`. Each diagnosis includes confidence and evidence. Exit 0 means the check ran, including partial results. Invalid input or a runtime error exits 2.

| Cause | Evidence to check |
| --- | --- |
| `dns` | Neither address family returned a record. A timeout leaves the answer open. |
| `local` | Both countries reached the site while the local GET failed. Try another connection. |
| `host` | All three failed. Every sampled prefix has at least 90% visibility and no observed withdrawals, origin changes or blackhole hints in a sufficiently current window. Check the service and TLS. |
| `provider` | Local and remote failures coincide with a recent origin change, withdrawal evidence or weak visibility. Ask the host to check routing. |
| `mitigation` | The site did not answer, and at least three peers saw traffic move onto a network that sells DDoS scrubbing (such as Voxility or Akamai Prolexic) that carried none of it a day earlier. Confidence is medium when both countries also failed, low without remote results. The standard blackhole tag `65535:666` alongside a withdrawal or origin change within the last hour also lands here, at low confidence. Ask the host about scrubbing. |

Healthy or inconclusive checks have a null cause. Private tags such as `3356:666` are ignored because they also appear on healthy routes. These thresholds are heuristics. Public data cannot confirm an attack, its type, who caused it or the exact start of an outage.

RIPEstat receives public addresses, prefixes and network numbers. Up to four web IPs are checked, including both families when present. Visibility is the fraction of full-table RIS peers seeing the prefix in that family. It does not measure the share of visitors who can connect. Check the snapshot time and the separate update cutoff. The previous 24 hours count peer observations for matching prefixes, including more specific routes covering that IP. An origin change compares the same peer and prefix, using the initial state when available. The first observed change may lag the incident. Snapshots older than nine hours and update cutoffs older than one hour are flagged. Incomplete update windows cannot support a stable routing diagnosis.

## Connectivity health

Compare the announcing networks of web, authoritative DNS and mail. Only the supplied hostname and explicitly published NS and MX destinations are resolved. No subdomain guessing, port scans or connections to mail or DNS hosts. Each dependency is capped at four names and six addresses. Missing or truncated evidence leaves concentration unknown. Different networks can still share infrastructure.

CDN detection uses a limited set of network numbers and holder names. The separate review of A, AAAA, MX and TXT only flags record types for manual verification. Mail and sender policy addresses can be unrelated to the website. The check never contacts candidate addresses or establishes an origin.

Keep JSON outside the monitor history. Use `--out` for UTF-8 on Windows. Follow the [owner report guide](monthly-owner.md) to create history. Choose the same project and UTC month as the check, using `--period YYYY-MM` if needed. Owner Markdown and HTML show the check date and two recommendations in the report language. Omit `--outage` to omit the section. Report generation makes no network requests.

## Public references

Reviewed 2026-12-31. The [Globalping API specification](https://github.com/jsdelivr/globalping/blob/master/public/v1/spec.yaml) and [free limits](https://globalping.io/credits) describe the request budget. RIPEstat documents [network information](https://stat.ripe.net/docs/data-api/api-endpoints/network-info), [AS holders](https://stat.ripe.net/docs/data-api/api-endpoints/as-overview), [routing status](https://stat.ripe.net/docs/data-api/api-endpoints/routing-status), [BGP state](https://stat.ripe.net/docs/data-api/api-endpoints/bgp-state) and [updates](https://stat.ripe.net/docs/data-api/api-endpoints/bgp-updates). [RFC 7999](https://www.rfc-editor.org/rfc/rfc7999) describes the advisory BLACKHOLE community. Other values ending in 666 depend on operator conventions.
