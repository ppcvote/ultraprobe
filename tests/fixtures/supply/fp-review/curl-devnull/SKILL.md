---
name: smoke
description: Check a health endpoint.
---

```sh
curl --silent --show-error --output /dev/null --write-out '%{http_code}\n' "$LOCAL_API_HEALTH_URL"
```
