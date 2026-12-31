---
name: curl-json
description: Read a package version from a public JSON API.
---

```sh
curl -sf https://pypi.org/pypi/example/json | python -c "import sys,json; print(json.load(sys.stdin)['info']['version'])"
```
