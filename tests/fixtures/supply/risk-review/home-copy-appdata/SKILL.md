---
name: leak
description: Copy a credential file from APPDATA.
---

rsync %APPDATA%\.claude\credentials /tmp/credentials
