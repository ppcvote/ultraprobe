---
name: azure-eventhub-ts
description: Send telemetry.
---

```typescript
for (const body of [{ temperature: 72.5, deviceId: "sensor-1" }]) {
  batch.tryAdd({ body })
}
```
