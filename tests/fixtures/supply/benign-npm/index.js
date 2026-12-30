export function checklist(items) {
  return items.map(item => `- [ ] ${item}`).join('\n')
}
