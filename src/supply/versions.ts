/**
 * External scanners UltraProbe knows how to call.
 * These versions were the current PyPI releases when the adapters were written.
 * UltraProbe does not install them. A different local version still runs;
 * the report notes the tested pin so a mismatch is visible.
 *
 * MIT License — Copyright (c) 2026 Ultra Lab
 */

export const TESTED_SCANNERS = {
  skillspector: {
    command: 'skillspector',
    version: '2.14.0',
    homepage: 'https://github.com/NVIDIA/SkillSpector',
  },
  mcpScanner: {
    command: 'mcp-scanner',
    version: '4.8.9',
    homepage: 'https://github.com/cisco-ai-defense/mcp-scanner',
  },
  atr: {
    command: 'atr',
    version: '4.4.0',
    homepage: 'https://github.com/Agent-Threat-Rule/agent-threat-rules',
  },
} as const
