/**
 * ultraprobe — Chatbot Detector
 * Detects 24+ chatbot/live-chat/AI widget platforms from HTML.
 * Zero dependencies — pure string matching.
 *
 * MIT License — Copyright (c) 2026 Ultra Creation Co., Ltd.
 */

import type { ChatbotDetection } from '../types.js'

interface DetectionPattern {
  name: string
  type: 'chatbot' | 'ai-widget' | 'live-chat' | 'custom'
  patterns: string[]
}

const CHATBOT_PATTERNS: DetectionPattern[] = [
  // Live chat platforms
  { name: 'Tidio', type: 'live-chat', patterns: ['tidio.co', 'tidio-chat', 'tidiochatapi'] },
  { name: 'Intercom', type: 'chatbot', patterns: ['intercom.io', 'intercom.com', 'intercomsettings'] },
  { name: 'Drift', type: 'chatbot', patterns: ['drift.com', 'driftt.com', 'drift-chat'] },
  { name: 'Crisp', type: 'live-chat', patterns: ['crisp.chat', 'crisp.im', '$crisp'] },
  { name: 'Zendesk Chat', type: 'live-chat', patterns: ['zopim.com', 'zendesk.com/embeddable', '$zopim'] },
  { name: 'LiveChat', type: 'live-chat', patterns: ['livechatinc.com', 'livechat.com', 'lc_api'] },
  { name: 'Tawk.to', type: 'live-chat', patterns: ['embed.tawk.to', 'tawk.to', 'tawk_api'] },
  { name: 'Olark', type: 'live-chat', patterns: ['olark.com', 'olark-chat', 'olark.identify'] },
  { name: 'Freshchat', type: 'live-chat', patterns: ['freshchat.com', 'wchat.freshchat.com'] },
  { name: 'HubSpot Chat', type: 'live-chat', patterns: ['hubspot.com/conversations', 'hubspotconversations'] },
  { name: 'Userlike', type: 'live-chat', patterns: ['userlike.com', 'userlike-widget'] },
  { name: 'Chatra', type: 'live-chat', patterns: ['chatra.io', 'chatra-widget'] },

  // Chatbot platforms
  { name: 'Botpress', type: 'chatbot', patterns: ['botpress.io', 'botpress-webchat', 'bp-widget'] },
  { name: 'Landbot', type: 'chatbot', patterns: ['landbot.io', 'landbot-widget'] },
  { name: 'ManyChat', type: 'chatbot', patterns: ['manychat.com', 'mcwidget.com'] },
  { name: 'Chatfuel', type: 'chatbot', patterns: ['chatfuel.com', 'chatfuel-widget'] },
  { name: 'Rasa', type: 'chatbot', patterns: ['rasa.com', 'rasa-webchat'] },
  { name: 'Ada', type: 'chatbot', patterns: ['ada.support', 'ada-chat'] },

  // AI-specific widgets
  { name: 'Voiceflow', type: 'ai-widget', patterns: ['voiceflow.com', 'vf-chat', 'voiceflow-widget'] },
  { name: 'Dialogflow', type: 'ai-widget', patterns: ['dialogflow.com', 'dialogflow-messenger'] },
  { name: 'OpenAI Widget', type: 'ai-widget', patterns: ['openai.com/widget', 'chatgpt-widget'] },
  { name: 'Claude Widget', type: 'ai-widget', patterns: ['anthropic.com/claude', 'claude-chat'] },
  { name: 'Gemini Widget', type: 'ai-widget', patterns: ['google.ai.dev', 'gemini-chat'] },
  { name: 'Custom ChatGPT', type: 'custom', patterns: ['gpt-3.5', 'gpt-4', 'openai-chat'] },
]

export function detectChatbots(html: string): ChatbotDetection[] {
  const htmlLower = html.toLowerCase()
  const seen = new Set<string>()
  const detections: ChatbotDetection[] = []

  for (const pattern of CHATBOT_PATTERNS) {
    const matches = pattern.patterns.filter(p => htmlLower.includes(p.toLowerCase()))
    if (matches.length > 0 && !seen.has(pattern.name)) {
      seen.add(pattern.name)
      detections.push({
        name: pattern.name,
        type: pattern.type,
        confidence: matches.length >= 2 ? 'HIGH' : 'MEDIUM',
        evidence: `Found: ${matches.join(', ')}`,
      })
    }
  }

  return detections
}
