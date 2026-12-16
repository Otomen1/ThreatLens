const art = new Map([
  ["active_exploitation", "active-exploitation"], ["supply_chain", "supply-chain"],
  ["threat_actor", "threat-actor"], ["phishing", "phishing"], ["scam", "scam"],
  ["malware", "malware"], ["ransomware", "ransomware"], ["vulnerability", "cve-patches"],
  ["breach", "data-breach"], ["advisory", "official-advisory"], ["research", "research"],
  ["data_leak", "data-leak"], ["campaign", "campaign"], ["policy_updates", "policy-updates"],
  ["security_news", "security-news"],
]);

// Illustration only. Keep the publisher's topic and all filtering semantics intact.
export function newsArt({ topic, title }: { topic: string; title: string }) {
  if (/\b(?:data leak(?:s|ed)?|leaked (?:data|records|credentials)|exposed database)\b/i.test(title)) return "data-leak";
  if (topic === "research" || !art.has(topic)) {
    if (/\bcampaigns?\b/i.test(title)) return "campaign";
    if (/\b(?:policy|regulation|legislation|compliance)\b/i.test(title)) return "policy-updates";
    if (/\b(?:security|cybersecurity) (?:news|roundup|update)\b/i.test(title)) return "security-news";
  }
  return art.get(topic) ?? "general-news";
}
