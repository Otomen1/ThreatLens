import { existsSync } from "node:fs";
import { expect, it } from "vitest";
import { newsArt } from "./newsArt";
import { NEWS_TOPICS } from "./newsFeed";

it("covers the feed taxonomy and supplementary artwork with local images", () => {
  const topics = [...NEWS_TOPICS, "campaign", "data_leak", "security_news", "policy_updates", "unknown"];
  const slugs = topics.map(topic => newsArt({ topic, title: "Sample" }));
  expect(new Set(slugs).size).toBe(16);
  for (const slug of slugs) expect(existsSync("public/daybreak/topics/" + slug + ".webp")).toBe(true);
});

it("distinguishes leak artwork and preserves specific topics", () => {
  expect(newsArt({ topic: "breach", title: "Data leak reported" })).toBe("data-leak");
  expect(newsArt({ topic: "phishing", title: "A phishing campaign" })).toBe("phishing");
  expect(newsArt({ topic: "research", title: "A new campaign" })).toBe("campaign");
  expect(newsArt({ topic: "../other", title: "News" })).toBe("general-news");
});
