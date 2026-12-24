import { useState } from "react";
import type { DetectionVersionSnapshot } from "@/lib/detectionVersioning";
import { detectionSeverityLabel } from "@/lib/detection";

export function VersionCompare({ versions, download }: {
  versions: DetectionVersionSnapshot[];
  download: (version: number, content: string) => void;
}) {
  const [left, setLeft] = useState(Math.max(0, versions.length - 2));
  const [right, setRight] = useState(versions.length - 1);
  if (!versions.length) return <p>No saved revisions yet. Changes will appear here after you save.</p>;
  const first = versions[left], second = versions[right];
  const changes = ([
    ["Mapping", "mapping_profile"], ["Mapping version", "mapping_version"],
    ["Engine", "engine_version"], ["Severity", "severity"], ["Status", "review_status"],
    ["Note", "review_note"], ["Excluded", "excluded"], ["Rule text", "content"],
  ] as const).filter(([,key]) => first[key] !== second[key]);
  function display(value: unknown, key: string) {
    if (value == null) return "Not recorded";
    if (key === "severity" && typeof value === "number") return detectionSeverityLabel(value);
    return String(value) || "None";
  }
  return <section className="version-compare">
    <h3>Compare versions</h3>
    <div className="version-pair">{[left,right].map((selected,index) => {
      const item = versions[selected];
      return <div key={index}>
        <select aria-label={index ? "Second version" : "First version"} value={selected}
          onChange={event => (index ? setRight : setLeft)(Number(event.target.value))}>
          {versions.map((version,i) => <option key={i} value={i}>v{version.version}</option>)}
        </select>
        <small>{item.created_at ? new Date(item.created_at).toLocaleString() : "Original snapshot"} · {item.reviewer || "No reviewer"}</small>
        {item.approved && <small>Approved · locked</small>}
        <button type="button" onClick={() => download(item.version,item.content)}>Export v{item.version}</button>
      </div>;
    })}</div>
    <p role="status">{changes.length} differences in recorded fields</p>
    {changes.map(([name,key]) => <div key={key} className="version-change">
      <strong>{name}</strong>
      <pre>v{first.version} − {display(first[key],key)}</pre>
      <pre>v{second.version} + {display(second[key],key)}</pre>
    </div>)}
  </section>;
}
