// SPDX-License-Identifier: AGPL-3.0-only
// The cluster card on Cluster overview: the cluster's crest beside what it is made of.
import { memo, useMemo, useState, type CSSProperties } from "react";
import { IconShare } from "../../icons";
import { Button } from "@ui-sdk/react/button";
import { allows, clusterPlace } from "../../access";
import { cardSpecs, clusterCardFacts, type ClusterCardFacts } from "../../cluster-card-model";
import { crestLayers, paletteFor } from "../../cluster-crest";
import type { ShellContext } from "../../shell-types";
import { ShareClusterModal } from "./ShareClusterModal";
import "./cluster-card.css";

// A large cluster has thousands of facets, so the crest redraws only when the facts change.
const Crest = memo(function Crest({ facts }: { facts: ClusterCardFacts }) {
  return (
    <svg className="cluster-crest" viewBox="-100 -100 200 200" role="img" aria-label={`Crest of ${facts.name}`}>
      {crestLayers(facts.id, facts.hosts).map(({ key, shapes }, i) => (
        <g key={key} style={{ "--step": Math.min(i, 10) } as CSSProperties}>
          {shapes.map(({ points, fill = "none", stroke, width, dash }, j) => (
            <polygon key={j} points={points.map(([x, y]) => `${x.toFixed(2)},${y.toFixed(2)}`).join(" ")}
              fill={fill} stroke={stroke} strokeWidth={width} strokeDasharray={dash} strokeLinejoin="round" />
          ))}
        </g>
      ))}
    </svg>
  );
});

export function ClusterCard({ ctx, clusterID }: { ctx: ShellContext; clusterID: string }) {
  const { data, unavailable } = ctx;
  const [sharing, setSharing] = useState(false);
  const report = allows(ctx.access, "app.read", clusterPlace(data, clusterID)) ? ctx.apps?.reports?.[clusterID] : undefined;
  const facts = useMemo(() => {
    const cluster = data.clusters.find((c) => c.id === clusterID);
    return cluster && clusterCardFacts(cluster, data, unavailable, report);
  }, [data, clusterID, unavailable, report]);
  if (!facts?.hosts.length) return null;

  const { ground, raised, metal, ink, muted, gems } = paletteFor(facts.id);
  const colours = { "--ground": ground, "--raised": raised, "--metal": metal, "--ink": ink, "--muted": muted, "--accent": gems[1] };
  return (
    <section className="cluster-card" style={colours as CSSProperties} aria-label={`${facts.name} card`}>
      <Crest key={facts.id} facts={facts} />
      <div className="cluster-card-body">
        <header>
          <h2>{facts.name}</h2>
          <p data-attention={!facts.healthy || undefined}>{facts.state}</p>
          <Button className="cluster-card-share" onClick={() => setSharing(true)}>
            <IconShare size={16} aria-hidden="true" />
            Share
          </Button>
        </header>
        <dl>
          {cardSpecs(facts, true).map(([label, value]) => (
            <div key={label}><dt>{label}</dt><dd>{value}</dd></div>
          ))}
          {facts.guests.length > 0 && (
            <div>
              <dt>Guests</dt>
              <dd className="cluster-card-guests">
                {facts.guests.map(({ name, logo, count }) => (
                  <span key={name}>{logo && <img src={logo} alt="" />}{count} {name}</span>
                ))}
              </dd>
            </div>
          )}
        </dl>
      </div>
      <ShareClusterModal facts={facts} opened={sharing} onClose={() => setSharing(false)} />
    </section>
  );
}
