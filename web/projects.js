import { resolveDemoSessionApp } from "/demo.js?v=1";

/**
 * Fleet Deck Dynamic Project & Squad Grouping (Open-Source Clean)
 *
 * Resolves projects dynamically via:
 *   1. Demo fixture catalog (`demo.js`)
 *   2. Server-provided `session.project_id` / `session.project_label` (or user config)
 *   3. Generic slug & session-name prefix grouping
 * Zero personal project names or hardcoded private app entries.
 */

export const APP_CATALOG = {
  "fleet-deck": { id: "fleet-deck", name: "Fleet Deck", shortName: "Fleet Deck", icon: "/apps/fleet-deck.svg?v=9", tint: "#7aa8ff" },
  vault: { id: "vault", name: "Vault", shortName: "Vault", icon: "/apps/fleet-deck.svg?v=9", tint: "#6cd3c5" },
  workspace: { id: "workspace", name: "Workspace", shortName: "Workspace", icon: "/apps/fleet-deck.svg?v=9", tint: "#8fb4d6" },
};

const TINT_RING = ["#e8a84a", "#8fb4d6", "#6cd3c5", "#ff846b", "#9370ff", "#8ec99b", "#6ec3ee", "#e2b857"];

function hashSlug(s) {
  let h = 2166136261 >>> 0;
  for (let i = 0; i < s.length; i += 1) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 16777619) >>> 0;
  }
  return h >>> 0;
}

function titleFromSlug(slug) {
  const clean = String(slug || "")
    .replace(/^\d{2}-/, "")
    .replace(/[_-]+/g, " ")
    .trim();
  if (!clean) return "Workspace";
  return clean.replace(/\b[a-z]/g, (ch) => ch.toUpperCase());
}

export function resolveSessionApp(session) {
  const demoHit = resolveDemoSessionApp(session);
  if (demoHit) {
    return {
      ...demoHit,
      id: demoHit.id || String(session?.project_id || session?.project_slug || "workspace"),
      name: demoHit.name || titleFromSlug(demoHit.id),
      shortName: demoHit.shortName || demoHit.name || "Workspace",
      tint: demoHit.tint || TINT_RING[hashSlug(demoHit.id || "") % TINT_RING.length],
    };
  }

  const explicitId = String(session?.project_id || session?.project_slug || "").trim().toLowerCase();
  const explicitLabel = String(session?.project_label || "").trim();
  if (explicitId) {
    const known = APP_CATALOG[explicitId];
    if (known) {
      return { ...known, name: explicitLabel || known.name, shortName: explicitLabel || known.shortName };
    }
    const label = explicitLabel || titleFromSlug(explicitId);
    return {
      id: explicitId,
      name: label,
      shortName: label,
      icon: "",
      tint: TINT_RING[hashSlug(explicitId) % TINT_RING.length],
    };
  }

  const name = String(session?.name || "").trim();
  const project = String(session?.project || "").trim();
  if (project) {
    const slug = project.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "") || "workspace";
    const known = APP_CATALOG[slug];
    if (known) return { ...known };
    const label = titleFromSlug(project);
    return {
      id: slug,
      name: label,
      shortName: label,
      icon: "",
      tint: TINT_RING[hashSlug(slug) % TINT_RING.length],
    };
  }

  const prefix = name.split("-")[0]?.trim().toLowerCase() || "";
  if (prefix && prefix.length >= 3 && prefix !== "session") {
    const label = titleFromSlug(prefix);
    return {
      id: prefix,
      name: label,
      shortName: label,
      icon: "",
      tint: TINT_RING[hashSlug(prefix) % TINT_RING.length],
    };
  }

  return { ...APP_CATALOG.workspace };
}

/**
 * Group all sessions by resolved project into sorted Project Docks / Squads.
 */
/** `stateOf(session)` is model.js's word for what a session is doing, so a row and its place in the list agree. */
export function groupSessionsByProject(sessions, stateOf, storyNames = []) {
  const storyRank = new Map((storyNames || []).map((n, i) => [String(n).toLowerCase(), i]));
  const map = new Map();

  for (const s of sessions || []) {
    const app = resolveSessionApp(s);
    const state = stateOf(s);
    let grp = map.get(app.id);
    if (!grp) {
      grp = {
        id: app.id,
        name: app.name,
        shortName: app.shortName || app.name,
        icon: app.icon || "",
        tint: app.tint || "#8fb4d6",
        all: [],
        active: [],
        quiet: [],
        storyMin: Infinity,
      };
      map.set(app.id, grp);
    }

    const item = { session: s, app, state };
    grp.all.push(item);

    const sr = storyRank.get(String(s.name || "").toLowerCase());
    if (sr !== undefined && sr < grp.storyMin) grp.storyMin = sr;

    // A row in the open always shows a state. Asleep or just finished, it waits in the fold, newest on top.
    (state === "quiet" || state === "ready" ? grp.quiet : grp.active).push(item);
  }

  // What needs him comes first. Everything else keeps its place: sessions start and stop working every few seconds,
  // and a list that reshuffles each time moves rows from under his thumb. One that waits out its limit stands last.
  const first = { asking: 0, signedOut: 1, cutOff: 1, stalled: 2 };
  const place = (i) => first[i.state] ?? (i.state === "limit" ? 4 : 3);
  const groups = Array.from(map.values());
  for (const g of groups) {
    g.active.sort((a, b) => place(a) - place(b) || String(a.session.name || "").localeCompare(String(b.session.name || "")));
    g.quiet.sort((a, b) => Number(b.session.last_active_at || 0) - Number(a.session.last_active_at || 0));
    g.needs = g.active.filter((i) => i.state in first).length;
  }
  groups.sort((a, b) => (a.storyMin === b.storyMin ? 0 : a.storyMin - b.storyMin) || b.needs - a.needs || b.all.length - a.all.length || a.name.localeCompare(b.name));

  const leadGroups = groups.filter((g) => g.active.length > 0);
  const quietGroups = groups.filter((g) => g.active.length === 0);
  return { groups, leadGroups, quietGroups };
}
