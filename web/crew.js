import { animNowSec, isClockPaused, nowSec as demoNowSec } from "/demo.js?v=1";

/**
 * Fleet Deck Crew Character Engine
 *
 * Three cohesive 2D cel-shaded characters in Fleet's Ember design language:
 *   - Claude ("ember"): Plump tangerine mochi ghost on 5 undulating feet (from Video 2 Ember)
 *   - Codex ("cloud"): Billowy sky-azure cumulus cloud spirit with Ember's cel/halftone/eyes
 *   - Antigravity ("wave"): Buoyant arched aurora-blue wave crest embodying AGY's wave icon
 *
 * Modes:
 *   - Flowy animations (default): Single IntersectionObserver-gated rAF loop with nonlinear arcs,
 *     tapered working smear trails, jelly bounce landings, drifting halftone, and 50ms/80ms blinks.
 *   - Motion off: Zero rAF loop; renders once in crisp basic flat cel style.
 */

export function hashString(str) {
  let h = 2166136261 >>> 0;
  const s = String(str || "crew");
  for (let i = 0; i < s.length; i += 1) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 16777619) >>> 0;
  }
  return h >>> 0;
}

export function speciesForSession(session) {
  const cli = String(session?.cli || "").trim().toLowerCase();
  if (cli === "claude" || cli.startsWith("claude")) return "ember";
  if (cli === "codex" || cli.startsWith("codex")) return "cloud";
  if (cli === "agy" || cli.startsWith("agy") || cli.startsWith("antigravity")) return "wave";
  const acc = String(session?.account || "").trim().toLowerCase();
  if (acc.startsWith("codex") || /\bcodex\b/.test(acc)) return "cloud";
  if (acc.startsWith("agy") || /\b(agy|antigravity)\b/.test(acc)) return "wave";
  return "ember";
}

export function propForSession(session) {
  const role = String(session?.role || "").toLowerCase();
  const hay = `${session?.name || ""} ${session?.project_id || ""} ${session?.project_label || ""} ${session?.project || ""}`.toLowerCase(); // never the folder: a phone is not told it
  if (role === "director") return "wand";
  if (/(video|film|lyric|render|cut|scene|cinema|studio|media)/.test(hay)) return "clapper";
  if (/(trip|travel|map|route|planner|compass)/.test(hay)) return "compass";
  if (/(lang|vocab|docs|book|guide|study|read)/.test(hay)) return "book";
  if (/(game|sim|physics|3d|shader|canvas)/.test(hay)) return "disc";
  if (/(fleet|migrator|server|bot|daemon|infra|api|vault|core)/.test(hay)) return "wrench";
  return "none";
}

export function getCrewVisualState(session, hasOpenBrief = false) {
  if (
    hasOpenBrief ||
    Boolean(session?.pending_question) ||
    session?.state === "blocked:dialog" ||
    session?.state === "blocked:auth" ||
    Boolean(session?.blocked_auth)
  ) {
    return "attention";
  }
  if (session?.state === "stalled" || Boolean(session?.stalled)) {
    return "stalled";
  }
  if (session?.state === "working" || session?.state === "busy") return "working";
  if (session?.is_quiet === true) return "sleeping";
  const idleSec = Number(session?.idle_seconds);
  if (Number.isFinite(idleSec) && idleSec > 1500) return "sleeping";
  const lastAt = Number(session?.last_active_at || session?.last_output_at || session?.started_at || 0);
  if (lastAt > 0 && demoNowSec() - lastAt > 1500) return "sleeping";
  if (session?.state === "idle+bg") return "idle-bg";
  return "idle";
}

export function isFlowyMotionEnabled() {
  if (typeof document !== "undefined") {
    return document.documentElement.getAttribute("data-motion") !== "off";
  }
  return true;
}

const SPECIES_THEME = {
  ember: {
    body: "#FF9548",
    shade: "#D64E2A",
    light: "rgba(255, 226, 188, 0.88)",
    line: "#4A1608",
    eye: "#0E0605",
    dots: "rgba(255, 226, 188, 0.80)",
    glow: "rgba(255, 148, 72, 0.28)",
  },
  cloud: {
    body: "#4AA2FF",
    shade: "#225FD2",
    light: "rgba(220, 243, 255, 0.90)",
    line: "#0B224A",
    eye: "#08142C",
    dots: "rgba(220, 243, 255, 0.82)",
    glow: "rgba(74, 162, 255, 0.26)",
  },
  wave: {
    body: "#2B84FF",
    shade: "#1450C8",
    light: "rgba(218, 242, 255, 0.86)",
    line: "#0A1D42",
    eye: "#07122B",
    dots: "rgba(218, 242, 255, 0.82)",
    glow: "rgba(56, 178, 255, 0.28)",
  },
};

function buildEmberPath(w, h, t, flowy) {
  const path = new Path2D();
  const r = w / 2;
  const feetY = 0;
  path.moveTo(-r, feetY - h * 0.26);
  path.bezierCurveTo(-r, -h * 1.08, r, -h * 1.08, r, feetY - h * 0.26);
  for (let i = 0; i < 5; i += 1) {
    const x0 = r - (i * w) / 5;
    const x1 = r - ((i + 1) * w) / 5;
    const wave = flowy ? 0.032 * Math.sin(t * 5.4 + i * 1.28) : 0;
    const drop = h * (0.11 + wave);
    path.bezierCurveTo(x0, feetY + drop, x1, feetY + drop, x1, feetY - h * 0.08);
  }
  path.closePath();
  return path;
}

function buildCloudPath(w, h, t, flowy) {
  const path = new Path2D();
  const r = w / 2;
  const feetY = 0;
  // Left shoulder cumulus lobe -> plump center dome -> right higher shoulder lobe
  path.moveTo(-r * 1.02, feetY - h * 0.22);
  path.bezierCurveTo(-r * 1.12, -h * 0.56, -r * 0.78, -h * 0.86, -r * 0.44, -h * 0.76);
  path.bezierCurveTo(-r * 0.34, -h * 1.12, r * 0.36, -h * 1.14, r * 0.46, -h * 0.78);
  path.bezierCurveTo(r * 0.84, -h * 0.86, r * 1.12, -h * 0.54, r * 1.02, feetY - h * 0.22);
  // Four rolling cloud puffs across the bottom hem
  const puffs = 4;
  const span = r * 2.04;
  for (let i = 0; i < puffs; i += 1) {
    const x0 = r * 1.02 - (i * span) / puffs;
    const x1 = r * 1.02 - ((i + 1) * span) / puffs;
    const xm = (x0 + x1) * 0.5;
    const swell = flowy ? 0.028 * Math.sin(t * 4.4 + i * 1.55) : 0;
    const dip = h * (0.13 + swell);
    path.quadraticCurveTo(xm, feetY + dip, x1, feetY - h * 0.06);
  }
  path.closePath();
  return path;
}

function buildWavePath(w, h, t, flowy) {
  const path = new Path2D();
  const r = w / 2;
  const feetY = 0;
  const flutterL = flowy ? h * 0.032 * Math.sin(t * 4.0) : 0;
  const flutterR = flowy ? h * 0.032 * Math.sin(t * 4.0 + 1.4) : 0;
  const archLift = flowy ? h * 0.02 * Math.cos(t * 3.2) : 0;

  // Classic Antigravity arched wave crest: smooth rounded apex flaring to two buoyant wave tips
  path.moveTo(-r * 1.04, feetY - h * 0.03 + flutterL);
  path.bezierCurveTo(-r * 0.92, -h * 0.44, -r * 0.60, -h * 1.05, 0, -h * 1.05);
  path.bezierCurveTo(r * 0.60, -h * 1.05, r * 0.92, -h * 0.44, r * 1.04, feetY - h * 0.03 + flutterR);
  // Right wave tip curve -> rounded concave zero-gravity arch underneath -> left wave tip
  path.bezierCurveTo(r * 0.90, feetY + h * 0.13 + flutterR, r * 0.66, feetY + h * 0.09, r * 0.50, feetY - h * 0.07);
  path.bezierCurveTo(r * 0.30, feetY - h * 0.27 + archLift, -r * 0.30, feetY - h * 0.27 + archLift, -r * 0.50, feetY - h * 0.07);
  path.bezierCurveTo(-r * 0.66, feetY + h * 0.09, -r * 0.90, feetY + h * 0.13 + flutterL, -r * 1.04, feetY - h * 0.03 + flutterL);
  path.closePath();
  return path;
}

function drawArmNub(ctx, x, y, rx, ry, rot, fill, lineCol, lineW) {
  ctx.save();
  ctx.translate(x, y);
  ctx.rotate(rot);
  ctx.fillStyle = fill;
  ctx.strokeStyle = lineCol;
  ctx.lineWidth = lineW;
  ctx.beginPath();
  ctx.ellipse(0, 0, rx, ry, 0, 0, Math.PI * 2);
  ctx.fill();
  ctx.stroke();
  ctx.restore();
}

function drawPropAtTip(ctx, prop, x, y, angle, lineCol, s) {
  if (!prop || prop === "none") return;
  ctx.save();
  ctx.translate(x, y);
  ctx.rotate(angle);
  ctx.lineCap = "round";
  ctx.lineJoin = "round";
  const lw = Math.max(1.3, 1.5 * s);
  if (prop === "wand") {
    ctx.strokeStyle = lineCol;
    ctx.lineWidth = lw;
    ctx.beginPath();
    ctx.moveTo(0, 2 * s);
    ctx.lineTo(0, -8.5 * s);
    ctx.stroke();
    ctx.fillStyle = "#FFD859";
    ctx.beginPath();
    ctx.arc(0, -9.5 * s, 2.7 * s, 0, Math.PI * 2);
    ctx.fill();
    ctx.stroke();
  } else if (prop === "clapper") {
    ctx.fillStyle = "#262A36";
    ctx.strokeStyle = lineCol;
    ctx.lineWidth = lw;
    ctx.beginPath();
    ctx.roundRect(-4.2 * s, -6 * s, 8.4 * s, 6.4 * s, 1.5 * s);
    ctx.fill();
    ctx.stroke();
    ctx.fillStyle = "#FFD65C";
    ctx.fillRect(-3.4 * s, -5.2 * s, 6.8 * s, 1.9 * s);
  } else if (prop === "compass") {
    ctx.fillStyle = "#FF8B52";
    ctx.strokeStyle = lineCol;
    ctx.lineWidth = lw;
    ctx.beginPath();
    ctx.arc(0, -4.5 * s, 4.1 * s, 0, Math.PI * 2);
    ctx.fill();
    ctx.stroke();
    ctx.fillStyle = "#FFF7EA";
    ctx.beginPath();
    ctx.arc(0, -4.5 * s, 1.6 * s, 0, Math.PI * 2);
    ctx.fill();
  } else if (prop === "book") {
    ctx.fillStyle = "#9EE6C4";
    ctx.strokeStyle = lineCol;
    ctx.lineWidth = lw;
    ctx.beginPath();
    ctx.roundRect(-4 * s, -6.5 * s, 8 * s, 6.2 * s, 1.4 * s);
    ctx.fill();
    ctx.stroke();
    ctx.beginPath();
    ctx.moveTo(0, -6 * s);
    ctx.lineTo(0, -0.8 * s);
    ctx.stroke();
  } else if (prop === "disc") {
    ctx.fillStyle = "#FF6E8A";
    ctx.strokeStyle = lineCol;
    ctx.lineWidth = lw;
    ctx.beginPath();
    ctx.ellipse(0, -3.5 * s, 5 * s, 2.4 * s, -0.25, 0, Math.PI * 2);
    ctx.fill();
    ctx.stroke();
  } else if (prop === "wrench") {
    ctx.strokeStyle = "#C7D8EE";
    ctx.lineWidth = 2.6 * s;
    ctx.beginPath();
    ctx.moveTo(0, 1.5 * s);
    ctx.lineTo(0, -6.5 * s);
    ctx.stroke();
    ctx.strokeStyle = lineCol;
    ctx.lineWidth = 1.1 * s;
    ctx.beginPath();
    ctx.arc(0, -7.8 * s, 2.4 * s, 0.4, Math.PI * 1.9);
    ctx.stroke();
  }
  ctx.restore();
}

function drawHalftoneDots(ctx, w, h, species, dotsColor, t) {
  const r = w / 2;
  ctx.fillStyle = dotsColor;
  const cell = Math.max(2.6, w / 11.5);
  const driftX = species === "cloud" ? t * 1.6 : t * 0.9;
  const driftY = species === "wave" ? t * 1.7 : -t * 0.7;
  for (let row = 0, yy = -h * 0.92; yy < h * 0.14; yy += cell, row += 1) {
    for (let xx = -r * 1.05; xx < r * 1.05; xx += cell) {
      const f =
        0.5 +
        0.5 *
          Math.sin(xx * 0.085 + yy * 0.05 + driftX) *
          Math.cos(yy * 0.095 - driftY);
      const radius = cell * 0.34 * Math.max(0, (f - 0.56) / 0.44);
      if (radius < 0.38) continue;
      const offsetX = (row % 2) * cell * 0.5;
      ctx.beginPath();
      ctx.arc(xx + offsetX, yy, radius, 0, Math.PI * 2);
      ctx.fill();
    }
  }
}

function drawSinglePose(ctx, { species, state, prop, pal, w, h, x, y, squash, rot, stretch, angle, lookX, lookY, blink, t, flowy, alpha, drawArmProps = true, calm = false }) {
  const r = w / 2;
  const lineW = Math.max(1.85, w * 0.056);
  const sw = w / Math.sqrt(Math.max(0.65, squash));
  const sh = h * squash;
  const sr = sw / 2;

  ctx.save();
  ctx.globalAlpha = alpha;
  ctx.translate(x, y);

  if (rot) {
    ctx.translate(0, -sh * 0.45);
    ctx.rotate(rot);
    ctx.translate(0, sh * 0.45);
  }

  if (stretch && stretch !== 1) {
    ctx.translate(0, -sh * 0.48);
    ctx.rotate(angle);
    ctx.scale(stretch, 1 / Math.sqrt(stretch));
    ctx.rotate(-angle);
    ctx.translate(0, sh * 0.48);
  }

  // Asynchronous trailing side arm nubs (drawn just behind body outline)
  const wavePhase = flowy ? Math.sin(t * 7.2) : 0;
  const workSwing = flowy && state === "working" ? 0.35 * Math.sin(t * 5.2) : 0;
  const leftNubY = -sh * 0.36 + (flowy ? 0.9 * Math.sin(t * 3.1 - 0.06) : 0);
  const rightNubY =
    state === "attention"
      ? -sh * 0.54 + (flowy ? -2.2 * Math.abs(Math.sin(t * 4.8)) : -sh * 0.06)
      : -sh * 0.36 + (flowy ? 0.9 * Math.sin(t * 3.1 - 0.14) : 0);
  const leftRot = -0.34 + workSwing;
  const rightRot = state === "attention" ? -0.95 + wavePhase * 0.42 : 0.34 - workSwing;

  drawArmNub(ctx, -sr * 0.98, leftNubY, sr * 0.22, sh * 0.19, leftRot, pal.body, pal.line, lineW);
  drawArmNub(ctx, sr * 0.98, rightNubY, sr * 0.22, sh * 0.19, rightRot, pal.shade, pal.line, lineW);

  // Main silhouette path
  const body =
    species === "cloud"
      ? buildCloudPath(sw, sh, t, flowy)
      : species === "wave"
        ? buildWavePath(sw, sh, t, flowy)
        : buildEmberPath(sw, sh, t, flowy);

  ctx.fillStyle = pal.body;
  ctx.fill(body);

  if (flowy) {
    ctx.save();
    ctx.clip(body);

    // Lower-right cel shadow band
    ctx.fillStyle = pal.shade;
    ctx.beginPath();
    if (species === "wave") {
      ctx.ellipse(sr * 0.78, -sh * 0.14, sr * 0.72, sh * 0.78, 0.18, 0, Math.PI * 2);
    } else {
      ctx.ellipse(sr * 0.92, -sh * 0.22, sr * 0.72, sh * 0.92, 0, 0, Math.PI * 2);
    }
    ctx.fill();

    // Antigravity signature colorful aurora crest (only inside upper dome of wave character)
    if (species === "wave") {
      const aurL = ctx.createRadialGradient(-sr * 0.26, -sh * 0.84, 0, -sr * 0.26, -sh * 0.84, sr * 0.62);
      aurL.addColorStop(0, "rgba(76, 224, 130, 0.92)");
      aurL.addColorStop(1, "rgba(76, 224, 130, 0)");
      ctx.fillStyle = aurL;
      ctx.fillRect(-sr * 1.1, -sh * 1.2, sw * 1.1, sh * 0.75);

      const aurC = ctx.createRadialGradient(0.02 * sr, -sh * 0.96, 0, 0.02 * sr, -sh * 0.96, sr * 0.56);
      aurC.addColorStop(0, "rgba(255, 174, 48, 0.95)");
      aurC.addColorStop(1, "rgba(255, 174, 48, 0)");
      ctx.fillStyle = aurC;
      ctx.fillRect(-sr * 1.1, -sh * 1.2, sw * 1.1, sh * 0.75);

      const aurR = ctx.createRadialGradient(sr * 0.34, -sh * 0.80, 0, sr * 0.34, -sh * 0.80, sr * 0.52);
      aurR.addColorStop(0, "rgba(247, 86, 72, 0.92)");
      aurR.addColorStop(1, "rgba(247, 86, 72, 0)");
      ctx.fillStyle = aurR;
      ctx.fillRect(-sr * 1.1, -sh * 1.2, sw * 1.1, sh * 0.75);
    } else {
      // Upper-left crown cel highlight band (Ember & Blue Cloud)
      ctx.fillStyle = pal.light;
      ctx.beginPath();
      ctx.ellipse(-sr * 0.22, -sh * 0.80, sr * 0.58, sh * 0.26, -0.18, 0, Math.PI * 2);
      ctx.fill();
    }

    // Organic drifting halftone dots (Ember's signature main style)
    if (!calm) drawHalftoneDots(ctx, sw, sh, species, pal.dots, t);
    ctx.restore();
  } else if (species === "wave") {
    // Reduced / Flat mode: clean flat two-tone wave crest band (no radial glow or halftone)
    ctx.save();
    ctx.clip(body);
    ctx.fillStyle = "#FF9E2C";
    ctx.beginPath();
    ctx.ellipse(0, -sh * 0.92, sr * 0.52, sh * 0.22, 0, 0, Math.PI * 2);
    ctx.fill();
    ctx.restore();
  }

  // Warm/deep colored ink outline
  ctx.lineWidth = lineW;
  ctx.lineJoin = "round";
  ctx.lineCap = "round";
  ctx.strokeStyle = pal.line;
  ctx.stroke(body);

  // Crown glossy specular bean (only in Ember's full main cel style; omitted in basic flat style)
  if (flowy) {
    ctx.fillStyle = "rgba(255, 255, 255, 0.90)";
    ctx.beginPath();
    ctx.ellipse(sr * 0.34, -sh * 0.79, sr * 0.19, sh * 0.075, 0.52, 0, Math.PI * 2);
    ctx.fill();
    ctx.beginPath();
    ctx.arc(sr * 0.58, -sh * 0.67, Math.max(1.0, sr * 0.055), 0, Math.PI * 2);
    ctx.fill();
  }

  // Eyes A ("glossy") — eyes lead face center slightly
  const eyeCenterY = species === "wave" ? -sh * 0.57 : -sh * 0.49;
  const eyeSpacing = species === "wave" ? sr * 0.28 : sr * 0.35;
  const gx = lookX * sr * 0.10;
  const gy = lookY * sh * 0.05;

  if (state === "sleeping") {
    ctx.strokeStyle = pal.eye;
    ctx.lineWidth = Math.max(1.7, sw * 0.056);
    ctx.lineCap = "round";
    for (const s of [-1, 1]) {
      const ex = s * eyeSpacing + gx * 0.4;
      const ey = eyeCenterY + 1.4;
      ctx.beginPath();
      ctx.moveTo(ex - sr * 0.14, ey);
      ctx.quadraticCurveTo(ex, ey + sh * 0.09, ex + sr * 0.14, ey);
      ctx.stroke();
    }
  } else {
    const open = Math.max(0.08, 1 - blink);
    const rx = sr * (state === "attention" ? 0.14 : 0.128);
    const focusRatio = state === "working" ? 0.86 : state === "attention" ? 1.08 : 1.0;
    const ry = sh * 0.168 * focusRatio * open;
    const yOff = sh * 0.168 * (1 - open) * 0.45;
    for (const s of [-1, 1]) {
      const ex = s * eyeSpacing + gx;
      const ey = eyeCenterY + gy + yOff;
      ctx.fillStyle = pal.eye;
      ctx.beginPath();
      ctx.ellipse(ex, ey, rx, ry, 0, 0, Math.PI * 2);
      ctx.fill();
      if (blink < 0.55) {
        ctx.fillStyle = "#FFFFFF";
        ctx.beginPath();
        ctx.ellipse(ex - rx * 0.30, ey - ry * 0.34, Math.max(1.0, rx * 0.34), Math.max(1.0, rx * 0.30), -0.2, 0, Math.PI * 2);
        ctx.fill();
        ctx.fillStyle = "rgba(255,255,255,0.88)";
        ctx.beginPath();
        ctx.arc(ex + rx * 0.28, ey + ry * 0.36, Math.max(0.7, rx * 0.15), 0, Math.PI * 2);
        ctx.fill();
      }
    }
  }

  // Subtle prop held ONLY at the outer arm-nub tip (never emerging from head/crown)
  if (drawArmProps && prop && prop !== "none") {
    const tipX = sr * 1.15;
    const tipY = rightNubY - sh * 0.03;
    const tipAngle = state === "attention" ? -0.35 + wavePhase * 0.25 : 0.18 + (flowy ? 0.08 * Math.sin(t * 3.1) : 0);
    drawPropAtTip(ctx, prop, tipX, tipY, tipAngle, pal.line, w / 34);
  }

  ctx.restore();
}

/** Up to this size a character is its body, its face and the one thing it holds. Specks, trails and texture only make
 *  a row's edge noisy, so they start above it, and the body takes the room they leave. */
const CALM_SIZE = 40;

export function drawCharacterCanvas(canvas, spec, nowSec) {
  if (!canvas) return;
  const ctx = canvas.getContext("2d");
  if (!ctx) return;

  const size = Number(spec.size || 54);
  const calm = size <= CALM_SIZE;
  const dpr = Math.min(2.5, window.devicePixelRatio || 1);
  const wantW = Math.round(size * dpr);
  const wantH = Math.round(size * dpr);
  if (canvas.width !== wantW || canvas.height !== wantH) {
    canvas.width = wantW;
    canvas.height = wantH;
  }

  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, size, size);

  const species = spec.species || "ember";
  const state = spec.vstate || "idle";
  const prop = spec.prop || "none";
  const pal = SPECIES_THEME[species] || SPECIES_THEME.ember;
  const flowy = typeof spec.forceFlowy === "boolean" ? spec.forceFlowy : isFlowyMotionEnabled();
  const phase = Number(spec.phase || 0);
  const t = flowy ? nowSec + phase : 0;

  const baseW = size * (calm ? 0.68 : 0.6);
  const baseH = baseW * 0.86;
  const baseX = size * 0.5;
  const baseY = size * 0.82;

  // Ambient aura & soft ground shadow
  const shadowY = size * 0.875;
  if (state === "attention" && !calm) {
    const pulse = flowy ? 0.5 + 0.5 * Math.sin(t * 4.5) : 0.6;
    ctx.strokeStyle = `rgba(240, 184, 72, ${(0.35 + 0.4 * pulse).toFixed(2)})`;
    ctx.lineWidth = Math.max(1.5, size * 0.034);
    ctx.beginPath();
    ctx.ellipse(baseX, shadowY, baseW * (0.48 + 0.06 * pulse), baseH * 0.14, 0, 0, Math.PI * 2);
    ctx.stroke();
  }

  // Kinematics per state (flowy vs flat)
  let dx = 0;
  let dy = 0;
  let squash = state === "sleeping" ? 0.90 : 1.0;
  let rot = 0;
  let stretch = 1.0;
  let angle = 0;
  let lookX = 0;
  let lookY = 0;
  let blink = 0;

  if (flowy) {
    // Rapid natural 50ms shut / 80ms open blinks every ~3.8s
    const cycle = t % 3.9;
    if (cycle > 3.74) {
      const b = (cycle - 3.74) / 0.16;
      blink = b < 0.38 ? b / 0.38 : Math.max(0, 1 - (b - 0.38) / 0.62);
    }

    if (state === "working") {
      // Nonlinear figure-8 / swoop arc + smear along velocity
      const omega = 2.6;
      const px = 2.8 * Math.cos(omega * t);
      const py = -2.2 + 1.5 * Math.sin(omega * 2 * t);
      const vx = -2.8 * omega * Math.sin(omega * t);
      const vy = 1.5 * omega * 2 * Math.cos(omega * 2 * t);
      dx = px;
      dy = py;
      rot = vx * 0.012;
      stretch = 1.0 + Math.min(0.11, Math.hypot(vx, vy) * 0.0085);
      angle = Math.atan2(vy, vx);
      squash = 1.01 + 0.03 * Math.sin(t * 5.2);
      lookX = Math.max(-1, Math.min(1, vx * 0.12));
      lookY = Math.max(-0.5, Math.min(0.5, vy * 0.04));
    } else if (state === "attention") {
      // Periodic anticipation squash -> hop -> damped jelly settle
      const c = (t * 0.95) % 2.4;
      if (c < 0.25) {
        const u = Math.sin((c / 0.25) * Math.PI * 0.5);
        squash = 1 - 0.12 * u;
        dy = 1.4 * u;
      } else if (c < 0.85) {
        const u = (c - 0.25) / 0.60;
        const arc = Math.sin(u * Math.PI);
        dy = -baseH * 0.19 * arc;
        squash = 1 + 0.13 * Math.sin(u * Math.PI);
      } else {
        const dt = c - 0.85;
        squash = 1 + 0.11 * Math.cos(14 * dt) * Math.exp(-4.6 * dt);
      }
      lookX = 0.25 * Math.sin(t * 2.1);
      lookY = -0.15;
    } else if (state === "stalled") {
      // Worried gentle tilt + soft pulse
      rot = -0.09 + 0.03 * Math.sin(t * 2.4);
      dy = 0.8 + 0.5 * Math.sin(t * 2.4);
      squash = 0.96 + 0.015 * Math.cos(t * 2.4);
      lookX = 0.28 * Math.sin(t * 1.3);
      lookY = 0.2;
    } else if (state === "sleeping") {
      const breath = Math.sin(t * 1.15);
      squash = 0.89 + 0.025 * breath;
      dy = 1.8;
    } else {
      // Idle: buoyant float + eyes lead, body follows tilt
      dy = -1.7 * Math.sin(t * 2.2) - (species === "wave" ? 1.2 : 0);
      squash = 1.0 + 0.025 * Math.cos(t * 2.2);
      lookX = 0.72 * Math.sin(t * 0.85);
      lookY = 0.18 * Math.cos(t * 0.6);
      rot = 0.035 * Math.sin(t * 0.85 - 0.35);
    }
  } else if (state === "working") {
    rot = 0.05;
    lookX = 0.45;
  } else if (state === "attention") {
    dy = -1.2;
  } else if (state === "stalled") {
    rot = -0.09;
    dy = 0.8;
  } else if (state === "sleeping") {
    dy = 1.5;
  }

  // Soft contact shadow directly under character (shrinks cleanly when hopping)
  const heightLift = Math.max(0, -dy);
  const shScale = Math.max(0.65, 1 - heightLift * 0.035);
  ctx.fillStyle = "rgba(4, 8, 22, 0.34)";
  ctx.beginPath();
  ctx.ellipse(baseX + dx * 0.7, shadowY, baseW * 0.39 * shScale, baseH * 0.095 * shScale, 0, 0, Math.PI * 2);
  ctx.fill();

  if (!calm && (state === "stalled" || state === "attention")) {
    ctx.strokeStyle = state === "stalled" ? "rgba(255, 122, 89, 0.78)" : "rgba(240, 180, 76, 0.78)";
    ctx.lineWidth = Math.max(1.4, size * 0.035);
    ctx.beginPath();
    ctx.ellipse(baseX + dx * 0.6, shadowY, baseW * 0.45, baseH * 0.115, 0, 0, Math.PI * 2);
    ctx.stroke();
  }

  // Zero-gravity azure pearl motes floating inside Antigravity Wave's arch (clear of ground ring)
  if (species === "wave" && state !== "sleeping" && !calm) {
    const moteBob = flowy ? Math.sin(t * 2.8) * 1.3 : 0;
    ctx.fillStyle = "#5CC8FF";
    ctx.strokeStyle = pal.line;
    ctx.lineWidth = Math.max(1.2, baseW * 0.04);
    ctx.beginPath();
    ctx.arc(baseX + dx * 0.6, baseY - baseH * 0.06 + moteBob, Math.max(1.6, size * 0.036), 0, Math.PI * 2);
    ctx.fill();
    ctx.stroke();
  }

  // Working tapered cel smear echoes along motion velocity (Ember signature)
  if (flowy && state === "working" && !calm) {
    for (let k = 2; k >= 1; k -= 1) {
      const lag = t - k * 0.055;
      const sx = 2.8 * Math.cos(2.6 * lag);
      const sy = -2.2 + 1.5 * Math.sin(5.2 * lag);
      drawSinglePose(ctx, {
        species,
        state,
        prop: "none",
        pal,
        w: baseW * (1 - k * 0.05),
        h: baseH * (1 - k * 0.05),
        x: baseX + sx,
        y: baseY + sy,
        squash,
        rot,
        stretch: stretch * (1 + k * 0.04),
        angle,
        lookX,
        lookY,
        blink,
        t: lag,
        flowy: false,
        alpha: k === 1 ? 0.24 : 0.11,
        drawArmProps: false,
      });
    }
  }

  // Primary character draw
  drawSinglePose(ctx, {
    species,
    state,
    prop,
    pal,
    w: baseW,
    h: baseH,
    x: baseX + dx,
    y: baseY + dy,
    squash,
    rot,
    stretch,
    angle,
    lookX,
    lookY,
    blink,
    t,
    flowy,
    alpha: 1,
    drawArmProps: true,
    calm,
  });
  if (calm) return;

  // Expressive state overlay accents (sleeping Zs or subtle work spark)
  if (state === "sleeping") {
    ctx.fillStyle = pal.light;
    ctx.font = `700 ${Math.round(size * 0.17)}px "Geist Mono", ui-monospace, monospace`;
    const zRise = flowy ? (t * 0.9) % 1 : 0.35;
    ctx.globalAlpha = flowy ? Math.sin(zRise * Math.PI) * 0.85 : 0.72;
    ctx.fillText("z", baseX + baseW * 0.34, size * 0.26 - zRise * 5);
    ctx.globalAlpha = 1;
  } else if (state === "working" && flowy) {
    const sp = 0.5 + 0.5 * Math.sin(t * 7.5);
    ctx.fillStyle = species === "ember" ? "#FFE799" : "#BCEBFF";
    ctx.beginPath();
    ctx.arc(baseX - baseW * 0.52, size * 0.25 - sp * 3, Math.max(1.4, size * 0.032) * (0.7 + 0.4 * sp), 0, Math.PI * 2);
    ctx.fill();
  }
}

/* =========================================================
   Single Shared IntersectionObserver + rAF Runner
   ========================================================= */
const canvasRegistry = new Map(); // canvas -> { spec, visible, draws }
let rafId = 0;
let totalDraws = 0;
let hiddenDraws = 0;
let offscreenDraws = 0;

function isTabHidden() {
  return typeof document !== "undefined" && (document.hidden === true || document.visibilityState === "hidden");
}

function recordDraw(canvas, rec, nowSec) {
  if (isTabHidden()) hiddenDraws += 1;
  if (!rec.visible && !isClockPaused()) offscreenDraws += 1;
  totalDraws += 1;
  rec.draws = (rec.draws || 0) + 1;
  drawCharacterCanvas(canvas, rec.spec, nowSec);
}

export function getCrewPerfStats() {
  let visibleCount = 0;
  for (const [, rec] of canvasRegistry) {
    if (rec.visible) visibleCount += 1;
  }
  return {
    totalDraws,
    hiddenDraws,
    offscreenDraws,
    registeredCanvases: canvasRegistry.size,
    visibleCanvases: visibleCount,
    rafRunning: Boolean(rafId),
  };
}

if (typeof window !== "undefined") {
  window.__FLEET_CREW_PERF = getCrewPerfStats;
}

function readSpec(canvas) {
  try {
    return JSON.parse(canvas.dataset.crewSpec || "{}");
  } catch {
    return {};
  }
}

const NEAR = 320; // px around the screen: a flick must not outrun the drawing

const io =
  typeof IntersectionObserver !== "undefined"
    ? new IntersectionObserver(
        (entries) => {
          let anyVisible = false;
          for (const e of entries) {
            const rec = canvasRegistry.get(e.target);
            if (!rec) continue;
            rec.visible = e.isIntersecting;
            if (!e.isIntersecting) continue;
            anyVisible = true;
            if (!rec.draws) recordDraw(e.target, rec, animNowSec(performance.now() * 0.001)); // first time near: before it shows
          }
          if (anyVisible) ensureLoop();
        },
        { rootMargin: `${NEAR}px` }
      )
    : null;

function pruneDisconnected() {
  for (const [canvas] of canvasRegistry) {
    if (!canvas.isConnected) {
      if (io) io.unobserve(canvas);
      canvasRegistry.delete(canvas);
    }
  }
}

function stepAll(tsMs) {
  rafId = 0;
  pruneDisconnected();
  if (isClockPaused() || !isFlowyMotionEnabled() || isTabHidden()) return;
  const nowSec = animNowSec(tsMs * 0.001);
  let activeCount = 0;
  for (const [canvas, rec] of canvasRegistry) {
    if (!rec.visible) continue;
    activeCount += 1;
    recordDraw(canvas, rec, nowSec);
  }
  if (activeCount > 0) {
    rafId = requestAnimationFrame(stepAll);
  }
}

function ensureLoop() {
  if (isClockPaused() || !isFlowyMotionEnabled() || isTabHidden()) {
    if (rafId) {
      cancelAnimationFrame(rafId);
      rafId = 0;
    }
    return;
  }
  let anyVisible = false;
  for (const [, rec] of canvasRegistry) {
    if (rec.visible) {
      anyVisible = true;
      break;
    }
  }
  if (!rafId && anyVisible) {
    rafId = requestAnimationFrame(stepAll);
  }
}

export function repaintAllCrewCanvases() {
  pruneDisconnected();
  if (isTabHidden() && !isClockPaused()) return;
  const nowSec = animNowSec(performance.now() * 0.001);
  for (const [canvas, rec] of canvasRegistry) {
    rec.spec = readSpec(canvas);
    if (rec.visible || isClockPaused()) {
      recordDraw(canvas, rec, nowSec);
    }
  }
  ensureLoop();
}

const SELECTOR = "canvas.crew-canvas[data-crew-spec]";

/** Start drawing these canvases: at once where he can see them, the rest as they come near. Only near ones keep moving. */
function mount(canvases) {
  pruneDisconnected();
  const nowSec = animNowSec(performance.now() * 0.001);
  const fresh = [...canvases].filter((c) => c.isConnected);
  const near = fresh.map((c) => {
    const r = c.getBoundingClientRect();
    return !io || (r.width > 0 && r.bottom >= -NEAR && r.top <= innerHeight + NEAR);
  });
  fresh.forEach((canvas, i) => {
    const spec = readSpec(canvas);
    const rec = canvasRegistry.get(canvas);
    if (rec) {
      rec.spec = spec;
    } else {
      canvasRegistry.set(canvas, { spec, visible: near[i], draws: 0 });
      io?.observe(canvas);
    }
    const known = canvasRegistry.get(canvas);
    if (isClockPaused() || (known.visible && !isTabHidden())) recordDraw(canvas, known, nowSec); // the film draws all of them
  });
  ensureLoop();
}

// The renderer adds canvases and changes their spec in place; both are picked up here. (No page: a test is only asking
// how sessions map to characters.)
if (typeof document !== "undefined") {
  new MutationObserver((mutations) => {
    const found = new Set();
    for (const m of mutations) {
      if (m.type === "attributes") found.add(m.target);
      for (const node of m.addedNodes) {
        if (node.nodeType !== 1) continue;
        if (node.matches(SELECTOR)) found.add(node);
        for (const c of node.querySelectorAll(SELECTOR)) found.add(c);
      }
    }
    if (found.size) mount(found);
  }).observe(document.documentElement, { childList: true, subtree: true, attributes: true, attributeFilter: ["data-crew-spec"] });

  document.addEventListener("visibilitychange", ensureLoop);
  window.addEventListener("fleet:motionchange", repaintAllCrewCanvases);
}

/** What a session's character looks like right now, as the string its canvas carries. */
export function crewSpec(session, { asking = false, size = 36 } = {}) {
  const species = speciesForSession(session);
  return JSON.stringify({
    size,
    species,
    vstate: getCrewVisualState(session, asking),
    prop: propForSession(session),
    phase: (hashString(session?.name || species) % 628) / 100, // so they don't all move together
  });
}
