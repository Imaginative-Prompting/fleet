// Fleet Deck icons: the drawings. One family: a 24 grid, a 1.75 stroke, round
// caps and joins, no fills except a deliberate dot. Each takes the current
// color. State shapes are fixed: positive = check, warning = triangle,
// negative = cross, info = dot (docs/design/REDESIGN.md section 3.1).
//
// Views call icon(name) and never draw their own.

const PATHS = {
  // Tabs
  usage: '<path d="M5 20v-7"/><path d="M12 20V4.5"/><path d="M19 20v-10"/>',
  vault: '<circle cx="8" cy="15" r="4.25"/><path d="M11.2 12 19 4.25"/><path d="m15.5 7.75 2.75 2.75"/>',
  onetap: '<circle cx="12" cy="12" r="8.25"/><circle cx="12" cy="12" r="2.25" fill="currentColor" stroke="none"/>',
  agents:
    '<path d="M5.25 19.5v-8a6.75 6.75 0 0 1 13.5 0v8l-2.25-1.75-2.25 1.75L12 17.75 9.75 19.5 7.5 17.75Z"/><path d="M9.75 11.25v.5"/><path d="M14.25 11.25v.5"/>',

  // Chrome
  gear: '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09a1.65 1.65 0 0 0-1-1.51 1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09a1.65 1.65 0 0 0 1.51-1 1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33h.08a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82v.08a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1Z"/>',
  plus: '<path d="M12 5.25v13.5M5.25 12h13.5"/>',
  search: '<circle cx="11" cy="11" r="6.25"/><path d="m19.5 19.5-4-4"/>',
  back: '<path d="M14.5 5.5 8 12l6.5 6.5"/>',
  chevron: '<path d="m9.5 5.5 6.5 6.5-6.5 6.5"/>',
  down: '<path d="m5.5 9.5 6.5 6.5 6.5-6.5"/>',
  more: '<circle cx="5.5" cy="12" r="1.4" fill="currentColor" stroke="none"/><circle cx="12" cy="12" r="1.4" fill="currentColor" stroke="none"/><circle cx="18.5" cy="12" r="1.4" fill="currentColor" stroke="none"/>',
  close: '<path d="m6.5 6.5 11 11M17.5 6.5l-11 11"/>',
  external: '<path d="M13.5 5.5h5v5"/><path d="M18.5 5.5 11 13"/><path d="M17.5 14.5v3a1.5 1.5 0 0 1-1.5 1.5H6.5A1.5 1.5 0 0 1 5 17.5V8a1.5 1.5 0 0 1 1.5-1.5h3"/>',

  // Actions
  send: '<path d="M12 19V5.5"/><path d="m6 11.25 6-6 6 6"/>',
  backspace: '<path d="M9 5.75h9.5A1.75 1.75 0 0 1 20.25 7.5v9a1.75 1.75 0 0 1-1.75 1.75H9L3.5 12Z"/><path d="m11.5 9.75 4.5 4.5M16 9.75l-4.5 4.5"/>',
  enter: '<path d="M19 5.5v5.75a2.75 2.75 0 0 1-2.75 2.75H5.5"/><path d="M9.5 9.75 5.25 14l4.25 4.25"/>',
  stop: '<rect x="7" y="7" width="10" height="10" rx="2" fill="currentColor" stroke="none"/>',
  handoff: '<path d="M4.5 8.5h13"/><path d="m14 5 3.5 3.5L14 12"/><path d="M19.5 15.5h-13"/><path d="M10 12l-3.5 3.5L10 19"/>',
  pause: '<path d="M9 6v12M15 6v12"/>',
  play: '<path d="M8 5.75v12.5L18.5 12Z"/>',
  park: '<path d="M5 19.5h14"/><path d="M12 4.5v10.5"/><path d="m7.5 10.75 4.5 4.5 4.5-4.5"/>',
  refresh: '<path d="M19 12a7 7 0 1 1-2.2-5.1"/><path d="M19.25 4.5v3.75H15.5"/>',
  terminal: '<path d="m5.5 8 4 4-4 4"/><path d="M12.5 16.5h6"/>',
  lock: '<rect x="5.5" y="10.5" width="13" height="9" rx="2.5"/><path d="M8.5 10.5V8a3.5 3.5 0 0 1 7 0v2.5"/>',
  faceid:
    '<path d="M4.5 8.5V7a2.5 2.5 0 0 1 2.5-2.5h1.5M15.5 4.5H17A2.5 2.5 0 0 1 19.5 7v1.5M19.5 15.5V17a2.5 2.5 0 0 1-2.5 2.5h-1.5M8.5 19.5H7A2.5 2.5 0 0 1 4.5 17v-1.5"/><path d="M9 9.5v1.25M15 9.5v1.25M12 9.5v3.25h-.75"/><path d="M9.25 15a4 4 0 0 0 5.5 0"/>',
  snow: '<path d="M12 3.5v17M4.6 7.75l14.8 8.5M19.4 7.75 4.6 16.25"/><path d="m9.5 4.75 2.5 2 2.5-2M9.5 19.25l2.5-2 2.5 2"/>',
  device: '<rect x="7" y="3.5" width="10" height="17" rx="2.5"/><path d="M11 17.25h2"/>',
  clock: '<circle cx="12" cy="12" r="8.25"/><path d="M12 7.5V12l3 2"/>',

  // State shapes (drawn for 16 px as .state-mark)
  check: '<path d="m5 12.5 4.5 4.5L19 7.5"/>',
  cross: '<path d="m6.5 6.5 11 11M17.5 6.5l-11 11"/>',
  warning: '<path d="M12 4 21 19.5H3Z"/><path d="M12 10v4.25"/><path d="M12 17v.25"/>',
  alert: '<path d="M12 5.5v8"/><path d="M12 18v.25"/>',
  dot: '<circle cx="12" cy="12" r="4" fill="currentColor" stroke="none"/>',
  asking: '<path d="M9.25 9.25a2.75 2.75 0 1 1 4.1 2.4c-.85.5-1.35 1.1-1.35 2.1"/><path d="M12 17.5v.25"/><circle cx="12" cy="12" r="9"/>',
  paused: '<circle cx="12" cy="12" r="9"/><path d="M10 9v6M14 9v6"/>',
  signedout: '<circle cx="12" cy="12" r="9"/><path d="m6 6 12 12"/>',
};

/** The svg markup for one icon. cls is "icon" for a glyph, "state-mark" inside a .state. */
export function icon(name, { cls = "icon", size = "", label = "" } = {}) {
  const body = PATHS[name];
  if (!body) throw new Error(`No icon named ${name}`);
  const sizeAttr = size ? ` data-size="${size}"` : "";
  const a11y = label ? ` role="img" aria-label="${label}"` : ' aria-hidden="true"';
  return `<svg class="${cls}"${sizeAttr} viewBox="0 0 24 24"${a11y}>${body}</svg>`;
}

/** Working: three bars. Not an svg, so each bar can move on its own. */
export function working(label = "") {
  const a11y = label ? ` role="img" aria-label="${label}"` : ' aria-hidden="true"';
  return `<span class="working"${a11y}><i></i><i></i><i></i></span>`;
}

export const ICON_NAMES = Object.keys(PATHS);
