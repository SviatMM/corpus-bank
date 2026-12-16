/**
 * CORPUS BANK · Monoline Architectural SVG Icons (Zero-XSS createElementNS)
 * Geometry: 20x20 viewBox, 1.5px stroke, square linecap, miter linejoin.
 */

const SVG_NS = "http://www.w3.org/2000/svg";

const ICON_PATHS = {
  sun: [
    ["circle", { cx: "10", cy: "10", r: "3.5" }],
    ["path", { d: "M10 2.2V4M10 16v1.8M2.2 10H4M16 10h1.8M4.5 4.5l1.3 1.3M14.2 14.2l1.3 1.3M15.5 4.5l-1.3 1.3M5.8 14.2l-1.3 1.3" }],
  ],
  moon: [
    ["path", { d: "M15.8 12.6A6.5 6.5 0 0 1 7.4 4.2a6.5 6.5 0 1 0 8.4 8.4Z" }],
  ],
  copy: [
    ["rect", { x: "7", y: "7", width: "9.5", height: "9.5" }],
    ["path", { d: "M13 7V3.5H3.5V13H7" }],
  ],
  check: [
    ["path", { d: "M4 10.5L8.2 14.5L16.2 5.5" }],
  ],
  lock: [
    ["rect", { x: "4", y: "9", width: "12", height: "8" }],
    ["path", { d: "M6.5 9V6.5a3.5 3.5 0 0 1 7 0V9" }],
  ],
  unlock: [
    ["rect", { x: "4", y: "9", width: "12", height: "8" }],
    ["path", { d: "M6.5 9V6.5a3.5 3.5 0 0 1 6.6-1.6" }],
  ],
  card: [
    ["rect", { x: "2.5", y: "4.5", width: "15", height: "11" }],
    ["path", { d: "M2.5 8.5h15M5.5 12.5h3.5" }],
  ],
  ledger: [
    ["path", { d: "M3 4.5h14M3 10h14M3 15.5h14M8.5 4.5v11" }],
  ],
  invoices: [
    ["path", { d: "M4.5 2.5h11v15l-2.75-1.6L10 17.5l-2.75-1.6L4.5 17.5v-15Z" }],
    ["path", { d: "M7.5 6.8h5M7.5 10h5M7.5 13.2h3" }],
  ],
  webhook: [
    ["circle", { cx: "10", cy: "4.8", r: "2" }],
    ["circle", { cx: "4.8", cy: "14.5", r: "2" }],
    ["circle", { cx: "15.2", cy: "14.5", r: "2" }],
    ["path", { d: "M8.9 6.6L5.8 12.7M11.1 6.6l3.1 6.1M6.8 14.5h6.4" }],
  ],
  refresh: [
    ["path", { d: "M16.2 10a6.2 6.2 0 1 1-1.6-4.2" }],
    ["path", { d: "M15.8 3.2v3.3h-3.3" }],
  ],
  logout: [
    ["path", { d: "M8.5 3.5H4v13h4.5M12.5 6.5L16 10l-3.5 3.5M7.5 10H16" }],
  ],
  "arrow-up-right": [
    ["path", { d: "M6 14L14.5 5.5M8 5.5h6.5V12" }],
  ],
  "arrow-left": [
    ["path", { d: "M15.5 10H4.5M9 5.5L4.5 10L9 14.5" }],
  ],
  bell: [
    ["path", { d: "M5 13.5h10l-1.2-2.2V8.2a3.8 3.8 0 0 0-7.6 0v3.1L5 13.5Z" }],
    ["path", { d: "M8.2 15.8a2 2 0 0 0 3.6 0" }],
  ],
  plus: [
    ["path", { d: "M10 4v12M4 10h12" }],
  ],
  close: [
    ["path", { d: "M5 5l10 10M15 5L5 15" }],
  ],
  shield: [
    ["path", { d: "M10 2.5L4 5v4.6c0 3.9 2.6 6.8 6 7.9 3.4-1.1 6-4 6-7.9V5l-6-2.5Z" }],
    ["path", { d: "M7.4 10l1.9 1.9 3.6-3.8" }],
  ],
  search: [
    ["circle", { cx: "8.8", cy: "8.8", r: "5.2" }],
    ["path", { d: "M12.7 12.7L16.8 16.8" }],
  ],
  download: [
    ["path", { d: "M10 3.2v9.2M6.4 9.2L10 12.8l3.6-3.6" }],
    ["path", { d: "M3.5 14v2.5h13V14" }],
  ],
  refund: [
    ["path", { d: "M4.5 7.5h7.2a4.3 4.3 0 1 1 0 8.6H7.2" }],
    ["path", { d: "M7.6 4.4L4.5 7.5l3.1 3.1" }],
  ],
};

export function createIcon(name, size = 16) {
  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("viewBox", "0 0 20 20");
  svg.setAttribute("width", String(size));
  svg.setAttribute("height", String(size));
  svg.setAttribute("fill", "none");
  svg.setAttribute("stroke", "currentColor");
  svg.setAttribute("stroke-width", "1.5");
  svg.setAttribute("stroke-linecap", "square");
  svg.setAttribute("stroke-linejoin", "miter");
  svg.setAttribute("aria-hidden", "true");
  svg.setAttribute("focusable", "false");
  svg.classList.add("bank-icon");

  const shapes = ICON_PATHS[name] || ICON_PATHS.shield;
  for (const [tag, attrs] of shapes) {
    const node = document.createElementNS(SVG_NS, tag);
    for (const [k, v] of Object.entries(attrs)) {
      node.setAttribute(k, v);
    }
    svg.appendChild(node);
  }
  return svg;
}
