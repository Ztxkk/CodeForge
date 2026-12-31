"use strict";
const boxes = [...document.querySelectorAll("input[name=severity]")];
const search = document.querySelector("input[type=search]");
const findings = [...document.querySelectorAll("details.finding")];
const status = document.getElementById("shown");
function apply() {
  const severities = new Set(boxes.filter((b) => b.checked).map((b) => b.value));
  const words = search.value.toLowerCase().split(/\s+/).filter(Boolean);
  let shown = 0;
  for (const f of findings) {
    const text = f.firstElementChild.textContent.toLowerCase();
    const visible = severities.has(f.dataset.severity) && words.every((w) => text.includes(w));
    f.hidden = !visible;
    shown += visible;
  }
  status.textContent = shown === findings.length ? "" : `${shown} of ${findings.length} shown`;
}
if (search) {
  document.querySelector(".filters").hidden = false;
  for (const control of [...boxes, search]) control.addEventListener("input", apply);
}
