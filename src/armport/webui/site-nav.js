"use strict";

// The one header of every dashboard page. Page controls live below it, never in it.
(() => {
  const header = document.querySelector("header.site-header");
  const pages = [["/", "SR runs"], ["/pipelines.html", "Pipelines"],
    ["/opcode-coverage.html", "Opcode coverage"], ["/artifacts.html", "Artifacts"], ["/rule-runs.html", "Rule translation"],
    ["/new-pipeline.html", "New pipeline"]];
  const here = location.pathname === "/index.html" ? "/" : location.pathname;
  const brand = document.createElement("a");
  brand.className = "site-brand";
  brand.href = "/";
  brand.textContent = "ARMport";
  const nav = document.createElement("nav");
  nav.className = "site-nav";
  for (const [href, label] of pages) {
    const link = document.createElement("a");
    link.href = href;
    link.textContent = label;
    if (href === here) link.setAttribute("aria-current", "page");
    nav.append(link);
  }
  header.replaceChildren(brand, nav);
  if (header.hasAttribute("data-live")) {
    const live = document.createElement("span");
    live.id = "live";
    live.className = "live";
    live.append(document.createElement("i"), document.createElement("span"));
    live.lastElementChild.textContent = "loading";
    header.append(live);
  }
})();
