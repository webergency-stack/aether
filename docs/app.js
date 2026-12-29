(() => {
  "use strict";

  const metaScheme = document.querySelector('meta[name="color-scheme"]');
  const themeBtn = document.getElementById("theme-toggle");
  const searchDialog = document.getElementById("search-dialog");
  const searchInput = document.getElementById("search-input");
  const searchResults = document.getElementById("search-results");
  const searchOpenBtn = document.getElementById("search-open");
  const navDrawer = document.getElementById("nav-drawer");
  const drawerOpenBtn = document.getElementById("menu-open");
  const toastEl = document.getElementById("toast");

  const systemScheme = () =>
    window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";

  const currentRenderedScheme = () => {
    const c = metaScheme ? metaScheme.content : "light dark";
    if (c === "dark" || c === "light") return c;
    return systemScheme();
  };

  // Two-state color-scheme toggle per Modern Web Guidance
  if (themeBtn && metaScheme) {
    themeBtn.addEventListener("click", () => {
      const target = currentRenderedScheme() === "dark" ? "light" : "dark";
      const sys = systemScheme();
      try {
        if (target === sys) {
          localStorage.removeItem("color-scheme");
          metaScheme.content = "light dark";
        } else {
          localStorage.setItem("color-scheme", target);
          metaScheme.content = target;
        }
      } catch {
        metaScheme.content = target === sys ? "light dark" : target;
      }
    });

    window.addEventListener("storage", (e) => {
      if (e.key === "color-scheme") {
        metaScheme.content = e.newValue || "light dark";
      }
    });
  }

  // Fallback light-dismiss for <dialog closedby="any"> when unsupported
  if (!("closedBy" in HTMLDialogElement.prototype)) {
    const isOutside = (e, dialog) => {
      const r = dialog.getBoundingClientRect();
      return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
    };
    for (const dialog of document.querySelectorAll('dialog[closedby="any"]')) {
      let downOutside = false;
      dialog.addEventListener("pointerdown", (e) => {
        downOutside = isOutside(e, dialog);
      });
      dialog.addEventListener("pointerup", (e) => {
        if (downOutside && isOutside(e, dialog)) dialog.close();
      });
    }
  }

  for (const dialog of document.querySelectorAll("dialog")) {
    dialog.addEventListener("close", () => {
      dialog.returnValue = "";
    });
  }

  // Mobile nav drawer
  if (drawerOpenBtn && navDrawer) {
    drawerOpenBtn.addEventListener("click", () => {
      navDrawer.showModal();
    });
    navDrawer.addEventListener("click", (e) => {
      if (e.target.closest("a[href^='#']")) {
        navDrawer.close();
      }
    });
  }

  // Build search index from headings, tables, endpoints, MCP tools, config keys
  const buildSearchIndex = () => {
    const items = [];
    const seen = new Set();
    const push = (title, href, category, keywords = "") => {
      const key = `${href}|${title}`;
      if (!href || !title || seen.has(key)) return;
      seen.add(key);
      items.push({
        title,
        href,
        category,
        haystack: `${title} ${category} ${keywords}`.toLowerCase(),
      });
    };

    for (const section of document.querySelectorAll("section[id], header.hero[id]")) {
      const heading = section.querySelector("h1, h2");
      if (heading) {
        push(heading.textContent.trim(), `#${section.id}`, "Section", section.dataset.keywords || "");
      }
      for (const h3 of section.querySelectorAll("h3[id]")) {
        push(h3.textContent.trim(), `#${h3.id}`, "Topic", section.dataset.keywords || "");
      }
    }

    for (const row of document.querySelectorAll("tr[data-search]")) {
      const section = row.closest("section[id]");
      const href = section ? `#${section.id}` : "#overview";
      const label = row.dataset.searchLabel || row.cells[0]?.textContent.trim() || "";
      const cat = row.dataset.searchCat || "Reference";
      push(label, href, cat, row.dataset.search || "");
    }

    return items;
  };

  let searchIndex = [];

  const renderSearch = (query) => {
    if (!searchResults) return;
    const q = query.trim().toLowerCase();
    const matches = q
      ? searchIndex.filter((it) => it.haystack.includes(q)).slice(0, 32)
      : searchIndex.slice(0, 18);

    searchResults.innerHTML = "";
    if (!matches.length) {
      const li = document.createElement("li");
      li.className = "search-empty";
      li.textContent = `No documentation entries matching "${query}".`;
      searchResults.appendChild(li);
      return;
    }

    for (const m of matches) {
      const li = document.createElement("li");
      const a = document.createElement("a");
      a.href = m.href;
      const titleSpan = document.createElement("span");
      titleSpan.textContent = m.title;
      const catSpan = document.createElement("span");
      catSpan.className = "search-cat";
      catSpan.textContent = m.category;
      a.append(titleSpan, catSpan);
      a.addEventListener("click", () => {
        if (searchDialog && searchDialog.open) searchDialog.close();
      });
      li.appendChild(a);
      searchResults.appendChild(li);
    }
  };

  const openSearch = () => {
    if (!searchDialog) return;
    if (!searchIndex.length) searchIndex = buildSearchIndex();
    if (!searchDialog.open) searchDialog.showModal();
    if (searchInput) {
      searchInput.value = "";
      renderSearch("");
      searchInput.focus();
    }
  };

  if (searchOpenBtn) searchOpenBtn.addEventListener("click", openSearch);
  if (searchInput) {
    searchInput.addEventListener("input", () => renderSearch(searchInput.value));
  }

  document.addEventListener("keydown", (e) => {
    const tag = (e.target && e.target.tagName) || "";
    const inEditable =
      tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || e.target?.isContentEditable;

    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
      e.preventDefault();
      openSearch();
    } else if (e.key === "/" && !inEditable && !searchDialog?.open) {
      e.preventDefault();
      openSearch();
    }
  });

  // Toast helper
  let toastTimer = 0;
  const showToast = (msg) => {
    if (!toastEl) return;
    toastEl.textContent = msg;
    toastEl.hidden = false;
    window.clearTimeout(toastTimer);
    toastTimer = window.setTimeout(() => {
      toastEl.hidden = true;
    }, 1800);
  };

  // Copy buttons for every code block
  for (const btn of document.querySelectorAll(".copy-btn")) {
    btn.addEventListener("click", async () => {
      const code = btn.closest(".code-block")?.querySelector("pre code");
      if (!code) return;
      const text = code.textContent || "";
      try {
        await navigator.clipboard.writeText(text);
        const orig = btn.textContent;
        btn.textContent = "Copied";
        showToast("Copied snippet to clipboard");
        window.setTimeout(() => {
          btn.textContent = orig;
        }, 1400);
      } catch {
        const range = document.createRange();
        range.selectNodeContents(code);
        const sel = window.getSelection();
        sel.removeAllRanges();
        sel.addRange(range);
        showToast("Selected snippet — press Ctrl/Cmd+C");
      }
    });
  }

  // Interactive category filters for REST API and MCP tables
  for (const bar of document.querySelectorAll(".filter-bar[data-filter-target]")) {
    const table = document.getElementById(bar.dataset.filterTarget);
    if (!table) continue;
    const buttons = bar.querySelectorAll(".filter-btn");
    const rows = table.querySelectorAll("tbody tr[data-cat]");

    buttons.forEach((btn) => {
      btn.addEventListener("click", () => {
        const filter = btn.dataset.filter || "all";
        buttons.forEach((b) => b.setAttribute("aria-pressed", String(b === btn)));
        rows.forEach((row) => {
          const cats = (row.dataset.cat || "").split(/\s+/);
          const show = filter === "all" || cats.includes(filter);
          row.dataset.hidden = show ? "false" : "true";
        });
      });
    });
  }

  // Scroll-spy for sidebar aria-current="location"
  const navLinks = Array.from(document.querySelectorAll('.sidebar-nav a[href^="#"]'));
  const targets = navLinks
    .map((a) => document.getElementById(a.getAttribute("href").slice(1)))
    .filter(Boolean);

  if ("IntersectionObserver" in window && targets.length) {
    const setActive = (id) => {
      for (const a of navLinks) {
        if (a.getAttribute("href") === `#${id}`) {
          a.setAttribute("aria-current", "location");
        } else {
          a.removeAttribute("aria-current");
        }
      }
    };

    const observer = new IntersectionObserver(
      (entries) => {
        const visible = entries
          .filter((e) => e.isIntersecting)
          .sort((a, b) => a.boundingClientRect.top - b.boundingClientRect.top);
        if (visible.length) {
          setActive(visible[0].target.id);
        }
      },
      { rootMargin: "-18% 0px -68% 0px", threshold: [0, 0.25, 1] }
    );

    targets.forEach((el) => observer.observe(el));
    setActive(targets[0].id);
  }
})();
