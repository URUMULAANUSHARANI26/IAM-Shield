/* IAM Shield motion layer: reveals, count-ups, path replay, rail menu.
   Every behaviour checks prefers-reduced-motion and degrades to the final state. */

(() => {
  const reduced = window.matchMedia("(prefers-reduced-motion: reduce)");

  /* --- reveal on scroll -------------------------------------------------- */
  const reveals = document.querySelectorAll(".reveal");
  if (reduced.matches || !("IntersectionObserver" in window)) {
    reveals.forEach((el) => el.classList.add("is-in"));
  } else {
    const io = new IntersectionObserver(
      (entries) => {
        entries.forEach((entry) => {
          if (entry.isIntersecting) {
            entry.target.classList.add("is-in");
            io.unobserve(entry.target);
          }
        });
      },
      { rootMargin: "0px 0px -8% 0px", threshold: 0.12 }
    );
    reveals.forEach((el) => io.observe(el));
  }

  /* --- hero: one projection pass, then settle ---------------------------- */
  const hero = document.querySelector(".hero");
  if (hero) {
    requestAnimationFrame(() => {
      hero.classList.add("is-live", "is-swept");
      setTimeout(() => hero.classList.remove("is-swept"), 1200);
    });
  }

  /* --- count-up numerals ------------------------------------------------ */
  const easings = (t) => 1 - Math.pow(1 - t, 3);
  const countUp = (el) => {
    const target = parseFloat(el.dataset.countup || "0");
    const decimals = parseInt(el.dataset.decimals || "0", 10);
    if (!Number.isFinite(target)) return;
    if (reduced.matches) {
      el.textContent = target.toFixed(decimals);
      return;
    }
    const duration = 900;
    const start = performance.now();
    const tick = (now) => {
      const t = Math.min(1, (now - start) / duration);
      el.textContent = (target * easings(t)).toFixed(decimals);
      if (t < 1) requestAnimationFrame(tick);
    };
    requestAnimationFrame(tick);
  };
  document.querySelectorAll("[data-countup]").forEach((el) => countUp(el));

  /* --- escalation path replay (explicit, one timer set per path) -------- */
  const timersFor = new WeakMap();
  const runReplay = (path) => {
    const nodes = Array.from(path.querySelectorAll(".chain li"));
    const button = path.querySelector("[data-replay]");
    if (!nodes.length) return;
    (timersFor.get(path) || []).forEach(clearTimeout);
    const timers = [];
    const finish = () => {
      path.classList.remove("replaying");
      nodes.forEach((n) => n.classList.add("is-lit"));
      if (button) {
        button.textContent = "Replay again";
        button.removeAttribute("aria-busy");
      }
    };
    if (reduced.matches) {
      finish();
      return;
    }
    nodes.forEach((n) => n.classList.remove("is-lit"));
    path.classList.add("replaying");
    if (button) {
      button.textContent = "Replaying…";
      button.setAttribute("aria-busy", "true");
    }
    nodes.forEach((node, i) => {
      timers.push(setTimeout(() => node.classList.add("is-lit"), 160 + i * 260));
    });
    timers.push(setTimeout(finish, 240 + nodes.length * 260));
    timersFor.set(path, timers);
  };

  document.querySelectorAll("[data-path]").forEach((path) => {
    const button = path.querySelector("[data-replay]");
    const autoplay = path.closest("[data-autoplay]") || path.hasAttribute("data-autoplay");
    if (autoplay && !reduced.matches && "IntersectionObserver" in window) {
      // The landing hero chain lights itself once, as the replay it depicts.
      path.querySelectorAll(".chain li").forEach((n) => n.classList.remove("is-lit"));
      if (button) button.textContent = "Replay the chain";
      const once = new IntersectionObserver((entries) => {
        entries.forEach((entry) => {
          if (!entry.isIntersecting) return;
          once.disconnect();
          runReplay(path);
        });
      }, { threshold: 0.4 });
      once.observe(path);
    } else {
      // The chain reads complete from the start; the button re-enacts it.
      path.querySelectorAll(".chain li").forEach((n) => n.classList.add("is-lit"));
      if (button) button.textContent = "Replay the chain";
    }
    if (button) {
      button.addEventListener("click", () => runReplay(path));
    }
  });

  /* --- pending state on runbook buttons --------------------------------- */
  document.querySelectorAll("form[data-pending]").forEach((form) => {
    form.addEventListener("submit", () => {
      const button = form.querySelector("button[type='submit']");
      if (!button) return;
      button.classList.add("is-loading");
      button.setAttribute("aria-busy", "true");
      button.dataset.label = button.textContent;
      button.textContent = form.dataset.pending || "Working…";
    });
  });

  /* --- keyboard access for horizontally scrolling tables ----------------- */
  const labelScrollRegions = () => {
    document.querySelectorAll(".table-wrap, .graph-scroll").forEach((el) => {
      const scrollable = el.scrollWidth > el.clientWidth + 1;
      if (!scrollable) {
        el.removeAttribute("tabindex");
        el.removeAttribute("role");
        el.removeAttribute("aria-label");
        return;
      }
      el.tabIndex = 0;
      el.setAttribute("role", "region");
      if (!el.getAttribute("aria-label")) {
        el.setAttribute("aria-label", "Scrollable table: use the arrow keys to see the remaining columns");
      }
    });
  };
  labelScrollRegions();
  let resizeTimer;
  window.addEventListener("resize", () => {
    clearTimeout(resizeTimer);
    resizeTimer = setTimeout(labelScrollRegions, 180);
  });

  /* --- horizontal chapter strip on phones -------------------------------- */
  const nav = document.querySelector("[data-rail-nav]");
  const active = nav && nav.querySelector(".rail-link.is-active");
  if (active) {
    nav.scrollLeft = Math.max(0, active.offsetLeft - 16);
  }
})();
