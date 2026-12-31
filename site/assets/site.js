// maskbox site: theme toggle and the landing-page demo. No network calls, no storage beyond the theme choice.
(function () {
  var root = document.documentElement;
  var btn = document.querySelector(".theme-btn");
  if (btn) {
    var sync = function () {
      var dark = root.dataset.theme === "dark";
      btn.setAttribute("aria-pressed", String(dark));
      btn.setAttribute("aria-label", dark ? "Switch to light theme" : "Switch to dark theme");
    };
    sync();
    btn.addEventListener("click", function () {
      root.dataset.theme = root.dataset.theme === "dark" ? "light" : "dark";
      try { localStorage.setItem("maskbox-site-theme", root.dataset.theme); } catch (e) {}
      sync();
    });
  }

  var demo = document.getElementById("demo");
  if (!demo) return;
  var items = Array.prototype.slice.call(demo.querySelectorAll("[data-at]"));
  var last = items.reduce(function (m, el) { return Math.max(m, +el.dataset.at); }, 0);
  var status = document.getElementById("demo-status");
  var labels = demo.dataset.steps ? demo.dataset.steps.split("|") : [];
  var timer = null;
  var reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  function show(step) {
    items.forEach(function (el) { el.classList.toggle("pending", +el.dataset.at > step); });
    if (status && labels[step]) status.textContent = labels[step];
  }
  function play() {
    clearTimeout(timer);
    if (reduce) { show(last); return; }
    var step = 0;
    show(step);
    (function next() {
      timer = setTimeout(function () { step += 1; show(step); if (step < last) next(); }, step === 0 ? 500 : 1300);
    })();
  }
  var replay = document.getElementById("demo-replay");
  if (replay) replay.addEventListener("click", play);

  if ("IntersectionObserver" in window && !reduce) {
    show(0);
    var io = new IntersectionObserver(function (entries) {
      if (entries[0].isIntersecting) { io.disconnect(); play(); }
    }, { threshold: 0.35 });
    io.observe(demo);
  }
})();
