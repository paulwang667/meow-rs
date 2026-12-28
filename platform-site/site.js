/* MewEdge platform site — tiny progressive-enhancement script.
   Everything works without JS except theme persistence, invite-code
   extraction on /join/<code>, and the copy button. */
(function () {
  "use strict";

  var root = document.documentElement;
  var STORAGE_KEY = "mj-theme";

  /* Only hide reveal elements once this script is actually running. */
  root.classList.add("js");

  function storedTheme() {
    try {
      return localStorage.getItem(STORAGE_KEY);
    } catch (e) {
      return null;
    }
  }

  function preferredTheme() {
    var stored = storedTheme();
    if (stored === "light" || stored === "dark") return stored;
    return window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches
      ? "dark"
      : "light";
  }

  function applyTheme(theme) {
    root.setAttribute("data-theme", theme);
    var buttons = document.querySelectorAll("[data-theme-toggle]");
    for (var i = 0; i < buttons.length; i++) {
      var btn = buttons[i];
      btn.setAttribute("aria-label", theme === "dark" ? "切换到浅色模式" : "切换到深色模式");
      btn.setAttribute("title", theme === "dark" ? "切换到浅色模式" : "切换到深色模式");
    }
  }

  applyTheme(preferredTheme());

  document.addEventListener("click", function (event) {
    var target = event.target;
    var btn = target && target.closest ? target.closest("[data-theme-toggle]") : null;
    if (!btn) return;
    var next = root.getAttribute("data-theme") === "dark" ? "light" : "dark";
    applyTheme(next);
    try {
      localStorage.setItem(STORAGE_KEY, next);
    } catch (e) {
      /* storage may be unavailable in private mode; theme still applies */
    }
  });

  /* Follow OS changes only while the visitor has not chosen explicitly. */
  if (window.matchMedia) {
    var mq = window.matchMedia("(prefers-color-scheme: dark)");
    var onChange = function (e) {
      if (!storedTheme()) applyTheme(e.matches ? "dark" : "light");
    };
    if (mq.addEventListener) mq.addEventListener("change", onChange);
    else if (mq.addListener) mq.addListener(onChange);
  }

  /* Footer year */
  var years = document.querySelectorAll("[data-year]");
  for (var y = 0; y < years.length; y++) years[y].textContent = String(new Date().getFullYear());

  /* Reveal on scroll */
  var revealables = document.querySelectorAll(".reveal");
  if ("IntersectionObserver" in window && revealables.length) {
    var observer = new IntersectionObserver(
      function (entries) {
        entries.forEach(function (entry) {
          if (entry.isIntersecting) {
            entry.target.classList.add("in");
            observer.unobserve(entry.target);
          }
        });
      },
      { rootMargin: "0px 0px -8% 0px", threshold: 0.08 }
    );
    for (var r = 0; r < revealables.length; r++) observer.observe(revealables[r]);
  } else {
    for (var r2 = 0; r2 < revealables.length; r2++) revealables[r2].classList.add("in");
  }

  /* Invite landing page (/join/<code>, join.html?invite=<code>) */
  var joinCard = document.querySelector("[data-join]");
  if (joinCard) {
    var INVITE_RE = /^inv-[0-9a-f]{36}$/;
    var code = "";
    var path = window.location.pathname || "";
    var match = path.match(/\/join\/([^/]+)\/?$/);
    if (match) {
      try {
        code = decodeURIComponent(match[1]);
      } catch (e) {
        code = match[1];
      }
    }
    if (!code && window.location.search) {
      var params = new URLSearchParams(window.location.search);
      code = params.get("invite") || params.get("code") || "";
    }
    code = code.trim();
    var valid = INVITE_RE.test(code);

    var validBox = joinCard.querySelector("[data-join-valid]");
    var invalidBox = joinCard.querySelector("[data-join-invalid]");
    var codeEl = joinCard.querySelector("[data-invite-code]");
    var copyBtn = joinCard.querySelector("[data-copy-invite]");

    if (valid) {
      if (validBox) validBox.hidden = false;
      if (invalidBox) invalidBox.hidden = true;
      if (codeEl) codeEl.textContent = code;
      if (copyBtn) {
        copyBtn.addEventListener("click", function () {
          var label = copyBtn.querySelector("[data-copy-label]");
          var done = function () {
            if (copyBtn.dataset.copied === "1") return;
            copyBtn.dataset.copied = "1";
            if (label) label.textContent = "已复制";
            copyBtn.classList.add("btn-primary");
            copyBtn.classList.remove("btn-secondary");
            window.setTimeout(function () {
              copyBtn.dataset.copied = "0";
              if (label) label.textContent = "复制邀请码";
              copyBtn.classList.remove("btn-primary");
              copyBtn.classList.add("btn-secondary");
            }, 1800);
          };
          if (navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText(code).then(done, function () {});
          } else {
            var area = document.createElement("textarea");
            area.value = code;
            area.setAttribute("readonly", "");
            area.style.position = "fixed";
            area.style.opacity = "0";
            document.body.appendChild(area);
            area.select();
            try {
              document.execCommand("copy");
              done();
            } catch (e) {
              /* ignore */
            }
            document.body.removeChild(area);
          }
        });
      }
    } else {
      if (validBox) validBox.hidden = true;
      if (invalidBox) invalidBox.hidden = false;
    }
  }
})();
