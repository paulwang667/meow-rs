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
      var wechatHint = joinCard.querySelector("[data-wechat-hint]");
      if (wechatHint && /MicroMessenger/i.test(navigator.userAgent || "")) {
        wechatHint.hidden = false;
      }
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

  /* Network snapshot (phase 0): region-level aggregate only.
     Fails closed: invalid or unavailable data never paints placeholder dots. */
  var panel = document.querySelector("[data-network-panel]");
  if (panel) {
    var RELAY_LABELS = { "official-n0": "官方提供" };
    var REGION_LABELS = { APAC: "亚太", EU: "欧洲", NA: "北美", OTHER: "其他" };
    var fmt = window.Intl && Intl.NumberFormat
      ? new Intl.NumberFormat("zh-CN")
      : { format: function (n) { return String(n); } };

    function nonNegativeInt(value) {
      return typeof value === "number" && isFinite(value) &&
        value >= 0 && Math.floor(value) === value && value <= 1000000;
    }

    function formatTime(raw) {
      if (typeof raw !== "string") return null;
      var m = raw.match(/^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})/);
      if (!m) return null;
      return m[1] + "-" + m[2] + "-" + m[3] + " " + m[4] + ":" + m[5];
    }

    function setText(selector, text) {
      var el = panel.querySelector(selector);
      if (el) el.textContent = text;
    }

    function unavailable() {
      setText("[data-net-note]", "统计暂不可用，稍后重试；页面不展示占位数据。");
      var note = panel.querySelector("[data-net-note]");
      if (note) note.classList.add("is-unavailable");
      setText("[data-net-updated]", "统计暂不可用");
    }

    function render(data) {
      if (!data || typeof data !== "object") return unavailable();
      var updated = formatTime(data.updated_at);
      if (!updated || !nonNegativeInt(data.online_edges) ||
          !nonNegativeInt(data.active_regions) || !Array.isArray(data.regions)) {
        return unavailable();
      }

      var regions = [];
      var seen = {};
      var activeCount = 0;
      for (var i = 0; i < data.regions.length; i++) {
        var item = data.regions[i];
        if (!item || !REGION_LABELS[item.code] || !nonNegativeInt(item.count) || seen[item.code]) {
          return unavailable();
        }
        seen[item.code] = true;
        if (item.count > 0) activeCount++;
        regions.push(item);
      }
      if (regions.length < 3 || activeCount !== data.active_regions) return unavailable();

      setText('[data-net="online_edges"]', fmt.format(data.online_edges));
      setText('[data-net="active_regions"]', fmt.format(data.active_regions));
      setText('[data-net="relay_mode"]', RELAY_LABELS[data.relay_mode] || "暂未公布");
      setText("[data-net-updated]", "统计更新于 " + updated);
      setText("[data-net-note]", "数据来自控制面脱敏汇总；暂无贡献设备时如实显示 0，不展示占位点。");

      var note = panel.querySelector("[data-net-note]");
      if (note) note.classList.remove("is-unavailable");

      var list = panel.querySelector("[data-net-regions]");
      if (list) {
        list.textContent = "";
        for (var j = 0; j < regions.length; j++) {
          var r = regions[j];
          var li = document.createElement("li");
          if (r.count > 0) li.className = "is-active";
          var name = document.createElement("span");
          name.textContent = REGION_LABELS[r.code];
          var value = document.createElement("em");
          value.textContent = r.count > 0 ? fmt.format(r.count) + " 台" : "待接入";
          li.appendChild(name);
          li.appendChild(value);
          list.appendChild(li);
        }
      }

      for (var code in REGION_LABELS) {
        if (!Object.prototype.hasOwnProperty.call(REGION_LABELS, code)) continue;
        var star = panel.querySelector('[data-net-star="' + code + '"]');
        var count = panel.querySelector('[data-net-star-count="' + code + '"]');
        var entry = seen[code] ? regions.filter(function (x) { return x.code === code; })[0] : null;
        var active = !!(entry && entry.count > 0);
        if (star) star.classList.toggle("is-active", active);
        if (count) count.textContent = active ? fmt.format(entry.count) + " 台" : "待接入";
      }
    }

    if (window.fetch) {
      window.fetch("network-snapshot.json", { cache: "no-store" })
        .then(function (res) {
          if (!res.ok) throw new Error("snapshot unavailable");
          return res.json();
        })
        .then(render)
        .catch(unavailable);
    } else {
      unavailable();
    }
  }
})();
