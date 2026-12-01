// Sigillr: the colour theme (FTR-027). Loaded in <head> without defer, so the theme is set
// before the first paint. The choice is one word, "light" or "dark", kept only in this
// browser's local storage under "sigillr-theme"; it is never sent to the server. Without a
// stored choice, or without this script, the page follows the system setting.
(function () {
  "use strict";
  var KEY = "sigillr-theme";
  var root = document.documentElement;

  function stored() {
    try {
      var v = window.localStorage.getItem(KEY);
      return v === "light" || v === "dark" ? v : "system";
    } catch (e) {
      return "system";
    }
  }

  function apply(choice) {
    if (choice === "light" || choice === "dark") {
      root.setAttribute("data-theme", choice);
    } else {
      root.removeAttribute("data-theme");
    }
  }

  function remember(choice) {
    try {
      if (choice === "light" || choice === "dark") {
        window.localStorage.setItem(KEY, choice);
      } else {
        window.localStorage.removeItem(KEY);
      }
    } catch (e) {
      // storage disabled: the choice holds for the open page only
    }
  }

  apply(stored());

  document.addEventListener("DOMContentLoaded", function () {
    var current = stored();
    document.querySelectorAll("[data-theme-switch]").forEach(function (group) {
      var buttons = group.querySelectorAll("button[data-theme-choice]");
      function press(choice) {
        buttons.forEach(function (b) {
          b.setAttribute("aria-pressed", b.getAttribute("data-theme-choice") === choice ? "true" : "false");
        });
      }
      press(current);
      buttons.forEach(function (b) {
        b.addEventListener("click", function () {
          var choice = b.getAttribute("data-theme-choice");
          remember(choice);
          apply(choice);
          press(choice);
        });
      });
      group.hidden = false;
    });
  });
})();
