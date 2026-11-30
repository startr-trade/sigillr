// Sigillr: copy buttons (FEAT-048). One same-origin script, no dependency. A
// button[data-copy="<id>"] copies the text of the element with that id; it stays hidden where
// the browser has no clipboard API, and the text can still be selected by hand.
(function () {
  "use strict";
  if (!navigator.clipboard) {
    return;
  }
  document.querySelectorAll("button[data-copy]").forEach(function (b) {
    var target = document.getElementById(b.getAttribute("data-copy"));
    if (!target) {
      return;
    }
    b.hidden = false;
    b.addEventListener("click", function () {
      navigator.clipboard.writeText(target.textContent.trim()).then(function () {
        b.textContent = "Copied";
      });
    });
  });
})();
