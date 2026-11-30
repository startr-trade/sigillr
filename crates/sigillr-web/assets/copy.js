// Sigillr: the copy buttons (FTR-020). One same-origin script, no dependency, no build step.
// Every button[data-copy] is hidden until this script runs; a click copies its data-copy value
// and shows "Copied" for two seconds. Without the script, or without clipboard permission,
// the value stays on the page to select by hand.
(function () {
  "use strict";
  if (!navigator.clipboard || !navigator.clipboard.writeText) {
    return;
  }

  function bind(button) {
    var label = button.textContent;
    button.classList.remove("hidden");
    button.addEventListener("click", function () {
      navigator.clipboard.writeText(button.dataset.copy).then(
        function () {
          button.textContent = "Copied";
          window.setTimeout(function () {
            button.textContent = label;
          }, 2000);
        },
        function () {
          // No permission: leave the button as it is; the value can still be selected.
        }
      );
    });
  }

  var buttons = document.querySelectorAll("button[data-copy]");
  for (var i = 0; i < buttons.length; i++) {
    bind(buttons[i]);
  }
})();
