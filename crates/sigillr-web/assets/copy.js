// Sigillr: the copy buttons (FTR-020, FEAT-048). One same-origin script, no dependency, no build
// step; listeners are attached here, never inline, so the CSP stays default-src 'self'.
// Two kinds of button, each hidden (the `hidden` attribute or the `hidden` class) until this
// script runs:
//   button[data-copy="<value>"]   copies that value;
//   button[data-copy-from="<id>"] copies the text of the element with that id.
// A click shows "Copied" for two seconds. Without the script, or without clipboard permission,
// the value stays on the page to select by hand.
(function () {
  "use strict";
  if (!navigator.clipboard || !navigator.clipboard.writeText) {
    return;
  }

  function valueOf(button) {
    var from = button.getAttribute("data-copy-from");
    if (from !== null) {
      var target = document.getElementById(from);
      return target ? target.textContent.trim() : null;
    }
    return button.getAttribute("data-copy");
  }

  function bind(button) {
    if (valueOf(button) === null) {
      return;
    }
    var label = button.textContent;
    button.hidden = false;
    button.classList.remove("hidden");
    button.addEventListener("click", function () {
      navigator.clipboard.writeText(valueOf(button)).then(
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

  var buttons = document.querySelectorAll("button[data-copy], button[data-copy-from]");
  for (var i = 0; i < buttons.length; i++) {
    bind(buttons[i]);
  }
})();
