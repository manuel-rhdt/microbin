/* Clipboard helpers shared by the read page and the password form.
 *
 * Kept in one file because both pages need them: upload.html copies paste URLs and bodies,
 * auth_upload.html copies the paste link it just created. Loaded before either page script.
 */
(function (root) {
  "use strict";

  function showCopiedFeedback(buttonElement, originalLabel) {
    buttonElement.innerHTML = "Copied";
    setTimeout(function () {
      buttonElement.innerHTML = originalLabel;
    }, 1000);
  }

  function fallbackCopyTextToClipboard(text, buttonElement, originalLabel) {
    var textArea = document.createElement("textarea");
    textArea.value = text;

    // Ensure it's not visible but part of the DOM
    textArea.style.position = "fixed";
    textArea.style.left = "-9999px";
    textArea.style.top = "0";
    document.body.appendChild(textArea);

    textArea.focus();
    textArea.select();

    try {
      var successful = document.execCommand("copy");
      if (successful) {
        showCopiedFeedback(buttonElement, originalLabel);
      } else {
        console.error("Fallback: Copying text command was unsuccessful");
      }
    } catch (err) {
      console.error("Fallback: Oops, unable to copy", err);
    }

    document.body.removeChild(textArea);
  }

  function copyToClipboard(text, buttonElement, originalLabel) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard
        .writeText(text)
        .then(function () {
          showCopiedFeedback(buttonElement, originalLabel);
        })
        .catch(function (err) {
          console.error("Failed to copy using Clipboard API: ", err);
          fallbackCopyTextToClipboard(text, buttonElement, originalLabel);
        });
    } else {
      fallbackCopyTextToClipboard(text, buttonElement, originalLabel);
    }
  }

  root.MicrobinClipboard = { copyToClipboard: copyToClipboard };
})(typeof globalThis !== "undefined" ? globalThis : this);
