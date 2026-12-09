import { importVault } from "../vault.js";
import {
  requireAuth,
  renderNav,
  flash,
  renderFlashes,
  showMessage,
  withBusy,
  go,
} from "../ui.js";

const DEFAULT_FILENAME_TEXT = "Choose a file or drag and drop it here.";

function init() {
  const session = requireAuth();
  if (!session) return;
  renderNav();

  const form = document.getElementById("upload-form");
  const fileInput = document.getElementById("file-input");
  const filenameEl = form.querySelector(".filename");
  const submitBtn = form.querySelector('button[type="submit"]');
  const messages = document.getElementById("messages");

  let selectedFile = null;

  renderFlashes(messages, { invalid_file: "error" }, "p");

  fileInput.addEventListener("change", () => {
    const file = fileInput.files && fileInput.files[0] ? fileInput.files[0] : null;
    selectedFile = file;
    filenameEl.textContent = file ? file.name : DEFAULT_FILENAME_TEXT;
  });

  form.addEventListener("dragover", (e) => {
    e.preventDefault();
    form.classList.add("drag-over");
  });

  form.addEventListener("dragleave", () => {
    form.classList.remove("drag-over");
  });

  form.addEventListener("drop", (e) => {
    e.preventDefault();
    form.classList.remove("drag-over");
    const files = e.dataTransfer && e.dataTransfer.files;
    if (files && files.length > 0) {
      selectedFile = files[0];
      try {
        fileInput.files = files;
      } catch (_) {
        // Synthetic DragEvents may not hold a native FileList; selectedFile still tracks the dropped file.
      }
      filenameEl.textContent = selectedFile.name;
    }
  });

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    messages.replaceChildren();

    const file = selectedFile || (fileInput.files && fileInput.files[0]) || null;
    if (!file) {
      showMessage(messages, "No file detected, please try again.", "error", "p");
      return;
    }

    if (!/\.json$/i.test(file.name)) {
      showMessage(messages, "Invalid file type, please try again.", "error", "p");
      return;
    }
    if (file.size > 5 * 1024 * 1024) {
      showMessage(messages, "Choose a JSON file smaller than 5 MB.", "error", "p");
      return;
    }

    try {
      await withBusy(submitBtn, "Uploading…", async () => {
        const text = await file.text();
        let data;
        try {
          data = JSON.parse(text);
        } catch (_) {
          showMessage(
            messages,
            "Invalid json format, please try a different file.",
            "error",
            "p"
          );
          return;
        }

        const result = await importVault(data, {
          backupPassword: document.getElementById("backup-password").value,
        });
        if (!result.ok) {
          showMessage(messages, result.error, "error", "p");
          return;
        }

        document.getElementById("backup-password").value = "";

        const msg =
          `Imported ${result.imported} password(s).` +
          (result.skipped.length
            ? ` Skipped ${result.skipped.length} that could not be decrypted: ${result.skipped.join(", ")}`
            : "");
        flash("success", msg);
        go("/dashboard");
      });
    } catch (err) {
      showMessage(
        messages,
        err?.message || "Could not read the selected file.",
        "error",
        "p"
      );
    }
  });
  submitBtn.disabled = false;
}

init();
