import { login } from "../vault.js";
import {
  ensureSupported,
  redirectIfLoggedIn,
  flash,
  renderFlashes,
  showMessage,
  withBusy,
  go,
} from "../ui.js";

function init() {
  if (!ensureSupported()) return;
  if (redirectIfLoggedIn()) return;

  const form = document.getElementById("login-form");
  const usernameInput = form.elements.namedItem("username");
  const passwordInput = form.elements.namedItem("password");
  const submitBtn = form.querySelector('button[type="submit"]');
  const messages = document.getElementById("messages");

  renderFlashes(messages, { invalid_login: "error", success: "success" }, "div");

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    messages.replaceChildren();

    try {
      const result = await withBusy(submitBtn, "Logging in…", () =>
        login(usernameInput.value, passwordInput.value)
      );
      if (!result.ok) {
        showMessage(
          messages,
          result.error || "Invalid username or password.",
          "error",
          "div"
        );
        return;
      }
      if (result.passwordExpired) {
        flash("change_password", "Your password has expired. Please change it.");
        go("/profile");
      } else {
        go("/dashboard");
      }
    } catch (err) {
      showMessage(
        messages,
        err?.message || "Invalid username or password.",
        "error",
        "div"
      );
    }
  });
  submitBtn.disabled = false;
}

init();
