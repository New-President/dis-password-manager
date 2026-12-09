import { register, checkPasswordStrength } from "../vault.js";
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

  const form = document.getElementById("register-form");
  const usernameInput = form.elements.namedItem("username");
  const passwordInput = form.elements.namedItem("password");
  const submitBtn = form.querySelector('button[type="submit"]');
  const messages = document.getElementById("messages");
  const strengthHint = document.getElementById("strength-hint");

  renderFlashes(messages, { invalid_register: "error" }, "div");

  passwordInput.addEventListener("input", () => {
    const val = passwordInput.value;
    if (!val) {
      strengthHint.textContent = "";
      strengthHint.className = "strength-hint";
      strengthHint.hidden = true;
      return;
    }
    const strength = checkPasswordStrength(val);
    strengthHint.className = `strength-hint strength-${strength.toLowerCase()}`;
    strengthHint.textContent = `Password strength: ${strength}`;
    strengthHint.hidden = false;
  });

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    messages.replaceChildren();

    try {
      const result = await withBusy(submitBtn, "Registering…", () =>
        register(usernameInput.value, passwordInput.value)
      );
      if (!result.ok) {
        showMessage(messages, result.error, "error", "div");
        return;
      }
      flash("success", "Registration successful! Please log in.");
      go("/login");
    } catch (err) {
      showMessage(
        messages,
        err?.message || "Could not complete registration.",
        "error",
        "div"
      );
    }
  });
  submitBtn.disabled = false;
}

init();
