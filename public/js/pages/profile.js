import { changeMasterPassword, deleteAccount } from "../vault.js";
import {
  requireAuth,
  renderNav,
  renderFlashes,
  showMessage,
  withBusy,
  go,
} from "../ui.js";

function init() {
  const session = requireAuth({ allowExpired: true });
  if (!session) return;
  renderNav();

  const usernameLabel = document.getElementById("profile-username");
  usernameLabel.textContent = `Username: ${session.username}`;

  const profileForm = document.getElementById("profile-form");
  const currentPasswordInput = profileForm.elements.namedItem("current_password");
  const newPasswordInput = profileForm.elements.namedItem("new_password");
  const confirmPasswordInput = profileForm.elements.namedItem("confirm_password");
  const confirmBtn = profileForm.querySelector('button[type="submit"]');
  const messages = document.getElementById("messages");

  const deleteForm = document.getElementById("delete-account-form");
  const deletePasswordInput = deleteForm.elements.namedItem("delete_current_password");
  const deleteBtn = deleteForm.querySelector('button[type="submit"]');
  const deleteMessages = document.getElementById("delete-messages");

  renderFlashes(
    messages,
    {
      change_password: "error",
      invalid_profile: "error",
      success_profile: "success",
    },
    "div"
  );

  profileForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    messages.replaceChildren();
    deleteMessages.replaceChildren();

    try {
      const result = await withBusy(confirmBtn, "Saving…", () =>
        changeMasterPassword(
          currentPasswordInput.value,
          newPasswordInput.value,
          confirmPasswordInput.value
        )
      );
      if (!result.ok) {
        showMessage(messages, result.error, "error", "div");
        return;
      }
      profileForm.reset();
      showMessage(messages, "Successfully changed password.", "success", "div");
    } catch (err) {
      showMessage(
        messages,
        err?.message || "Could not change password.",
        "error",
        "div"
      );
    }
  });

  deleteForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    messages.replaceChildren();
    deleteMessages.replaceChildren();

    const confirmed = window.confirm(
      "This permanently deletes your account and all stored passwords from this browser. Continue?"
    );
    if (!confirmed) return;

    try {
      const result = await withBusy(deleteBtn, "Deleting…", () =>
        deleteAccount(deletePasswordInput.value)
      );
      if (!result.ok) {
        showMessage(deleteMessages, result.error, "error", "div");
        return;
      }
      go("/");
    } catch (err) {
      showMessage(
        deleteMessages,
        err?.message || "Could not delete account.",
        "error",
        "div"
      );
    }
  });
  confirmBtn.disabled = false;
  deleteBtn.disabled = false;
}

init();
