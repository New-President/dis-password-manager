import {
  listServices, getEntry, addEntry, renameService, updateServiceUsername,
  updateServicePassword, removeEntry, exportVault, exportBackup, generatePassword,
  checkPasswordStrength, checkPwnedPassword,
} from "../vault.js";
import { requireAuth, renderNav, renderFlashes, showMessage, el, withBusy, downloadJson } from "../ui.js";

async function main() {
  const session = requireAuth();
  if (!session) return;
  renderNav();
  document.getElementById("dashboard").hidden = false;
  document.getElementById("welcome").textContent = `Welcome, ${session.username}`;

  const messages = document.getElementById("messages");
  const list = document.getElementById("password-list");
  const addForm = document.getElementById("add-form");
  const searchInput = document.getElementById("search_password");
  const generatedBox = document.getElementById("generated-password");
  const copyButton = document.getElementById("copy-generated");
  const useButton = document.getElementById("use-generated");
  const generatedKey = "dispm:v1:generated";
  const searchKey = "dispm:v1:search";
  let search = sessionStorage.getItem(searchKey) || "";
  let expanded = null;
  let renderVersion = 0;
  let mutationPending = false;
  searchInput.value = search;
  renderFlashes(messages, { change_error: "error", success: "success" });

  function reportError(error) {
    showMessage(messages, error instanceof Error ? error.message : String(error));
  }

  // Every asynchronous event reports failures without leaving a rejected promise.
  function onAction(node, eventName, action) {
    node.addEventListener(eventName, async (event) => {
      event.preventDefault();
      messages.replaceChildren();
      try {
        await action(event);
      } catch (error) {
        reportError(error);
      }
    });
  }

  // Vault writes read and save a whole record, so do not overlap mutations.
  async function mutate(button, task) {
    if (mutationPending) return;
    mutationPending = true;
    try {
      await withBusy(button, "Saving…", task);
    } finally {
      mutationPending = false;
    }
  }

  function checkResult(result) {
    if (!result.ok) throw new Error(result.error || "Could not save your changes.");
  }

  function displayGenerated(password) {
    generatedBox.textContent = password;
    copyButton.disabled = !password;
    useButton.disabled = !password;
  }
  displayGenerated(sessionStorage.getItem(generatedKey) || "");

  onAction(document.getElementById("generate"), "click", async () => {
    const password = await generatePassword();
    sessionStorage.setItem(generatedKey, password);
    displayGenerated(password);
  });
  onAction(copyButton, "click", async () => {
    try {
      await navigator.clipboard.writeText(generatedBox.textContent);
      showMessage(messages, "Generated password copied.", "success");
    } catch (_) {
      showMessage(messages, "Could not copy the password. Select it in the box and copy it manually.", "neutral");
    }
  });
  onAction(useButton, "click", async () => {
    const input = document.getElementById("service_password");
    input.value = generatedBox.textContent;
    input.focus();
  });
  onAction(addForm, "submit", async () => {
    await mutate(addForm.querySelector("button"), async () => {
      checkResult(await addEntry(
        document.getElementById("service_name").value,
        document.getElementById("service_username").value,
        document.getElementById("service_password").value,
      ));
      addForm.reset();
      sessionStorage.removeItem(generatedKey);
      displayGenerated("");
      await renderList();
    });
  });

  async function applySearch(value) {
    sessionStorage.setItem(searchKey, value);
    search = value;
    searchInput.value = value;
    expanded = null;
    await renderList();
  }
  onAction(document.getElementById("search-form"), "submit", () => applySearch(searchInput.value));
  onAction(document.getElementById("clear-search"), "click", () => applySearch(""));

  // This request deliberately runs independently of rendering and vault edits.
  async function renderBreachWarning(password, container) {
    try {
      const count = await checkPwnedPassword(password);
      if (!container.isConnected) return;
      container.replaceChildren();
      if (count > 0) {
        showMessage(container, `WARNING: ${count} accounts with this password have been compromised on the internet.`, "warning");
      }
    } catch (_) {
      if (!container.isConnected) return;
      container.replaceChildren();
      showMessage(container, "Could not check breach database.", "neutral");
    }
  }

  function createDetails(entry) {
    const strength = checkPasswordStrength(entry.password);
    const breach = el("div", { "aria-live": "polite" }, el("p", { class: "neutral" }, "Checking breaches…"));
    const select = el("select", { id: "change_dropdown", name: "change_dropdown" },
      el("option", { value: "service" }, "Service"),
      el("option", { value: "username" }, "Username"),
      el("option", { value: "password" }, "Password"));
    const input = el("input", { id: "change_details", name: "change_details", type: "text", required: true, autocomplete: "off" });
    const submit = el("button", { type: "submit" }, "Submit");
    const form = el("form", { class: "change_form" },
      el("label", { for: "change_dropdown" }, "Change:"), select,
      el("label", { for: "change_details" }, "Change To:"), input, submit);
    select.addEventListener("change", () => {
      input.type = select.value === "password" ? "password" : "text";
      input.autocomplete = select.value === "password" ? "new-password" : "off";
    });
    onAction(form, "submit", async () => {
      await mutate(submit, async () => {
        const value = input.value;
        if (select.value === "service") {
          checkResult(await renameService(entry.service, value));
          if (expanded === entry.service) expanded = value;
          // Keep the renamed result visible when an exact search is active.
          if (search === entry.service) {
            search = value;
            searchInput.value = value;
            sessionStorage.setItem(searchKey, value);
          }
        } else if (select.value === "username") {
          checkResult(await updateServiceUsername(entry.service, value));
        } else {
          checkResult(await updateServicePassword(entry.service, value));
        }
        await renderList();
      });
    });
    const details = el("div", { class: "password-details", id: "expanded-details" },
      el("h3", {}, `Details for ${entry.service}`),
      el("p", {}, el("strong", {}, "Service: "), entry.service),
      el("p", {}, el("strong", {}, "Username: "), entry.username),
      el("p", {}, el("strong", {}, "Password: "), el("span", { class: "secret" }, entry.password)),
      el("p", {}, el("strong", {}, "Password Strength: "), el("span", { class: `${strength.toLowerCase()}-password` }, strength)),
      breach, form);
    return { details, breach };
  }

  async function renderList() {
    const version = ++renderVersion;
    const services = await listServices();
    if (version !== renderVersion) return;
    const visible = search ? services.filter((service) => service === search) : services;
    let entry = null;
    if (expanded !== null && visible.includes(expanded)) {
      entry = await getEntry(expanded);
      if (version !== renderVersion) return;
    }
    const rows = [];
    let breachCheck = null;
    for (const service of visible) {
      const remove = el("button", { type: "button", class: "remove-btn", "aria-label": `Remove ${service}` }, "Remove");
      const isExpanded = entry?.service === service;
      const toggle = el("button", { type: "button", "aria-expanded": isExpanded ? "true" : "false" }, isExpanded ? "Hide" : "View");
      if (isExpanded) toggle.setAttribute("aria-controls", "expanded-details");
      onAction(remove, "click", async () => {
        await mutate(remove, async () => {
          checkResult(await removeEntry(service));
          if (expanded === service) expanded = null;
          await renderList();
        });
      });
      onAction(toggle, "click", async () => {
        expanded = expanded === service ? null : service;
        await renderList();
      });
      const item = el("li", {}, el("div", { class: "service-row" },
        el("span", { class: "service-name" }, service),
        el("div", { class: "actions" }, remove, toggle)));
      if (isExpanded) {
        const { details, breach } = createDetails(entry);
        item.appendChild(details);
        breachCheck = { password: entry.password, container: breach };
      }
      rows.push(item);
    }
    if (!services.length) rows.push(el("li", {}, el("p", {}, "No passwords stored yet.")));
    else if (!visible.length) rows.push(el("li", {}, el("p", {}, "Service not found.")));
    list.replaceChildren(...rows);
    if (breachCheck) void renderBreachWarning(breachCheck.password, breachCheck.container);
  }

  const downloadButton = document.getElementById("download");
  onAction(downloadButton, "click", async () => {
    await withBusy(downloadButton, "Exporting…", async () => {
      downloadJson(`${session.username}_backup.json`, await exportBackup());
    });
  });
  const plaintextButton = document.getElementById("download-plaintext");
  onAction(plaintextButton, "click", async () => {
    if (!window.confirm("This file will contain your passwords in plain text. Anyone with the file can read them. Continue?")) return;
    await withBusy(plaintextButton, "Exporting…", async () => {
      downloadJson(`${session.username}_passwords.json`, await exportVault({ plaintext: true }));
    });
  });
  window.addEventListener("dispm:vault-changed", () => {
    void renderList().catch(reportError);
  });
  await renderList();
}

main().catch((error) => {
  showMessage(document.getElementById("messages") || document.body,
    error instanceof Error ? error.message : "Could not load the dashboard.");
});
