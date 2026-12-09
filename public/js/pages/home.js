import { ensureSupported, redirectIfLoggedIn } from "../ui.js";

function init() {
  if (!ensureSupported()) return;
  redirectIfLoggedIn();
}

init();
