// Functions injected into the page. Each is sent as source text, so each must
// be self-contained: nothing outside its own body exists where it runs.

/** Marks the login fields of the top-level page.
 *  Returns null if there are none, else whether one is for a password. */
export function findFields() {
  const visible = (el) =>
    !el.disabled && !el.readOnly && el.getClientRects().length > 0 && getComputedStyle(el).visibility === "visible" &&
    (el.checkVisibility?.({ opacityProperty: true }) ?? true);
  const fields = [...document.querySelectorAll("input")].filter(visible);
  const hint = (el) => (el.autocomplete || "").toLowerCase();

  // "new-password" marks sign-up and change-password forms.
  const password = fields.find((el) => el.type === "password" && !hint(el).includes("new-password"));
  const textual = fields.filter((el) => ["text", "email", "tel", ""].includes(el.type));
  let username;
  if (password) {
    const before = textual.filter(
      (el) => el.form === password.form && el.compareDocumentPosition(password) & Node.DOCUMENT_POSITION_FOLLOWING,
    );
    username = before.find((el) => hint(el).includes("username")) ?? before.at(-1);
  } else {
    // First step of a two-step login. Only clear signs count, so that a search
    // or newsletter box is not taken for one.
    username = textual.find(
      (el) => /username|email/.test(hint(el)) || /user|login|email|account|identifier/i.test(`${el.name} ${el.id}`),
    );
  }
  if (!password && !username) return null;
  globalThis.__fyberpass = { username, password };
  return { password: Boolean(password) };
}

/** Fills the fields found earlier. Never submits the form. */
export function fillFields(origin, username, password) {
  const fields = globalThis.__fyberpass;
  delete globalThis.__fyberpass;
  if (location.origin !== origin || !fields) return false;
  const set = (el, value) => {
    if (!el?.isConnected || !value) return false;
    el.focus();
    // The prototype's setter, because frameworks such as React replace the
    // element's own and would otherwise not notice the change.
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set.call(el, value);
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
    return true;
  };
  const user = set(fields.username, username);
  // A field whose type changed, such as "show password", would display it.
  const pass = fields.password?.type === "password" && set(fields.password, password);
  return user || pass;
}

/** Shows a short message in the corner of the page. */
export function showMessage(text) {
  const box = document.createElement("div");
  const root = box.attachShadow({ mode: "closed" });
  const p = document.createElement("p");
  p.textContent = text;
  p.setAttribute("role", "status");
  p.style.cssText =
    "position:fixed;top:16px;right:16px;z-index:2147483647;max-width:320px;margin:0;padding:12px 16px;" +
    "font:14px/1.45 'Segoe UI',sans-serif;color:#f0faf5;background:#0d6e52;border-radius:8px;" +
    "box-shadow:0 4px 16px rgb(0 0 0/.3)";
  root.append(p);
  document.documentElement.append(box);
  setTimeout(() => box.remove(), 7000);
}
