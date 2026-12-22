// Runs only when the user clicks the toolbar button or presses the shortcut.
// It finds the login fields, asks FyberPass for a login, and fills them in.
// The choice of entry, and the permission to send it, happen in FyberPass.

import { findFields, fillFields, showMessage } from "./page.js";

const HOST = "com.fyberpass.bridge";

const ERRORS = {
  refused: "FyberPass không điền: bạn đã từ chối, hết thời gian chờ, hoặc chưa tạo két.",
  unavailable: "Không kết nối được với FyberPass. Hãy kiểm tra FyberPass đã được cài và mở được.",
  nohost: "Trình duyệt chưa liên lạc được với FyberPass. Hãy cài lại FyberPass rồi khởi động lại trình duyệt.",
  nofields: "Không thấy ô đăng nhập nào trên trang này. Hãy mở form đăng nhập trước.",
  moved: "Trang đã thay đổi nên FyberPass không điền.",
};

/** Asks FyberPass. An open port, unlike a single message, keeps this worker
 *  alive while the user unlocks the vault and decides. */
function ask(request) {
  return new Promise((resolve) => {
    const port = chrome.runtime.connectNative(HOST);
    port.onMessage.addListener((reply) => {
      resolve(reply);
      port.disconnect();
    });
    port.onDisconnect.addListener(() => {
      const missing = /not found|forbidden/i.test(chrome.runtime.lastError?.message ?? "");
      resolve({ ok: false, error: missing ? "nohost" : "unavailable" });
    });
    port.postMessage(request);
  });
}

async function run(target, func, ...args) {
  const [result] = await chrome.scripting.executeScript({ target, func, args });
  return result;
}

async function fill(tab) {
  let url;
  try {
    url = new URL(tab.url);
  } catch {
    return;
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") return;

  const found = await run({ tabId: tab.id }, findFields);
  // Everything after this is bound to this exact document, so a login cannot
  // land in a page that replaced it while the user was deciding.
  const page = { tabId: tab.id, documentIds: [found.documentId] };
  const tell = (code) => run(page, showMessage, ERRORS[code] ?? ERRORS.unavailable);
  if (!found.result) return tell("nofields");

  const reply = await ask({ origin: url.origin, password: found.result.password });
  if (!reply.ok) return tell(reply.error);
  const done = await run(page, fillFields, url.origin, reply.username, reply.password);
  if (!done.result) return tell("moved");
  await chrome.windows.update(tab.windowId, { focused: true });
}

const busy = new Set();

chrome.action.onClicked.addListener(async (tab) => {
  if (busy.has(tab.id)) return;
  busy.add(tab.id);
  try {
    await fill(tab);
  } catch (e) {
    // Browser pages, the extension store, or a tab closed in the meantime.
    console.warn("FyberPass:", e.message);
  } finally {
    busy.delete(tab.id);
  }
});
