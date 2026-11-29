"use strict";
(() => {
  const $ = id => document.getElementById(id);
  const encoder = new TextEncoder();
  let bundle = null;
  let busy = false;
  let unlockEpoch = 0;
  const publicMode = document.documentElement.dataset.mode === "public";
  const fromBase64 = value => Uint8Array.from(atob(value), c => c.charCodeAt(0));
  const status = (text, isError = false) => { $("message").textContent = text; $("message").classList.toggle("error", isError); };

  function lock() {
    if (publicMode) return;
    unlockEpoch += 1;
    bundle = null;
    $("report-frame").removeAttribute("srcdoc");
    $("report-frame").src = "about:blank";
    $("report-cards").replaceChildren();
    $("collection-title").textContent = "";
    $("collection-meta").textContent = "";
    $("collection-watermark").textContent = "";
    $("reader-title").textContent = "";
    $("password").value = "";
    $("password").type = "password";
    $("show-password").textContent = "显示";
    $("show-password").setAttribute("aria-pressed", "false");
    $("gate").hidden = false;
    $("library").hidden = true;
    $("reader").hidden = true;
    document.body.classList.remove("reading");
    document.title = "科研汇报 · 内部阅读";
    status("已锁定。再次阅读需重新输入密码。");
  }

  function openReport(report) {
    $("reader-title").textContent = report.title;
    $("report-frame").removeAttribute("src");
    $("report-frame").srcdoc = report.html;
    $("reader").hidden = false;
    $("library").hidden = true;
    document.body.classList.add("reading");
    $("close-reader").focus();
  }

  function render(value) {
    if (value.schema !== 1 || !Array.isArray(value.reports) || !value.reports.length || value.reports.length > 20 || value.reports.some(r => typeof r.title !== "string" || typeof r.html !== "string")) throw new Error("Invalid bundle");
    bundle = value;
    $("collection-title").textContent = value.portal_title || "科研汇报";
    $("collection-meta").textContent = [value.author, value.reader ? "阅读者：" + value.reader : "", value.release_date, value.version].filter(Boolean).join(" · ");
    $("report-count").textContent = value.reports.length + " 份记录";
    $("collection-watermark").textContent = value.watermark ? "内部科研资料 · 请勿外传。阅读者标签为提醒标记。" : "";
    $("report-cards").replaceChildren();
    value.reports.forEach((report, i) => {
      const card = document.createElement("button"); card.className = "report-card";
      const number = document.createElement("span"); number.className = "report-number"; number.textContent = String(i + 1).padStart(2, "0");
      const content = document.createElement("div");
      const title = document.createElement("h2"); title.textContent = report.title;
      const description = document.createElement("p"); description.textContent = report.description || "打开报告阅读全文";
      const action = document.createElement("span"); action.className = "report-action"; action.textContent = "阅读报告 ↗";
      content.append(title, description, action); card.append(number, content);
      card.addEventListener("click", () => openReport(report));
      $("report-cards").append(card);
    });
    $("gate").hidden = true; $("library").hidden = false;
    $("report-cards").querySelector("button").focus();
  }

  async function loadJson(path) {
    const response = await fetch(path, {cache: "no-store", credentials: "omit", referrerPolicy: "no-referrer"});
    if (!response.ok) throw new Error("Load failed");
    const text = await response.text();
    if (text.length > 95000000) throw new Error("Payload too large");
    return JSON.parse(text);
  }

  $("unlock-form").addEventListener("submit", async event => {
    event.preventDefault(); if (busy) return;
    if (!window.isSecureContext || !window.crypto?.subtle) { status("当前环境不支持安全解密。请在 HTTPS 页面使用 Safari、Chrome 或 Edge；微信内可尝试在浏览器中打开。", true); return; }
    busy = true; $("unlock-button").disabled = true; status("正在本机解密，请稍候…");
    const thisEpoch = ++unlockEpoch;
    let clear = null;
    try {
      const materialPromise = crypto.subtle.importKey("raw", encoder.encode($("password").value), "PBKDF2", false, ["deriveKey"]);
      $("password").value = "";
      const encrypted = await loadJson("payload.enc.json");
      const keys = ["schema", "cipher", "kdf", "iterations", "salt", "iv", "ciphertext"];
      if (Object.keys(encrypted).length !== keys.length || !keys.every(k => Object.hasOwn(encrypted, k)) || encrypted.schema !== 1 || encrypted.cipher !== "AES-256-GCM" || encrypted.kdf !== "PBKDF2-HMAC-SHA256" || !Number.isInteger(encrypted.iterations) || encrypted.iterations < 600000 || encrypted.iterations > 2000000) throw new Error("Invalid envelope");
      const salt = fromBase64(encrypted.salt), iv = fromBase64(encrypted.iv), ciphertext = fromBase64(encrypted.ciphertext);
      if (salt.length !== 32 || iv.length !== 12 || ciphertext.length < 16) throw new Error("Invalid fields");
      const key = await crypto.subtle.deriveKey({name: "PBKDF2", hash: "SHA-256", salt, iterations: encrypted.iterations}, await materialPromise, {name: "AES-GCM", length: 256}, false, ["decrypt"]);
      clear = new Uint8Array(await crypto.subtle.decrypt({name: "AES-GCM", iv, additionalData: encoder.encode("ResearchPublisher/v1"), tagLength: 128}, key, ciphertext));
      if (thisEpoch !== unlockEpoch) return;
      render(JSON.parse(new TextDecoder("utf-8", {fatal: true}).decode(clear)));
      status("");
    } catch { if (thisEpoch === unlockEpoch) { status("未能解锁。请核对密码；若仍失败，请联系汇报人检查文件是否完整。", true); $("password").focus(); } }
    finally { if (clear) clear.fill(0); $("password").value = ""; busy = false; $("unlock-button").disabled = false; }
  });
  $("show-password").addEventListener("click", () => { const show = $("password").type === "password"; $("password").type = show ? "text" : "password"; $("show-password").textContent = show ? "隐藏" : "显示"; $("show-password").setAttribute("aria-pressed", String(show)); });
  $("close-reader").addEventListener("click", () => { $("report-frame").removeAttribute("srcdoc"); $("report-frame").src = "about:blank"; $("reader").hidden = true; $("library").hidden = false; document.body.classList.remove("reading"); $("report-cards").querySelector("button")?.focus(); });
  $("lock-button").addEventListener("click", lock); $("reader-lock").addEventListener("click", lock);
  window.addEventListener("pagehide", lock);
  if (publicMode) {
    $("unlock-form").hidden = true;
    $("expiry-note").textContent = "此版本为明文阅读副本。";
    $("lock-button").hidden = true; $("reader-lock").hidden = true;
    loadJson("public.json").then(render).catch(() => status("未能载入阅读副本。", true));
  }
})();
