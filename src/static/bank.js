/**
 * CORPUS BANK · Private Atelier Banking UI
 * Auth + Dual-Theme (CENERE Dark / Latte Light) + Dashboard Tabs + Hosted Checkout
 * Zero XSS: exclusively safe DOM node creation (createElement / textContent).
 */

import { createIcon } from "./icons.js";

const THEME_STORAGE_KEY = "corpus_bank_theme";

// =============================================================================
// THEME ENGINE (Synchronous Init — Zero Flash)
// =============================================================================
function getSavedTheme() {
  try {
    const saved = window.localStorage.getItem(THEME_STORAGE_KEY);
    return saved === "light" ? "light" : "dark";
  } catch {
    return "dark";
  }
}

function applyTheme(theme) {
  const next = theme === "light" ? "light" : "dark";
  document.documentElement.dataset.theme = next;
  try {
    window.localStorage.setItem(THEME_STORAGE_KEY, next);
  } catch {
    // Ignore storage quota / privacy mode errors
  }
  syncThemeToggleButton(next);
}

function syncThemeToggleButton(theme) {
  const btn = document.getElementById("btn-theme-toggle");
  if (!btn) return;
  const isLight = theme === "light";
  btn.replaceChildren(createIcon(isLight ? "moon" : "sun", 16));
  const label = isLight
    ? "Перемкнути на темну тему CENERE"
    : "Перемкнути на світлу тему Latte";
  btn.setAttribute("aria-label", label);
  btn.setAttribute("title", label);
}

applyTheme(getSavedTheme());

// =============================================================================
// SAFE DOM, URL, CLIPBOARD & FORMAT HELPERS
// =============================================================================
function el(tag, opts = {}, children = []) {
  const node = document.createElement(tag);
  if (opts.className) node.className = opts.className;
  if (opts.text !== undefined && opts.text !== null) {
    node.textContent = String(opts.text);
  }
  if (opts.attrs) {
    for (const [k, v] of Object.entries(opts.attrs)) {
      if (v !== undefined && v !== null) node.setAttribute(k, String(v));
    }
  }
  if (opts.on) {
    for (const [ev, fn] of Object.entries(opts.on)) {
      node.addEventListener(ev, fn);
    }
  }
  for (const child of children) {
    if (child !== null && child !== undefined) {
      node.appendChild(
        typeof child === "string" ? document.createTextNode(child) : child,
      );
    }
  }
  return node;
}

function safeHref(url, fallback = "/") {
  if (typeof url !== "string") return fallback;
  const trimmed = url.trim();
  if (/^https?:\/\//i.test(trimmed) || trimmed.startsWith("/")) {
    return trimmed;
  }
  return fallback;
}

function fmtUAH(val) {
  return `${Number(val || 0).toLocaleString("uk-UA", {
    minimumFractionDigits: 2,
    maximumFractionDigits: 2,
  })} ₴`;
}

function fmtSignedUAH(val) {
  const num = Number(val || 0);
  const sign = num > 0 ? "+" : num < 0 ? "−" : "";
  return `${sign}${fmtUAH(Math.abs(num))}`;
}

function fmtTime(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  return Number.isNaN(d.getTime())
    ? String(iso)
    : d.toLocaleString("uk-UA", {
        day: "2-digit",
        month: "2-digit",
        hour: "2-digit",
        minute: "2-digit",
      });
}

function fmtIbanReadable(iban) {
  const clean = String(iban || "").replace(/\s+/g, "");
  if (!clean) return "—";
  return clean.replace(/(.{4})(?=.)/g, "$1 ");
}

function fmtStatusLabel(status) {
  const map = {
    paid: "Оплачено",
    pending: "Очікує",
    refunded: "Повернено",
    partially_refunded: "Частк. поверн.",
    declined: "Відхилено",
  };
  return map[status] || String(status || "—");
}

async function copyToClipboard(text) {
  const value = String(text || "");
  if (!value) return false;
  if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
    try {
      await navigator.clipboard.writeText(value);
      return true;
    } catch {
      // Fallback below
    }
  }
  try {
    const area = document.createElement("textarea");
    area.value = value;
    area.setAttribute("readonly", "readonly");
    area.style.position = "fixed";
    area.style.opacity = "0";
    document.body.appendChild(area);
    area.select();
    const ok = document.execCommand("copy");
    document.body.removeChild(area);
    return ok;
  } catch {
    return false;
  }
}

let toastTimer = null;
function showToast(message, iconName = "check") {
  const box = document.getElementById("bank-toast");
  if (!box) return;
  box.replaceChildren(
    createIcon(iconName, 14),
    el("span", { text: message }),
  );
  box.classList.remove("is-hidden");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => box.classList.add("is-hidden"), 3400);
}

// =============================================================================
// MACOS WEB NOTIFICATIONS
// =============================================================================
function updatePushButtonLabel() {
  const btn = document.getElementById("btn-enable-push");
  if (!btn) return;
  btn.replaceChildren(createIcon("bell", 16));
  if (!("Notification" in window)) {
    btn.title = "Сповіщення недоступні у браузері";
    btn.setAttribute("aria-label", btn.title);
    btn.disabled = true;
    return;
  }
  if (Notification.permission === "granted") {
    btn.title = "Сповіщення macOS активні";
    btn.setAttribute("aria-label", btn.title);
    btn.classList.add("bank-pill--pos");
  } else if (Notification.permission === "denied") {
    btn.title = "Сповіщення заблоковано в налаштуваннях браузера";
    btn.setAttribute("aria-label", btn.title);
  } else {
    btn.title = "Увімкнути сповіщення macOS";
    btn.setAttribute("aria-label", btn.title);
  }
}

async function requestMacNotificationPermission() {
  if (!("Notification" in window)) {
    showToast("Браузер не підтримує Web Notifications", "bell");
    return false;
  }
  const perm = await Notification.requestPermission();
  updatePushButtonLabel();
  if (perm === "granted") {
    fireMacNotification(
      "CORPUS BANK · Сповіщення активні",
      "Кожне списання, поповнення й повернення відображатиметься на Mac.",
    );
    showToast("Сповіщення macOS увімкнено", "bell");
    return true;
  }
  showToast("Дозвіл на сповіщення не надано", "bell");
  return false;
}

function fireMacNotification(title, body) {
  if ("Notification" in window && Notification.permission === "granted") {
    try {
      new Notification(title, { body, silent: false });
    } catch {
      // Fallback handled by toast
    }
  }
}

// =============================================================================
// NETWORK CLIENT
// =============================================================================
async function bankFetch(path, options = {}) {
  const { method = "GET", body = null } = options;
  const headers = {};
  if (body !== null) headers["Content-Type"] = "application/json";
  const res = await fetch(path, {
    method,
    headers,
    credentials: "same-origin",
    body: body !== null ? JSON.stringify(body) : undefined,
  });
  const data = await res.json().catch(() => null);
  if (!res.ok) {
    const err = new Error((data && data.detail) || `Помилка (${res.status})`);
    err.status = res.status;
    throw err;
  }
  return data;
}

// =============================================================================
// APPLICATION STATE
// =============================================================================
let currentUser = null;
let isAuthGateVisible = false;
let activeWorkspaceTab = "overview";
let activeInvoiceFilter = "all";
let lastDashboardData = null;
let lastSeenLedgerId = 0;
let selectedCardId = null;

function isStaffUser(user) {
  return Boolean(user && (user.role === "admin" || user.role === "operator"));
}

function isAnyModalOpen() {
  const receiptModal = document.getElementById("receipt-modal");
  const topupModal = document.getElementById("topup-modal");
  const receiptOpen = receiptModal && !receiptModal.classList.contains("is-hidden");
  const topupOpen = topupModal && !topupModal.classList.contains("is-hidden");
  return Boolean(receiptOpen || topupOpen);
}

function closeModalById(id) {
  const modal = document.getElementById(id);
  if (modal) modal.classList.add("is-hidden");
}

function hydrateStaticChrome(page) {
  syncThemeToggleButton(getSavedTheme());
  updatePushButtonLabel();

  const refreshBtn = document.getElementById("btn-refresh-bank");
  if (refreshBtn) {
    refreshBtn.replaceChildren(createIcon("refresh", 16));
  }

  const logoutBtn = document.getElementById("btn-logout-bank");
  if (logoutBtn) {
    logoutBtn.replaceChildren(
      createIcon("logout", 14),
      el("span", { text: "Вийти" }),
    );
  }

  const closeReceiptBtn = document.getElementById("btn-close-receipt-modal");
  if (closeReceiptBtn) {
    closeReceiptBtn.replaceChildren(createIcon("close", 16));
  }

  const closeTopupBtn = document.getElementById("btn-close-topup-modal");
  if (closeTopupBtn) {
    closeTopupBtn.replaceChildren(createIcon("close", 16));
  }

  if (page === "pay") {
    const cabinetLink = document.getElementById("link-bank-cabinet");
    if (cabinetLink) {
      cabinetLink.replaceChildren(
        el("span", { text: "Кабінет банку" }),
        createIcon("arrow-up-right", 14),
      );
    }
  } else {
    renderWorkspaceNavLabels({ invoicesCount: 0, webhooksCount: 0 });
  }
}

function renderWorkspaceNavLabels({ invoicesCount = 0, webhooksCount = 0 }) {
  const defs = [
    { key: "overview", icon: "card", label: "Огляд і Картки", count: null },
    { key: "invoices", icon: "invoices", label: "Інвойси", count: invoicesCount },
    { key: "ledger", icon: "ledger", label: "Подвійна бухгалтерія", count: null },
    { key: "webhooks", icon: "webhook", label: "Webhooks", count: webhooksCount },
  ];
  for (const item of defs) {
    const tab = document.querySelector(
      `.bank-nav__tab[data-workspace-tab="${item.key}"]`,
    );
    if (!tab) continue;
    const nodes = [
      createIcon(item.icon, 15),
      el("span", { text: item.label }),
    ];
    if (item.count !== null) {
      nodes.push(el("span", { className: "bank-nav__count", text: String(item.count) }));
    }
    tab.replaceChildren(...nodes);
  }
}

function switchWorkspaceTab(tabName) {
  const allowed = ["overview", "invoices", "ledger", "webhooks"];
  let target = allowed.includes(tabName) ? tabName : "overview";
  if (target === "webhooks" && !isStaffUser(currentUser)) {
    target = "overview";
  }
  activeWorkspaceTab = target;

  for (const btn of document.querySelectorAll(".bank-nav__tab")) {
    const isActive = btn.dataset.workspaceTab === target;
    btn.classList.toggle("is-active", isActive);
    btn.setAttribute("aria-selected", isActive ? "true" : "false");
  }
  for (const panelKey of allowed) {
    const panel = document.getElementById(`panel-${panelKey}`);
    if (panel) panel.classList.toggle("is-hidden", panelKey !== target);
  }
}

function updateHeaderAuthState(user) {
  currentUser = user || null;
  const badge = document.getElementById("bank-user-badge");
  const logoutBtn = document.getElementById("btn-logout-bank");
  const nav = document.getElementById("bank-workspace-nav");

  if (badge) {
    if (currentUser) {
      badge.textContent = `${currentUser.full_name} · ${String(currentUser.role || "").toUpperCase()}`;
      badge.classList.remove("is-hidden");
    } else {
      badge.textContent = "";
      badge.classList.add("is-hidden");
    }
  }
  if (logoutBtn) {
    logoutBtn.classList.toggle("is-hidden", !currentUser);
  }
  if (nav) {
    nav.classList.toggle("is-hidden", !currentUser);
  }
}

// =============================================================================
// ZERO-XSS LOGIN CARD (DASHBOARD & HOSTED CHECKOUT)
// =============================================================================
function buildLoginCard({ title, subtitle, onAuthenticated, wrapCard = true }) {
  const errorBox = el("div", { className: "pay-error is-hidden" });
  const emailInput = el("input", {
    className: "auth-input",
    attrs: {
      type: "email",
      name: "email",
      autocomplete: "username",
      placeholder: "you@corpusterrae.ua",
      required: "required",
    },
  });
  const passwordInput = el("input", {
    className: "auth-input",
    attrs: {
      type: "password",
      name: "password",
      autocomplete: "current-password",
      placeholder: "••••••••",
      required: "required",
    },
  });
  const submitBtn = el("button", {
    className: "bank-btn bank-btn--primary bank-btn--full",
    text: "Увійти в CORPUS BANK",
    attrs: { type: "submit" },
  });

  const fillDevAccount = (email) => {
    emailInput.value = email;
    passwordInput.focus();
  };

  const devHint = el("div", { className: "dev-hint" }, [
    el("span", {
      className: "micro-label",
      text: "DEV-АКАУНТИ ДЛЯ ЛОКАЛЬНОЇ ПЕРЕВІРКИ",
    }),
    el("div", { className: "dev-hint__row" }, [
      el("span", { text: "Admin · bank.admin@corpusbank.ua" }),
      el("button", {
        className: "bank-btn bank-btn--subtle bank-btn--sm",
        text: "Підставити",
        attrs: { type: "button" },
        on: { click: () => fillDevAccount("bank.admin@corpusbank.ua") },
      }),
    ]),
    el("div", { className: "dev-hint__row" }, [
      el("span", { text: "Client · hmarasvatoslav@gmail.com" }),
      el("button", {
        className: "bank-btn bank-btn--subtle bank-btn--sm",
        text: "Підставити",
        attrs: { type: "button" },
        on: { click: () => fillDevAccount("hmarasvatoslav@gmail.com") },
      }),
    ]),
  ]);

  const form = el(
    "form",
    {
      className: "auth-form",
      on: {
        submit: async (ev) => {
          ev.preventDefault();
          if (submitBtn.disabled) return;
          errorBox.classList.add("is-hidden");
          errorBox.textContent = "";
          submitBtn.disabled = true;
          submitBtn.textContent = "Перевірка облікових даних…";
          try {
            const res = await bankFetch("/api/v1/auth/login", {
              method: "POST",
              body: {
                email: emailInput.value.trim(),
                password: passwordInput.value,
              },
            });
            updateHeaderAuthState(res.user);
            showToast(`Вітаємо, ${res.user.full_name}`, "shield");
            await onAuthenticated(res.user);
          } catch (err) {
            errorBox.textContent = err.message || "Помилка входу в CORPUS BANK";
            errorBox.classList.remove("is-hidden");
          } finally {
            submitBtn.disabled = false;
            submitBtn.textContent = "Увійти в CORPUS BANK";
          }
        },
      },
    },
    [
      el("div", { className: "pay-summary" }, [
        el("div", { className: "pay-summary__head" }, [
          el("span", {
            className: "micro-label",
            text: "ЗАХИЩЕНА СЕСІЯ · PBKDF2-HMAC-SHA256",
          }),
          createIcon("shield", 16),
        ]),
        el("h1", { className: "bank-section__title", text: title }),
        el("p", { className: "bank-muted", text: subtitle }),
      ]),
      errorBox,
      el("div", { className: "auth-field" }, [
        el("label", { text: "Email акаунта банку" }),
        emailInput,
      ]),
      el("div", { className: "auth-field" }, [
        el("label", { text: "Пароль" }),
        passwordInput,
      ]),
      submitBtn,
      devHint,
    ],
  );

  return wrapCard ? el("div", { className: "pay-card" }, [form]) : form;
}

function showDashboardAuthGate() {
  isAuthGateVisible = true;
  updateHeaderAuthState(null);
  const gate = document.getElementById("bank-auth-gate");
  const content = document.getElementById("bank-dashboard-content");
  if (content) content.classList.add("is-hidden");
  if (!gate) return;
  gate.replaceChildren(
    buildLoginCard({
      title: "Вхід у кабінет CORPUS BANK",
      subtitle:
        "Увійдіть під власним клієнтським або операторським обліковим записом.",
      onAuthenticated: async () => {
        isAuthGateVisible = false;
        gate.classList.add("is-hidden");
        gate.replaceChildren();
        await loadDashboard();
      },
    }),
  );
  gate.classList.remove("is-hidden");
}

async function handleLogout(page) {
  try {
    await bankFetch("/api/v1/auth/logout", { method: "POST" });
  } catch {
    // Ignore logout network issues and clear local state anyway
  }
  updateHeaderAuthState(null);
  lastSeenLedgerId = 0;
  lastDashboardData = null;
  selectedCardId = null;
  closeModalById("receipt-modal");
  closeModalById("topup-modal");
  showToast("Сесію CORPUS BANK завершено", "logout");
  if (page === "dashboard") {
    showDashboardAuthGate();
  } else if (page === "pay") {
    await loadHostedCheckout();
  }
}

// =============================================================================
// ARCHIVAL RECEIPT PAPER & MODALS
// =============================================================================
function buildCopyButton({ text, label, toastMessage, compactReceipt = false }) {
  const btn = el(
    "button",
    {
      className: compactReceipt ? "receipt-copy-btn" : "virtual-card__copy-btn",
      attrs: {
        type: "button",
        title: `Копіювати ${text}`,
      },
    },
    [createIcon("copy", 13), el("span", { text: label })],
  );

  let resetTimer = null;
  btn.addEventListener("click", async (ev) => {
    ev.stopPropagation();
    const ok = await copyToClipboard(text);
    if (!ok) {
      showToast("Не вдалося скопіювати в буфер обміну", "close");
      return;
    }
    btn.classList.add("is-copied");
    btn.replaceChildren(createIcon("check", 13), el("span", { text: "Скопійовано" }));
    showToast(toastMessage, "check");
    clearTimeout(resetTimer);
    resetTimer = setTimeout(() => {
      btn.classList.remove("is-copied");
      btn.replaceChildren(createIcon("copy", 13), el("span", { text: label }));
    }, 1800);
  });

  return btn;
}

function buildReceiptElement(rec) {
  const receiptCode = rec.bank_receipt_code || "";
  return el("div", { className: "receipt-paper" }, [
    el("div", { className: "receipt-paper__head" }, [
      el("div", {
        className: "receipt-paper__title",
        text: "CORPUS BANK · ЕЛЕКТРОННА КВИТАНЦІЯ",
      }),
      el("div", { className: "receipt-paper__code-row" }, [
        el("span", { text: receiptCode || "БЕЗ КОДУ" }),
        receiptCode
          ? buildCopyButton({
              text: receiptCode,
              label: "Копіювати",
              toastMessage: `Код квитанції ${receiptCode} скопійовано`,
              compactReceipt: true,
            })
          : null,
      ]),
    ]),
    el("div", { className: "receipt-paper__row" }, [
      el("span", { className: "receipt-paper__label", text: "Мерчант:" }),
      el("strong", { text: rec.merchant_name || "CORPUS TERRAE" }),
    ]),
    el("div", { className: "receipt-paper__row" }, [
      el("span", { className: "receipt-paper__label", text: "Замовлення:" }),
      el("strong", { text: `№${rec.external_order_id}` }),
    ]),
    el("div", { className: "receipt-paper__row" }, [
      el("span", { className: "receipt-paper__label", text: "Статус:" }),
      el("strong", { text: fmtStatusLabel(rec.status).toUpperCase() }),
    ]),
    el("div", { className: "receipt-paper__row" }, [
      el("span", { className: "receipt-paper__label", text: "Платник:" }),
      el("span", {
        text: rec.payer_name
          ? `${rec.payer_name}${rec.card_last4 ? ` (•••• ${rec.card_last4})` : ""}`
          : "—",
      }),
    ]),
    el("div", { className: "receipt-paper__row" }, [
      el("span", { className: "receipt-paper__label", text: "Сума:" }),
      el("strong", { text: fmtUAH(rec.amount) }),
    ]),
    rec.refunded_amount > 0
      ? el("div", { className: "receipt-paper__row" }, [
          el("span", { className: "receipt-paper__label", text: "Повернено:" }),
          el("strong", { text: fmtUAH(rec.refunded_amount) }),
        ])
      : null,
    rec.balance_after !== undefined
      ? el("div", { className: "receipt-paper__row" }, [
          el("span", { className: "receipt-paper__label", text: "Залишок на картці:" }),
          el("strong", { text: fmtUAH(rec.balance_after) }),
        ])
      : null,
    el("div", { className: "receipt-paper__row" }, [
      el("span", { className: "receipt-paper__label", text: "Дата/час:" }),
      el("span", { text: fmtTime(rec.paid_at || rec.created_at) }),
    ]),
    el("div", { className: "receipt-paper__row" }, [
      el("span", { className: "receipt-paper__label", text: "Інвойс UUID:" }),
      el("span", {
        text: `${String(rec.invoice_id || "").slice(0, 18)}…`,
        attrs: { title: rec.invoice_id || "" },
      }),
    ]),
  ]);
}

function openReceiptModal(invoice) {
  const modal = document.getElementById("receipt-modal");
  const body = document.getElementById("receipt-modal-body");
  if (!modal || !body) return;

  body.replaceChildren(
    buildReceiptElement(invoice),
    el("div", { className: "bank-modal__actions" }, [
      el(
        "button",
        {
          className: "bank-btn bank-btn--primary",
          attrs: { type: "button" },
          on: { click: () => window.print() },
        },
        [createIcon("invoices", 14), el("span", { text: "Друкувати / PDF" })],
      ),
      el("button", {
        className: "bank-btn bank-btn--subtle",
        text: "Закрити",
        attrs: { type: "button" },
        on: { click: () => closeModalById("receipt-modal") },
      }),
    ]),
  );
  modal.classList.remove("is-hidden");
}

function openTopupModal(account) {
  const modal = document.getElementById("topup-modal");
  const body = document.getElementById("topup-modal-body");
  if (!modal || !body) return;

  const errorBox = el("div", { className: "pay-error is-hidden" });
  const amountInput = el("input", {
    className: "auth-input mono",
    attrs: {
      type: "number",
      name: "amount",
      min: "100",
      max: "250000",
      step: "100",
      value: "10000",
      required: "required",
    },
  });
  const submitBtn = el(
    "button",
    {
      className: "bank-btn bank-btn--primary bank-btn--full",
      attrs: { type: "submit" },
    },
    [createIcon("plus", 15), el("span", { text: "Поповнити рахунок" })],
  );

  const presets = [5000, 10000, 25000].map((presetVal) =>
    el("button", {
      className: "bank-btn bank-btn--subtle bank-btn--sm mono",
      text: `+${presetVal.toLocaleString("uk-UA")} ₴`,
      attrs: { type: "button" },
      on: {
        click: () => {
          amountInput.value = String(presetVal);
        },
      },
    }),
  );

  const form = el(
    "form",
    {
      className: "auth-form",
      on: {
        submit: async (ev) => {
          ev.preventDefault();
          if (submitBtn.disabled) return;
          errorBox.classList.add("is-hidden");
          const numericVal = Number(amountInput.value);
          if (!Number.isFinite(numericVal) || numericVal < 100 || numericVal > 250000) {
            errorBox.textContent = "Сума поповнення має бути від 100 до 250 000 ₴.";
            errorBox.classList.remove("is-hidden");
            return;
          }

          submitBtn.disabled = true;
          submitBtn.textContent = "Проведення емісії у ledger…";
          try {
            const res = await bankFetch(`/api/v1/accounts/${account.id}/topup`, {
              method: "POST",
              body: { amount: numericVal },
            });
            closeModalById("topup-modal");
            showToast(
              `Поповнено ${account.owner_name} на +${fmtUAH(res.amount)}`,
              "check",
            );
            fireMacNotification(
              `CORPUS BANK · +${fmtUAH(res.amount)}`,
              `${account.owner_name} · Новий залишок: ${fmtUAH(res.balance_after)}`,
            );
            await loadDashboard();
          } catch (err) {
            errorBox.textContent = err.message || "Помилка поповнення рахунку";
            errorBox.classList.remove("is-hidden");
          } finally {
            submitBtn.disabled = false;
            submitBtn.replaceChildren(
              createIcon("plus", 15),
              el("span", { text: "Поповнити рахунок" }),
            );
          }
        },
      },
    },
    [
      el("div", { className: "pay-summary" }, [
        el("span", { className: "micro-label", text: "ОТРИМУВАЧ ПОПОВНЕННЯ" }),
        el("div", {
          className: "pay-card-option__title",
          text: `${account.owner_name} · ${account.card_label || "Рахунок"}`,
        }),
        el("div", {
          className: "pay-card-option__meta",
          text: `Поточний баланс: ${fmtUAH(account.balance)} · ${fmtIbanReadable(account.account_number)}`,
        }),
      ]),
      errorBox,
      el("div", { className: "auth-field" }, [
        el("label", { text: "Швидкий вибір суми" }),
        el("div", { className: "topup-presets" }, presets),
      ]),
      el("div", { className: "auth-field" }, [
        el("label", { text: "Сума поповнення (UAH, від 100 до 250 000)" }),
        amountInput,
      ]),
      el("div", { className: "bank-modal__actions" }, [
        el("button", {
          className: "bank-btn bank-btn--subtle",
          text: "Скасувати",
          attrs: { type: "button" },
          on: { click: () => closeModalById("topup-modal") },
        }),
        submitBtn,
      ]),
    ],
  );

  body.replaceChildren(form);
  modal.classList.remove("is-hidden");
  amountInput.focus();
}

// =============================================================================
// DASHBOARD PAGE (/)
// =============================================================================
async function loadDashboard({ notifyNew = false } = {}) {
  try {
    const data = await bankFetch("/api/v1/dashboard");
    lastDashboardData = data;
    isAuthGateVisible = false;
    updateHeaderAuthState(data.current_user || currentUser);

    const gate = document.getElementById("bank-auth-gate");
    const content = document.getElementById("bank-dashboard-content");
    if (gate) gate.classList.add("is-hidden");
    if (content) content.classList.remove("is-hidden");

    const storeLink = document.getElementById("link-back-store");
    if (storeLink && data.store_url) {
      storeLink.href = safeHref(data.store_url, "/");
      storeLink.replaceChildren(
        el("span", { text: "До магазину" }),
        createIcon("arrow-up-right", 14),
      );
      storeLink.classList.remove("is-hidden");
    }

    const canSeeWebhooks = isStaffUser(currentUser);
    const webhooksTabBtn = document.getElementById("tab-webhooks-btn");
    if (webhooksTabBtn) {
      webhooksTabBtn.classList.toggle("is-hidden", !canSeeWebhooks);
    }
    if (!canSeeWebhooks && activeWorkspaceTab === "webhooks") {
      switchWorkspaceTab("overview");
    }

    renderWorkspaceNavLabels({
      invoicesCount: (data.invoices || []).length,
      webhooksCount: (data.webhooks || []).length,
    });

    renderKpiHeroStrip(data);
    renderChecksumBadge(data.ledger_checksum);
    renderDashboardCards(data.accounts || []);
    renderRecentActivity(data.ledger || []);
    renderDashboardInvoices(data.invoices || []);
    renderDashboardLedger(data.ledger || [], data.ledger_checksum);
    renderDashboardWebhooks(data.webhooks || []);

    const custEntries = (data.ledger || []).filter(
      (e) => e.account_type === "customer",
    );
    if (custEntries.length) {
      const maxId = Math.max(...custEntries.map((e) => e.id));
      if (notifyNew && lastSeenLedgerId > 0 && maxId > lastSeenLedgerId) {
        const fresh = custEntries
          .filter((e) => e.id > lastSeenLedgerId)
          .reverse();
        for (const ev of fresh) {
          const sign = ev.entry_type === "credit" ? "+" : "−";
          fireMacNotification(
            `CORPUS BANK · ${sign}${fmtUAH(ev.amount)}`,
            `${ev.description} · Залишок: ${fmtUAH(ev.balance_after)}`,
          );
        }
      }
      lastSeenLedgerId = maxId;
    }
  } catch (err) {
    if (err.status === 401) {
      if (!isAuthGateVisible) {
        showDashboardAuthGate();
      }
      return;
    }
    showToast(err.message || "Помилка завантаження дашборду", "close");
  }
}

function renderChecksumBadge(ledgerChecksum) {
  const checksumEl = document.getElementById("ledger-checksum-badge");
  if (!checksumEl) return;
  const val = Number(ledgerChecksum || 0);
  const isBalanced = Math.abs(val) < 0.005;
  checksumEl.className = `bank-pill ${isBalanced ? "bank-pill--pos" : "bank-pill--danger"}`;
  checksumEl.replaceChildren(
    createIcon(isBalanced ? "shield" : "close", 13),
    el("span", {
      text: isBalanced
        ? `Ledger SUM = ${fmtUAH(val)}`
        : `ПОМИЛКА LEDGER: ${fmtUAH(val)}`,
    }),
  );
}

function renderKpiHeroStrip(data) {
  const strip = document.getElementById("bank-kpi-strip");
  if (!strip) return;

  const accounts = data.accounts || [];
  const invoices = data.invoices || [];
  const customerAccounts = accounts.filter((a) => a.account_type !== "merchant");
  const merchantAccounts = accounts.filter((a) => a.account_type === "merchant");

  const availableTotal = customerAccounts.reduce(
    (sum, a) => sum + Number(a.balance || 0),
    0,
  );
  const merchantTotal = merchantAccounts.reduce(
    (sum, a) => sum + Number(a.balance || 0),
    0,
  );
  const paidInvoices = invoices.filter((i) => i.status === "paid");
  const pendingInvoices = invoices.filter((i) => i.status === "pending");
  const paidVolume = paidInvoices.reduce(
    (sum, i) => sum + Number(i.amount || 0),
    0,
  );

  const cards = customerAccounts.filter((a) => Boolean(a.card_id));
  const activeCards = cards.filter((a) => !a.is_frozen).length;

  const checksumVal = Number(data.ledger_checksum || 0);
  const isBalanced = Math.abs(checksumVal) < 0.005;

  const hasMerchant = merchantAccounts.length > 0;

  strip.replaceChildren(
    el("article", { className: "bank-kpi-cell" }, [
      el("div", { className: "bank-kpi-cell__label" }, [
        el("span", { text: "Доступний баланс" }),
        createIcon("card", 14),
      ]),
      el("div", { className: "bank-kpi-cell__value", text: fmtUAH(availableTotal) }),
      el("div", {
        className: "bank-kpi-cell__sub",
        text: `${customerAccounts.length} клієнтських рахунків`,
      }),
    ]),
    el("article", { className: "bank-kpi-cell" }, [
      el("div", { className: "bank-kpi-cell__label" }, [
        el("span", {
          text: hasMerchant ? "Рахунок мерчанта" : "Оплачено в магазині",
        }),
        createIcon("invoices", 14),
      ]),
      el("div", {
        className: "bank-kpi-cell__value",
        text: fmtUAH(hasMerchant ? merchantTotal : paidVolume),
      }),
      el("div", {
        className: "bank-kpi-cell__sub",
        text: hasMerchant
          ? "CORPUS TERRAE LLC · Settlement"
          : `${paidInvoices.length} підтверджених оплат`,
      }),
    ]),
    el("article", { className: "bank-kpi-cell" }, [
      el("div", { className: "bank-kpi-cell__label" }, [
        el("span", { text: "Контроль Ledger" }),
        createIcon("shield", 14),
      ]),
      el("div", {
        className: "bank-kpi-cell__value",
        text: `SUM = ${fmtUAH(checksumVal)}`,
      }),
      el(
        "div",
        {
          className: `bank-kpi-cell__sub ${isBalanced ? "bank-kpi-cell__sub--pos" : "bank-kpi-cell__sub--danger"}`,
        },
        [
          createIcon(isBalanced ? "check" : "close", 13),
          el("span", {
            text: isBalanced
              ? "Подвійний запис збалансовано"
              : "Виявлено дисбаланс проводок",
          }),
        ],
      ),
    ]),
    el("article", { className: "bank-kpi-cell" }, [
      el("div", { className: "bank-kpi-cell__label" }, [
        el("span", { text: "Картки та Інвойси" }),
        createIcon("ledger", 14),
      ]),
      el("div", {
        className: "bank-kpi-cell__value",
        text: `${activeCards}/${cards.length} · ${invoices.length}`,
      }),
      el("div", {
        className: "bank-kpi-cell__sub",
        text: `${paidInvoices.length} оплач. · ${pendingInvoices.length} очікують`,
      }),
    ]),
  );
}

function renderDashboardCards(accounts) {
  const grid = document.getElementById("bank-cards-grid");
  if (!grid) return;

  if (!accounts.length) {
    grid.replaceChildren(
      el("div", { className: "bank-empty" }, [
        createIcon("card", 24),
        el("div", { className: "bank-empty__title", text: "Рахунки відсутні" }),
        el("p", {
          className: "bank-muted",
          text: "До вашого профілю ще не прив'язано жодного віртуального рахунку.",
        }),
      ]),
    );
    return;
  }

  const allowTopup = isStaffUser(currentUser);

  const cards = accounts.map((acc) => {
    const isMerchant = acc.account_type === "merchant";
    const cardClasses = [
      "virtual-card",
      isMerchant ? "virtual-card--merchant" : "",
      acc.is_frozen ? "virtual-card--frozen" : "",
    ]
      .filter(Boolean)
      .join(" ");

    const actions = [];
    if (!isMerchant) {
      if (allowTopup) {
        actions.push(
          el(
            "button",
            {
              className: "bank-btn bank-btn--primary bank-btn--sm",
              attrs: { type: "button" },
              on: { click: () => openTopupModal(acc) },
            },
            [createIcon("plus", 14), el("span", { text: "Поповнити" })],
          ),
        );
      }
      if (acc.card_id) {
        const freezeBtn = el(
          "button",
          {
            className: acc.is_frozen
              ? "bank-btn bank-btn--subtle bank-btn--sm"
              : "bank-btn bank-btn--danger bank-btn--sm",
            attrs: { type: "button" },
            on: {
              click: async () => {
                if (freezeBtn.disabled) return;
                freezeBtn.disabled = true;
                try {
                  await bankFetch(`/api/v1/cards/${acc.card_id}/freeze`, {
                    method: "PATCH",
                    body: { is_frozen: !acc.is_frozen },
                  });
                  showToast(
                    acc.is_frozen ? "Картку розморожено" : "Картку заморожено",
                    acc.is_frozen ? "unlock" : "lock",
                  );
                  await loadDashboard();
                } catch (err) {
                  showToast(err.message || "Помилка зміни статусу картки", "close");
                } finally {
                  freezeBtn.disabled = false;
                }
              },
            },
          },
          [
            createIcon(acc.is_frozen ? "unlock" : "lock", 14),
            el("span", { text: acc.is_frozen ? "Розморозити" : "Заморозити" }),
          ],
        );
        actions.push(freezeBtn);
      }
    }

    const statusBadge = isMerchant
      ? el("span", { className: "status-badge status-badge--merchant", text: "MERCHANT" })
      : acc.is_frozen
        ? el("span", { className: "status-badge status-badge--frozen", text: "FROZEN" })
        : el("span", { className: "status-badge status-badge--paid", text: "ACTIVE" });

    const expLabel =
      acc.exp_month && acc.exp_year
        ? `${String(acc.exp_month).padStart(2, "0")}/${String(acc.exp_year).slice(-2)}`
        : "UAH";

    return el("article", { className: cardClasses }, [
      el("div", { className: "virtual-card__top" }, [
        el("div", { className: "virtual-card__identity" }, [
          el("span", { className: "virtual-card__chip" }),
          el("div", {
            className: "virtual-card__label",
            text: acc.card_label || acc.owner_name,
            attrs: { title: acc.card_label || acc.owner_name },
          }),
        ]),
        el("div", { className: "virtual-card__brand-row" }, [
          el("span", {
            className: "virtual-card__brand",
            text: isMerchant ? "SETTLEMENT" : acc.brand || "CARD",
          }),
          statusBadge,
        ]),
      ]),

      el("div", { className: "virtual-card__balance-wrap" }, [
        el("span", { className: "micro-label", text: "ДОСТУПНИЙ ЗАЛИШОК" }),
        el("div", { className: "virtual-card__balance", text: fmtUAH(acc.balance) }),
      ]),

      el("div", { className: "virtual-card__pan-row" }, [
        el("span", {
          text: acc.last4 ? `•••• •••• •••• ${acc.last4}` : "РОЗРАХУНКОВИЙ РАХУНОК",
        }),
        el("span", { text: expLabel }),
      ]),

      el("div", { className: "virtual-card__iban-bar" }, [
        el("span", {
          className: "virtual-card__iban",
          text: fmtIbanReadable(acc.account_number),
          attrs: { title: acc.account_number },
        }),
        buildCopyButton({
          text: acc.account_number,
          label: "IBAN",
          toastMessage: `IBAN ${acc.account_number} скопійовано`,
        }),
      ]),

      el("div", { className: "virtual-card__owner" }, [
        el("span", {
          className: "virtual-card__owner-text",
          text: `${acc.owner_name} · ${acc.owner_email}`,
          attrs: { title: `${acc.owner_name} (${acc.owner_email})` },
        }),
      ]),

      actions.length ? el("div", { className: "virtual-card__actions" }, actions) : null,
    ]);
  });

  grid.replaceChildren(...cards);
}

function renderRecentActivity(entries) {
  const container = document.getElementById("bank-recent-activity");
  if (!container) return;

  const recent = entries.slice(0, 8);
  if (!recent.length) {
    container.replaceChildren(
      el("div", { className: "bank-empty" }, [
        createIcon("ledger", 22),
        el("div", { className: "bank-empty__title", text: "Операцій ще немає" }),
        el("p", {
          className: "bank-muted",
          text: "Останні проводки по рахунках з'являться одразу після першої оплати або поповнення.",
        }),
      ]),
    );
    return;
  }

  const rows = recent.map((entry) => {
    const isCredit = entry.entry_type === "credit";
    return el("div", { className: "activity-row" }, [
      el("div", { className: "activity-row__main" }, [
        el("span", {
          className: "activity-row__title",
          text: entry.description,
          attrs: { title: entry.description },
        }),
        el("span", {
          className: "activity-row__sub",
          text: `${entry.owner_name} · TX ${String(entry.tx_group_id || "").slice(0, 8)}`,
        }),
      ]),
      el("span", {
        className: "activity-row__time",
        text: fmtTime(entry.created_at),
      }),
      el("span", {
        className: `activity-row__amount ${isCredit ? "bank-amount--credit" : "bank-amount--debit"}`,
        text: `${isCredit ? "+" : "−"}${fmtUAH(entry.amount)}`,
      }),
      el("span", {
        className: "activity-row__balance",
        text: `Залишок: ${fmtUAH(entry.balance_after)}`,
      }),
    ]);
  });

  container.replaceChildren(...rows);
}

function matchesInvoiceFilter(inv, filterKey) {
  if (filterKey === "all") return true;
  if (filterKey === "refunded") {
    return inv.status === "refunded" || inv.status === "partially_refunded";
  }
  return inv.status === filterKey;
}

function renderDashboardInvoices(invoices) {
  const filtersHost = document.getElementById("bank-invoice-filters");
  const container = document.getElementById("bank-invoices-container");
  if (!container) return;

  const filterDefs = [
    { key: "all", label: "Усі" },
    { key: "paid", label: "Оплачені" },
    { key: "pending", label: "Очікують" },
    { key: "refunded", label: "Повернені" },
    { key: "declined", label: "Відхилені" },
  ];

  if (filtersHost) {
    filtersHost.replaceChildren(
      ...filterDefs.map((f) => {
        const count = invoices.filter((inv) => matchesInvoiceFilter(inv, f.key)).length;
        const isActive = activeInvoiceFilter === f.key;
        return el(
          "button",
          {
            className: `filter-pill${isActive ? " is-active" : ""}`,
            attrs: { type: "button" },
            on: {
              click: () => {
                activeInvoiceFilter = f.key;
                renderDashboardInvoices(invoices);
              },
            },
          },
          [
            el("span", { text: f.label }),
            el("span", { className: "filter-pill__count", text: String(count) }),
          ],
        );
      }),
    );
  }

  const filtered = invoices.filter((inv) =>
    matchesInvoiceFilter(inv, activeInvoiceFilter),
  );

  if (!filtered.length) {
    container.replaceChildren(
      el("div", { className: "bank-empty" }, [
        createIcon("invoices", 24),
        el("div", {
          className: "bank-empty__title",
          text:
            invoices.length === 0
              ? "Інвойсів ще немає"
              : "За цим фільтром інвойсів не знайдено",
        }),
        el("p", {
          className: "bank-muted",
          text:
            invoices.length === 0
              ? "Оформіть замовлення в CORPUS TERRAE та оберіть оплату через CORPUS BANK."
              : "Спробуйте перемкнути фільтр на «Усі», щоб побачити повну історію рахунків.",
        }),
      ]),
    );
    return;
  }

  const tbodyRows = filtered.map((inv) => {
    const actionNodes = [];
    if (inv.status === "pending" || inv.status === "declined") {
      actionNodes.push(
        el(
          "a",
          {
            className: "bank-btn bank-btn--primary bank-btn--sm",
            attrs: { href: `/pay/${encodeURIComponent(inv.invoice_id)}` },
            on: { click: (ev) => ev.stopPropagation() },
          },
          [el("span", { text: "Оплатити" }), createIcon("arrow-up-right", 13)],
        ),
      );
    }
    if (inv.bank_receipt_code) {
      actionNodes.push(
        el(
          "button",
          {
            className: "bank-btn bank-btn--subtle bank-btn--sm mono",
            attrs: { type: "button" },
            on: {
              click: (ev) => {
                ev.stopPropagation();
                openReceiptModal(inv);
              },
            },
          },
          [createIcon("invoices", 13), el("span", { text: inv.bank_receipt_code })],
        ),
      );
    }

    const row = el(
      "tr",
      {
        className: inv.bank_receipt_code ? "is-clickable" : "",
        on: inv.bank_receipt_code
          ? { click: () => openReceiptModal(inv) }
          : undefined,
      },
      [
        el("td", {}, [
          el("strong", { text: `№${inv.external_order_id}` }),
          el("span", {
            className: "table-sub",
            text: `${inv.merchant_name} · ${inv.description || "Оплата замовлення"}`,
          }),
          inv.decline_reason
            ? el("span", {
                className: "table-sub table-sub--danger",
                text: inv.decline_reason,
              })
            : null,
        ]),
        el("td", {}, [
          el("span", { text: inv.payer_name || "—" }),
          inv.card_last4
            ? el("span", {
                className: "table-sub mono",
                text: `•••• ${inv.card_last4}`,
              })
            : null,
        ]),
        el("td", {}, [
          el("span", {
            className: `status-badge status-badge--${inv.status}`,
            text: fmtStatusLabel(inv.status),
          }),
        ]),
        el("td", {
          className: "col-mono",
          text: fmtTime(inv.paid_at || inv.created_at),
        }),
        el("td", { className: "col-num" }, [
          el("strong", { className: "bank-amount", text: fmtUAH(inv.amount) }),
          inv.refunded_amount > 0
            ? el("span", {
                className: "table-sub mono",
                text: `Поверн.: ${fmtUAH(inv.refunded_amount)}`,
              })
            : null,
        ]),
        el("td", { className: "col-actions" }, actionNodes),
      ],
    );
    return row;
  });

  container.replaceChildren(
    el("div", { className: "bank-table-wrap" }, [
      el("table", { className: "bank-table" }, [
        el("thead", {}, [
          el("tr", {}, [
            el("th", { text: "Замовлення / Мерчант" }),
            el("th", { text: "Платник / Картка" }),
            el("th", { text: "Статус" }),
            el("th", { text: "Дата" }),
            el("th", { className: "col-num", text: "Сума" }),
            el("th", { className: "col-actions", text: "Дії" }),
          ]),
        ]),
        el("tbody", {}, tbodyRows),
      ]),
    ]),
  );
}

function renderDashboardLedger(entries, ledgerChecksum) {
  const verifyHost = document.getElementById("bank-ledger-verify-bar");
  const container = document.getElementById("bank-ledger-container");
  if (!container) return;

  const val = Number(ledgerChecksum || 0);
  const isBalanced = Math.abs(val) < 0.005;

  if (verifyHost) {
    verifyHost.replaceChildren(
      el(
        "div",
        {
          className: `ledger-verify-bar${isBalanced ? "" : " ledger-verify-bar--danger"}`,
        },
        [
          el("div", { className: "ledger-verify-bar__left" }, [
            createIcon(isBalanced ? "shield" : "close", 16),
            el("span", {
              text: isBalanced
                ? "Інваріант подвійного запису підтверджено · кожен DEBIT збалансовано парним CREDIT"
                : "УВАГА: порушення інваріанту подвійного запису!",
            }),
          ]),
          el("span", {
            className: "ledger-verify-bar__sum",
            text: `SUM(signed_amount) = ${fmtUAH(val)} · ${entries.length} проводок`,
          }),
        ],
      ),
    );
  }

  if (!entries.length) {
    container.replaceChildren(
      el("div", { className: "bank-empty" }, [
        createIcon("ledger", 24),
        el("div", { className: "bank-empty__title", text: "Проводок ще немає" }),
        el("p", {
          className: "bank-muted",
          text: "Усі рухи коштів автоматично фіксуються в append-only журналі ledger_entries.",
        }),
      ]),
    );
    return;
  }

  const tbodyRows = entries.map((entry) => {
    const isCredit = entry.entry_type === "credit";
    const txShort = String(entry.tx_group_id || "").slice(0, 12);
    return el("tr", {}, [
      el("td", {
        className: "col-mono",
        text: txShort,
        attrs: { title: entry.tx_group_id || "" },
      }),
      el("td", {}, [
        el("strong", { text: entry.owner_name }),
        el("span", {
          className: "table-sub mono",
          text: String(entry.account_type || "").toUpperCase(),
        }),
      ]),
      el("td", {
        className: "col-trunc",
        text: entry.description,
        attrs: { title: entry.description },
      }),
      el("td", {}, [
        el("span", {
          className: `status-badge ${isCredit ? "status-badge--credit" : "status-badge--debit"}`,
          text: String(entry.entry_type || "").toUpperCase(),
        }),
      ]),
      el("td", {
        className: `col-num bank-amount ${isCredit ? "bank-amount--credit" : "bank-amount--debit"}`,
        text: fmtSignedUAH(entry.signed_amount),
      }),
      el("td", {
        className: "col-num",
        text: fmtUAH(entry.balance_after),
      }),
      el("td", {
        className: "col-mono",
        text: fmtTime(entry.created_at),
      }),
    ]);
  });

  container.replaceChildren(
    el("div", { className: "bank-table-wrap" }, [
      el("table", { className: "bank-table" }, [
        el("thead", {}, [
          el("tr", {}, [
            el("th", { text: "TX Group" }),
            el("th", { text: "Рахунок" }),
            el("th", { text: "Опис операції" }),
            el("th", { text: "Тип" }),
            el("th", { className: "col-num", text: "Сума" }),
            el("th", { className: "col-num", text: "Залишок після" }),
            el("th", { text: "Час" }),
          ]),
        ]),
        el("tbody", {}, tbodyRows),
      ]),
    ]),
  );
}

function renderDashboardWebhooks(webhooks) {
  const container = document.getElementById("bank-webhooks-container");
  if (!container) return;

  if (!webhooks.length) {
    container.replaceChildren(
      el("div", { className: "bank-empty" }, [
        createIcon("webhook", 24),
        el("div", {
          className: "bank-empty__title",
          text: "HMAC-вебхуків ще немає",
        }),
        el("p", {
          className: "bank-muted",
          text: "Спроби доставки підписаних подій Transactional Outbox з'являться після першої оплати або рефанду.",
        }),
      ]),
    );
    return;
  }

  const tbodyRows = webhooks.map((wh) => {
    const ok = wh.http_status >= 200 && wh.http_status < 300;
    return el("tr", {}, [
      el("td", {}, [
        el("strong", { className: "mono", text: wh.event_type }),
        el("span", {
          className: "table-sub mono",
          text: `Invoice ${String(wh.invoice_id || "").slice(0, 12)}…`,
          attrs: { title: wh.invoice_id || "" },
        }),
      ]),
      el("td", {}, [
        el("span", {
          className: `status-badge ${ok ? "status-badge--ok" : "status-badge--declined"}`,
          text: `HTTP ${wh.http_status ?? "ERR"} · ${wh.attempts}x`,
        }),
      ]),
      el("td", {
        className: "col-trunc mono",
        text: wh.target_url,
        attrs: { title: wh.target_url },
      }),
      el("td", {
        className: "col-mono",
        text: wh.signature_preview,
      }),
      el("td", {
        className: "col-mono",
        text: fmtTime(wh.created_at),
      }),
    ]);
  });

  container.replaceChildren(
    el("div", { className: "bank-table-wrap" }, [
      el("table", { className: "bank-table" }, [
        el("thead", {}, [
          el("tr", {}, [
            el("th", { text: "Подія / Інвойс" }),
            el("th", { text: "Статус / Спроби" }),
            el("th", { text: "Цільовий URL" }),
            el("th", { text: "HMAC-SHA256 Підпис" }),
            el("th", { text: "Час" }),
          ]),
        ]),
        el("tbody", {}, tbodyRows),
      ]),
    ]),
  );
}

// =============================================================================
// HOSTED CHECKOUT PAGE (/pay/{invoice_id})
// =============================================================================
async function loadHostedCheckout() {
  const root = document.getElementById("pay-root");
  if (!root) return;
  const parts = window.location.pathname.split("/").filter(Boolean);
  const invoiceId = parts[parts.length - 1];

  try {
    const data = await bankFetch(
      `/api/v1/invoices/${encodeURIComponent(invoiceId)}`,
    );
    updateHeaderAuthState(data.current_user || currentUser);
    const inv = data.invoice;
    const cards = data.cards || [];

    if (!selectedCardId && cards.length) {
      const preferred =
        cards.find((c) => c.is_owner_match && !c.is_frozen) ||
        cards.find((c) => !c.is_frozen) ||
        cards[0];
      selectedCardId = preferred.card_id;
    }

    renderHostedCheckout(root, inv, cards, "");
  } catch (err) {
    if (err.status === 401) {
      updateHeaderAuthState(null);
      root.replaceChildren(
        buildLoginCard({
          title: "Підтвердіть особу для оплати",
          subtitle:
            "Увійдіть у свій акаунт CORPUS BANK, щоб обрати власну картку та сплатити інвойс.",
          wrapCard: false,
          onAuthenticated: async () => {
            await loadHostedCheckout();
          },
        }),
      );
      return;
    }
    root.replaceChildren(
      el("div", { className: "pay-error", text: err.message }),
      el(
        "a",
        {
          className: "bank-btn bank-btn--subtle",
          attrs: { href: "/" },
        },
        [createIcon("arrow-left", 14), el("span", { text: "Повернутися в кабінет банку" })],
      ),
    );
  }
}

function resolveTargetOrigin(returnUrl) {
  if (returnUrl) {
    try {
      const parsed = new URL(returnUrl, window.location.origin);
      if (parsed.origin && parsed.origin !== "null") {
        return parsed.origin;
      }
    } catch {
      // Fallback to own origin below
    }
  }
  return window.location.origin;
}

function renderHostedCheckout(root, inv, cards, errorMsg, paidResult = null) {
  const safeReturnUrl = safeHref(inv.return_url, "/");

  if (paidResult || inv.status === "paid") {
    const receiptObj = paidResult || inv;
    const webhookDelivered = Boolean(paidResult?.webhook?.delivered);
    const badgeText = paidResult
      ? webhookDelivered
        ? "ОПЛАЧЕНО · WEBHOOK ДОСТАВЛЕНО"
        : "ОПЛАЧЕНО · WEBHOOK У ЧЕРЗІ"
      : "ОПЛАЧЕНО";
    const badgeClass =
      paidResult && !webhookDelivered
        ? "status-badge status-badge--pending"
        : "status-badge status-badge--paid";
    const separator = safeReturnUrl.includes("?") ? "&" : "?";
    const returnHref = `${safeReturnUrl}${separator}paid_order=${encodeURIComponent(inv.external_order_id)}&bank_receipt=${encodeURIComponent(receiptObj.bank_receipt_code || "")}`;

    root.replaceChildren(
      el("div", { className: "pay-summary" }, [
        el("div", { className: "pay-summary__head" }, [
          el("span", { className: badgeClass, text: badgeText }),
          createIcon("shield", 16),
        ]),
        el("div", { className: "pay-amount-hero", text: fmtUAH(inv.amount) }),
        el("div", {
          className: "bank-muted",
          text: `${inv.merchant_name} · Замовлення №${inv.external_order_id}`,
        }),
      ]),
      buildReceiptElement(receiptObj),
      el("div", { className: "pay-card-list" }, [
        el(
          "a",
          {
            className: "bank-btn bank-btn--primary bank-btn--full",
            attrs: { href: returnHref },
          },
          [
            createIcon("arrow-left", 15),
            el("span", { text: "Повернутися в CORPUS TERRAE" }),
          ],
        ),
        el(
          "button",
          {
            className: "bank-btn bank-btn--subtle bank-btn--full",
            attrs: { type: "button" },
            on: { click: () => window.print() },
          },
          [createIcon("invoices", 14), el("span", { text: "Друкувати квитанцію / PDF" })],
        ),
      ]),
    );
    return;
  }

  const cardButtons = cards.map((card) => {
    const lowFunds = Number(card.balance) < Number(inv.amount);
    const isSel = Number(card.card_id) === Number(selectedCardId);

    const sufficiencyBadge = card.is_frozen
      ? el("span", { className: "status-badge status-badge--frozen", text: "ЗАМОРОЖЕНА" })
      : lowFunds
        ? el("span", {
            className: "status-badge status-badge--declined",
            text: "НЕДОСТАТНЬО КОШТІВ",
          })
        : el("span", {
            className: "status-badge status-badge--paid",
            text: "ДОСТАТНЬО КОШТІВ",
          });

    return el(
      "button",
      {
        className: `pay-card-option${isSel ? " is-selected" : ""}`,
        attrs: { type: "button" },
        on: {
          click: () => {
            selectedCardId = card.card_id;
            renderHostedCheckout(root, inv, cards, "");
          },
        },
      },
      [
        el("div", { className: "pay-card-option__info" }, [
          el("div", { className: "pay-card-option__title", text: card.card_label }),
          el("div", {
            className: "pay-card-option__meta",
            text: `${card.brand} •••• ${card.last4} · ${card.owner_name}`,
          }),
        ]),
        el("div", { className: "pay-card-option__right" }, [
          el("strong", { className: "bank-amount", text: fmtUAH(card.balance) }),
          sufficiencyBadge,
        ]),
      ],
    );
  });

  const payBtn = el(
    "button",
    {
      className: "bank-btn bank-btn--primary bank-btn--full bank-btn--lg",
      attrs: {
        type: "button",
        ...(cards.length ? {} : { disabled: "disabled" }),
      },
      on: {
        click: async () => {
          if (!selectedCardId) return;
          payBtn.disabled = true;
          payBtn.textContent = "Проведення транзакції в bank_db…";
          try {
            const res = await bankFetch(
              `/api/v1/invoices/${encodeURIComponent(inv.invoice_id)}/pay`,
              {
                method: "POST",
                body: { card_id: selectedCardId },
              },
            );
            fireMacNotification(
              `CORPUS BANK · −${fmtUAH(res.amount)}`,
              `${res.merchant_name} (№${res.external_order_id}) · Залишок: ${fmtUAH(res.balance_after)}`,
            );
            if (window.opener && !window.opener.closed) {
              try {
                const targetOrigin = resolveTargetOrigin(
                  res.return_url || inv.return_url,
                );
                window.opener.postMessage(
                  {
                    type: "CORPUS_BANK_PAID",
                    order_id: Number(res.external_order_id),
                    bank_receipt_code: res.bank_receipt_code,
                    balance_after: res.balance_after,
                  },
                  targetOrigin,
                );
              } catch {
                // Ignore cross-window postMessage issues
              }
            }
            renderHostedCheckout(root, { ...inv, status: "paid" }, cards, "", res);
          } catch (err) {
            if (err.status === 401) {
              await loadHostedCheckout();
              return;
            }
            fireMacNotification("CORPUS BANK · Оплату відхилено", err.message);
            try {
              const refreshed = await bankFetch(
                `/api/v1/invoices/${encodeURIComponent(inv.invoice_id)}`,
              );
              renderHostedCheckout(
                root,
                refreshed.invoice,
                refreshed.cards || [],
                err.message,
              );
            } catch {
              payBtn.disabled = false;
              payBtn.replaceChildren(
                createIcon("lock", 15),
                el("span", { text: `Сплатити ${fmtUAH(inv.amount)}` }),
              );
              renderHostedCheckout(root, inv, cards, err.message);
            }
          }
        },
      },
    },
    [createIcon("lock", 15), el("span", { text: `Сплатити ${fmtUAH(inv.amount)}` })],
  );

  root.replaceChildren(
    el("div", { className: "pay-summary" }, [
      el("div", { className: "pay-summary__head" }, [
        el("span", {
          className: "micro-label",
          text: `${inv.merchant_name} · ЗАМОВЛЕННЯ №${inv.external_order_id}`,
        }),
        createIcon("shield", 15),
      ]),
      el("div", { className: "pay-amount-hero", text: fmtUAH(inv.amount) }),
      el("div", {
        className: "bank-muted",
        text: inv.description || "Оплата замовлення інтернет-магазину",
      }),
    ]),
    errorMsg ? el("div", { className: "pay-error", text: errorMsg }) : null,
    el("div", { className: "pay-card-list" }, [
      el("span", { className: "micro-label", text: "ОБЕРІТЬ ВЛАСНУ КАРТКУ CORPUS BANK" }),
      ...(cardButtons.length
        ? cardButtons
        : [
            el("div", {
              className: "bank-muted",
              text: "До цього акаунта не прив'язано жодної активної картки.",
            }),
          ]),
    ]),
    payBtn,
    el("div", { className: "pay-footer-links" }, [
      el(
        "a",
        {
          className: "bank-btn bank-btn--subtle bank-btn--sm",
          attrs: { href: safeReturnUrl },
        },
        [createIcon("arrow-left", 13), el("span", { text: "До магазину" })],
      ),
      el(
        "a",
        {
          className: "bank-btn bank-btn--subtle bank-btn--sm",
          attrs: { href: "/", target: "_blank", rel: "noopener noreferrer" },
        },
        [el("span", { text: "Кабінет банку" }), createIcon("arrow-up-right", 13)],
      ),
    ]),
  );
}

// =============================================================================
// BOOTSTRAP
// =============================================================================
document.addEventListener("DOMContentLoaded", () => {
  const page = document.body.dataset.page || "dashboard";
  hydrateStaticChrome(page);

  document.getElementById("btn-theme-toggle")?.addEventListener("click", () => {
    const current = document.documentElement.dataset.theme === "light" ? "light" : "dark";
    applyTheme(current === "light" ? "dark" : "light");
  });

  document
    .getElementById("btn-enable-push")
    ?.addEventListener("click", requestMacNotificationPermission);

  document
    .getElementById("btn-logout-bank")
    ?.addEventListener("click", () => handleLogout(page));

  document.addEventListener("keydown", (ev) => {
    if (ev.key !== "Escape") return;
    const topupModal = document.getElementById("topup-modal");
    if (topupModal && !topupModal.classList.contains("is-hidden")) {
      closeModalById("topup-modal");
      return;
    }
    const receiptModal = document.getElementById("receipt-modal");
    if (receiptModal && !receiptModal.classList.contains("is-hidden")) {
      closeModalById("receipt-modal");
    }
  });

  if (page === "dashboard") {
    const refreshBtn = document.getElementById("btn-refresh-bank");
    refreshBtn?.addEventListener("click", async () => {
      if (refreshBtn.disabled) return;
      refreshBtn.disabled = true;
      try {
        await loadDashboard();
        showToast("Дані CORPUS BANK оновлено", "refresh");
      } catch (err) {
        showToast(err.message || "Не вдалося оновити дані банку", "close");
      } finally {
        refreshBtn.disabled = false;
      }
    });

    document
      .getElementById("receipt-modal-backdrop")
      ?.addEventListener("click", () => closeModalById("receipt-modal"));
    document
      .getElementById("btn-close-receipt-modal")
      ?.addEventListener("click", () => closeModalById("receipt-modal"));

    document
      .getElementById("topup-modal-backdrop")
      ?.addEventListener("click", () => closeModalById("topup-modal"));
    document
      .getElementById("btn-close-topup-modal")
      ?.addEventListener("click", () => closeModalById("topup-modal"));

    document
      .getElementById("btn-view-all-ledger")
      ?.addEventListener("click", () => switchWorkspaceTab("ledger"));

    for (const tabBtn of document.querySelectorAll(".bank-nav__tab")) {
      tabBtn.addEventListener("click", () => {
        switchWorkspaceTab(tabBtn.dataset.workspaceTab);
        if (lastDashboardData && tabBtn.dataset.workspaceTab === "invoices") {
          renderDashboardInvoices(lastDashboardData.invoices || []);
        }
      });
    }

    loadDashboard();
    setInterval(() => {
      if (!isAuthGateVisible && !isAnyModalOpen()) {
        loadDashboard({ notifyNew: true });
      }
    }, 4000);
  } else if (page === "pay") {
    loadHostedCheckout();
  }
});
