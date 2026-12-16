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

function setVisible(node, visible) {
  if (!node) return;
  const shouldShow = Boolean(visible);
  node.hidden = !shouldShow;
  node.classList.toggle("is-hidden", !shouldShow);
}

function setChildren(node, ...children) {
  if (!node) return;
  const clean = [];
  for (const child of children) {
    if (child !== null && child !== undefined && child !== false) {
      clean.push(child);
    }
  }
  node.replaceChildren(...clean);
}

function toKopecks(val) {
  return Math.round(Number(val || 0) * 100);
}

function fromKopecks(kopecks) {
  return kopecks / 100;
}

function getRemainingRefundableKopecks(inv) {
  if (!inv || inv.status !== "paid") return 0;
  return Math.max(0, toKopecks(inv.amount) - toKopecks(inv.refunded_amount));
}

function generateClientIdempotencyKey(prefix) {
  if (window.crypto && typeof window.crypto.randomUUID === "function") {
    return `${prefix}-${window.crypto.randomUUID()}`;
  }
  const rand = Math.random().toString(16).slice(2, 14);
  return `${prefix}-${Date.now()}-${rand}`;
}

function sanitizeCsvCell(value) {
  const raw = value === null || value === undefined ? "" : String(value);
  const safe =
    /^[=+\-@\t\r]/.test(raw) || /^\s+[=+\-@]/.test(raw) ? `'${raw}` : raw;
  if (/[",\r\n]/.test(safe)) {
    return `"${safe.replace(/"/g, '""')}"`;
  }
  return safe;
}

function downloadSafeCsv(filename, headers, rows) {
  const lines = [
    headers.map(sanitizeCsvCell).join(","),
    ...rows.map((row) => row.map(sanitizeCsvCell).join(",")),
  ];
  const blob = new Blob(["\uFEFF", lines.join("\r\n")], {
    type: "text/csv;charset=utf-8;",
  });
  const objectUrl = URL.createObjectURL(blob);
  const link = el("a", {
    attrs: {
      href: objectUrl,
      download: filename,
    },
  });
  link.style.display = "none";
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  window.setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
}

function getEffectiveInvoiceStatus(inv) {
  if (inv && inv.status === "paid" && Number(inv.refunded_amount || 0) > 0) {
    return "partially_refunded";
  }
  return (inv && inv.status) || "";
}

function formatInvoiceSubtitle(inv) {
  const merchant = String((inv && inv.merchant_name) || "").trim();
  const desc = String((inv && inv.description) || "").trim();
  if (!desc) {
    return merchant ? `${merchant} · Оплата замовлення` : "Оплата замовлення";
  }
  if (!merchant) return desc;
  const lowerDesc = desc.toLowerCase();
  const lowerMerchant = merchant.toLowerCase();
  if (lowerDesc === lowerMerchant || lowerDesc.startsWith(lowerMerchant)) {
    return desc;
  }
  return `${merchant} · ${desc}`;
}

function fmtStatusLabel(status) {
  const map = {
    paid: "Оплачено",
    pending: "Очікує",
    refunded: "Повернено",
    partially_refunded: "Частково повернено",
    declined: "Відхилено",
    expired: "Прострочено",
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
  setChildren(
    box,
    createIcon(iconName, 14),
    el("span", { text: message }),
  );
  setVisible(box, true);
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => setVisible(box, false), 3400);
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
let devHintsEnabled = false;
let publicStoreUrl = "";
let activeWorkspaceTab = "overview";
let activeInvoiceFilter = "all";
let activeInvoiceSearch = "";
let activeLedgerFilter = "all";
let activeLedgerSearch = "";
let lastDashboardData = null;
let lastDashboardHash = "";
let lastSectionHashes = {};
let lastSeenLedgerId = 0;
let selectedCardId = null;
let isLoginInFlight = false;
let activeDashboardPromise = null;
let dashboardPollTimer = null;
let isBootstrapped = false;

const MODAL_IDS = [
  "webhook-modal",
  "refund-modal",
  "topup-modal",
  "receipt-modal",
];

function isStaffUser(user) {
  return Boolean(user && (user.role === "admin" || user.role === "operator"));
}

function isAdminUser(user) {
  return Boolean(user && user.role === "admin");
}

function isModalVisible(id) {
  const modal = document.getElementById(id);
  return Boolean(
    modal && !modal.hidden && !modal.classList.contains("is-hidden"),
  );
}

function isAnyModalOpen() {
  return MODAL_IDS.some((id) => isModalVisible(id));
}

function isFormControlFocused() {
  const active = document.activeElement;
  if (!active) return false;
  const tag = active.tagName;
  return (
    tag === "INPUT" ||
    tag === "TEXTAREA" ||
    tag === "SELECT" ||
    active.isContentEditable === true
  );
}

function closeModalById(id) {
  const modal = document.getElementById(id);
  setVisible(modal, false);
}

function stopDashboardPolling() {
  if (dashboardPollTimer !== null) {
    window.clearInterval(dashboardPollTimer);
    dashboardPollTimer = null;
  }
}

function startDashboardPolling() {
  if (dashboardPollTimer !== null) return;
  dashboardPollTimer = window.setInterval(() => {
    if (
      !currentUser ||
      isAuthGateVisible ||
      isAnyModalOpen() ||
      isFormControlFocused() ||
      activeDashboardPromise !== null ||
      document.hidden
    ) {
      return;
    }
    loadDashboard({ notifyNew: true, isBackground: true });
  }, 4000);
}

async function fetchAuthSession() {
  try {
    const session = await bankFetch("/api/v1/auth/session");
    devHintsEnabled = Boolean(session && session.dev_hints_enabled);
    if (session && session.store_url) {
      publicStoreUrl = session.store_url;
    }
    return session || {
      authenticated: false,
      user: null,
      dev_hints_enabled: false,
      store_url: "",
    };
  } catch {
    devHintsEnabled = false;
    return {
      authenticated: false,
      user: null,
      dev_hints_enabled: false,
      store_url: "",
    };
  }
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

  const closeRefundBtn = document.getElementById("btn-close-refund-modal");
  if (closeRefundBtn) {
    closeRefundBtn.replaceChildren(createIcon("close", 16));
  }

  const closeWebhookBtn = document.getElementById("btn-close-webhook-modal");
  if (closeWebhookBtn) {
    closeWebhookBtn.replaceChildren(createIcon("close", 16));
  }

  for (const iconHost of document.querySelectorAll("[data-search-icon]")) {
    iconHost.replaceChildren(createIcon("search", 14));
  }

  const exportInvoicesBtn = document.getElementById("btn-export-invoices-csv");
  if (exportInvoicesBtn) {
    exportInvoicesBtn.replaceChildren(
      createIcon("download", 14),
      el("span", { text: "Експорт CSV" }),
    );
  }

  const exportLedgerBtn = document.getElementById("btn-export-ledger-csv");
  if (exportLedgerBtn) {
    exportLedgerBtn.replaceChildren(
      createIcon("download", 14),
      el("span", { text: "Експорт CSV" }),
    );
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
    setVisible(panel, panelKey === target);
  }
}

function updateHeaderAuthState(user) {
  currentUser = user || null;
  const isAuthed = Boolean(currentUser);
  const badge = document.getElementById("bank-user-badge");
  const logoutBtn = document.getElementById("btn-logout-bank");
  const nav = document.getElementById("bank-workspace-nav");
  const pushBtn = document.getElementById("btn-enable-push");
  const refreshBtn = document.getElementById("btn-refresh-bank");
  const storeLink = document.getElementById("link-back-store");
  const webhooksTabBtn = document.getElementById("tab-webhooks-btn");

  if (badge) {
    if (isAuthed) {
      badge.textContent = `${currentUser.full_name} · ${String(currentUser.role || "").toUpperCase()}`;
    } else {
      badge.textContent = "";
    }
    setVisible(badge, isAuthed);
  }
  setVisible(logoutBtn, isAuthed);
  setVisible(nav, isAuthed);
  setVisible(pushBtn, isAuthed);
  setVisible(refreshBtn, isAuthed);
  if (pushBtn) {
    if (isAuthed) {
      updatePushButtonLabel();
    } else {
      pushBtn.classList.remove("bank-pill--pos");
    }
  }
  if (storeLink) {
    const targetUrl = storeLink.dataset.storeUrl || publicStoreUrl;
    if (isAuthed && targetUrl) {
      storeLink.href = safeHref(targetUrl, "/");
      storeLink.dataset.storeUrl = targetUrl;
      setChildren(
        storeLink,
        el("span", { text: "До магазину" }),
        createIcon("arrow-up-right", 14),
      );
      setVisible(storeLink, true);
    } else {
      setVisible(storeLink, false);
    }
  }
  if (webhooksTabBtn) {
    setVisible(webhooksTabBtn, isAuthed && isStaffUser(currentUser));
  }
}

// =============================================================================
// ZERO-XSS LOGIN CARD (DASHBOARD & HOSTED CHECKOUT)
// =============================================================================
function buildLoginCard({ title, subtitle, onAuthenticated, wrapCard = true }) {
  let authMode = "login";
  const errorBox = el("div", { className: "pay-error is-hidden", attrs: { hidden: "" } });

  const loginTabBtn = el("button", {
    className: "auth-tab is-active",
    text: "Вхід",
    attrs: { type: "button", "aria-pressed": "true" },
  });
  const registerTabBtn = el("button", {
    className: "auth-tab",
    text: "Реєстрація",
    attrs: { type: "button", "aria-pressed": "false" },
  });
  const authTabs = el("div", { className: "auth-tabs", attrs: { role: "tablist" } }, [
    loginTabBtn,
    registerTabBtn,
  ]);

  const fullNameInput = el("input", {
    className: "auth-input",
    attrs: {
      type: "text",
      name: "full_name",
      autocomplete: "name",
      placeholder: "Іван Петренко",
      maxlength: "160",
    },
  });
  const fullNameField = el("div", { className: "auth-field is-hidden", attrs: { hidden: "" } }, [
    el("label", { text: "Повне ім'я" }),
    fullNameInput,
  ]);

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
  const passwordLabel = el("label", { text: "Пароль" });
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

  const devHint = devHintsEnabled
    ? el("div", { className: "dev-hint" }, [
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
      ])
    : null;

  const setAuthMode = (nextMode) => {
    if (isLoginInFlight || authMode === nextMode) return;
    authMode = nextMode;
    const isRegister = authMode === "register";
    loginTabBtn.classList.toggle("is-active", !isRegister);
    registerTabBtn.classList.toggle("is-active", isRegister);
    loginTabBtn.setAttribute("aria-pressed", String(!isRegister));
    registerTabBtn.setAttribute("aria-pressed", String(isRegister));

    setVisible(errorBox, false);
    errorBox.textContent = "";
    setVisible(fullNameField, isRegister);
    fullNameInput.required = isRegister;

    passwordLabel.textContent = isRegister ? "Пароль (мін. 8 символів)" : "Пароль";
    passwordInput.setAttribute("autocomplete", isRegister ? "new-password" : "current-password");
    if (isRegister) {
      passwordInput.setAttribute("minlength", "8");
    } else {
      passwordInput.removeAttribute("minlength");
    }
    submitBtn.textContent = isRegister ? "Створити акаунт банку" : "Увійти в CORPUS BANK";
    if (devHint) {
      setVisible(devHint, !isRegister);
    }
  };

  loginTabBtn.addEventListener("click", () => setAuthMode("login"));
  registerTabBtn.addEventListener("click", () => setAuthMode("register"));

  let formSubmitted = false;

  const form = el(
    "form",
    {
      className: "auth-form",
      on: {
        submit: async (ev) => {
          ev.preventDefault();
          ev.stopImmediatePropagation();
          if (isLoginInFlight || formSubmitted || submitBtn.disabled) return;
          const isRegister = authMode === "register";
          isLoginInFlight = true;
          setVisible(errorBox, false);
          errorBox.textContent = "";
          submitBtn.disabled = true;
          loginTabBtn.disabled = true;
          registerTabBtn.disabled = true;
          fullNameInput.readOnly = true;
          emailInput.readOnly = true;
          passwordInput.readOnly = true;
          submitBtn.textContent = isRegister
            ? "Створення акаунта…"
            : "Перевірка облікових даних…";
          let succeeded = false;
          try {
            const endpoint = isRegister ? "/api/v1/auth/register" : "/api/v1/auth/login";
            const body = isRegister
              ? {
                  full_name: fullNameInput.value.trim(),
                  email: emailInput.value.trim(),
                  password: passwordInput.value,
                }
              : {
                  email: emailInput.value.trim(),
                  password: passwordInput.value,
                };
            const res = await bankFetch(endpoint, { method: "POST", body });
            succeeded = true;
            formSubmitted = true;
            updateHeaderAuthState(res.user);
            showToast(
              isRegister
                ? `Акаунт створено, ${res.user.full_name}`
                : `Вітаємо, ${res.user.full_name}`,
              "shield",
            );
            await onAuthenticated(res.user);
          } catch (err) {
            errorBox.textContent =
              err.message ||
              (isRegister ? "Помилка реєстрації в CORPUS BANK" : "Помилка входу в CORPUS BANK");
            setVisible(errorBox, true);
          } finally {
            isLoginInFlight = false;
            if (!succeeded) {
              submitBtn.disabled = false;
              loginTabBtn.disabled = false;
              registerTabBtn.disabled = false;
              fullNameInput.readOnly = false;
              emailInput.readOnly = false;
              passwordInput.readOnly = false;
              submitBtn.textContent = isRegister
                ? "Створити акаунт банку"
                : "Увійти в CORPUS BANK";
            }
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
      authTabs,
      errorBox,
      fullNameField,
      el("div", { className: "auth-field" }, [
        el("label", { text: "Email акаунта банку" }),
        emailInput,
      ]),
      el("div", { className: "auth-field" }, [
        passwordLabel,
        passwordInput,
      ]),
      submitBtn,
      devHint,
    ],
  );

  return wrapCard ? el("div", { className: "pay-card" }, [form]) : form;
}

function showDashboardAuthGate() {
  stopDashboardPolling();
  isAuthGateVisible = true;
  lastDashboardData = null;
  lastDashboardHash = "";
  lastSectionHashes = {};
  updateHeaderAuthState(null);
  const gate = document.getElementById("bank-auth-gate");
  const content = document.getElementById("bank-dashboard-content");
  setVisible(content, false);
  if (!gate) return;
  setChildren(
    gate,
    buildLoginCard({
      title: "Вхід у кабінет CORPUS BANK",
      subtitle:
        "Увійдіть під власним клієнтським або операторським обліковим записом.",
      onAuthenticated: async () => {
        isAuthGateVisible = false;
        setVisible(gate, false);
        setChildren(gate);
        await loadDashboard();
      },
    }),
  );
  setVisible(gate, true);
}

async function handleLogout(page) {
  stopDashboardPolling();
  try {
    await bankFetch("/api/v1/auth/logout", { method: "POST" });
  } catch {
    // Ignore logout network issues and clear local state anyway
  }
  updateHeaderAuthState(null);
  lastSeenLedgerId = 0;
  lastDashboardData = null;
  lastDashboardHash = "";
  lastSectionHashes = {};
  selectedCardId = null;
  activeInvoiceFilter = "all";
  activeInvoiceSearch = "";
  activeLedgerFilter = "all";
  activeLedgerSearch = "";
  const invoiceSearchInput = document.getElementById("bank-invoice-search");
  if (invoiceSearchInput) invoiceSearchInput.value = "";
  const ledgerSearchInput = document.getElementById("bank-ledger-search");
  if (ledgerSearchInput) ledgerSearchInput.value = "";
  switchWorkspaceTab("overview");
  for (const modalId of MODAL_IDS) {
    closeModalById(modalId);
  }
  showToast("Сесію CORPUS BANK завершено", "logout");
  if (page === "dashboard") {
    showDashboardAuthGate();
  } else if (page === "pay") {
    const root = document.getElementById("pay-root");
    if (root) showHostedCheckoutAuthGate(root);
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
      el("strong", {
        text: fmtStatusLabel(getEffectiveInvoiceStatus(rec)).toUpperCase(),
      }),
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

  setChildren(
    body,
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
  setVisible(modal, true);
}

function openTopupModal(account) {
  const modal = document.getElementById("topup-modal");
  const body = document.getElementById("topup-modal-body");
  if (!modal || !body) return;

  const errorBox = el("div", {
    className: "pay-error is-hidden",
    attrs: { hidden: "" },
  });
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
          setVisible(errorBox, false);
          const numericVal = Number(amountInput.value);
          if (!Number.isFinite(numericVal) || numericVal < 100 || numericVal > 250000) {
            errorBox.textContent = "Сума поповнення має бути від 100 до 250 000 ₴.";
            setVisible(errorBox, true);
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
            setVisible(errorBox, true);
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

  setChildren(body, form);
  setVisible(modal, true);
  amountInput.focus();
}

function openRefundModal(inv) {
  const modal = document.getElementById("refund-modal");
  const body = document.getElementById("refund-modal-body");
  if (!modal || !body) return;

  const remainingKopecks = getRemainingRefundableKopecks(inv);
  const remainingAmount = fromKopecks(remainingKopecks);
  if (remainingKopecks <= 0) {
    showToast("За цим інвойсом немає доступної суми до повернення", "close");
    return;
  }

  const errorBox = el("div", {
    className: "pay-error is-hidden",
    attrs: { hidden: "" },
  });
  const amountInput = el("input", {
    className: "auth-input mono",
    attrs: {
      type: "number",
      name: "amount",
      min: "0.01",
      max: remainingAmount.toFixed(2),
      step: "0.01",
      value: remainingAmount.toFixed(2),
      required: "required",
    },
  });
  const reasonInput = el("input", {
    className: "auth-input",
    attrs: {
      type: "text",
      name: "reason",
      maxlength: "300",
      value: "Повернення коштів адміністратором CORPUS BANK",
      placeholder: "Вкажіть причину повернення…",
      required: "required",
    },
  });
  const submitBtn = el(
    "button",
    {
      className: "bank-btn bank-btn--rust bank-btn--full",
      attrs: { type: "submit" },
    },
    [createIcon("refund", 14), el("span", { text: "Провести повернення" })],
  );

  let pendingIdemKey = generateClientIdempotencyKey("admin-ref");
  amountInput.addEventListener("input", () => {
    pendingIdemKey = generateClientIdempotencyKey("admin-ref");
  });

  const pctPresets = [
    { label: "25%", ratio: 0.25 },
    { label: "50%", ratio: 0.5 },
    { label: "100% (Решта)", ratio: 1.0 },
  ].map((preset) =>
    el("button", {
      className: "bank-btn bank-btn--subtle bank-btn--sm mono",
      text: preset.label,
      attrs: { type: "button" },
      on: {
        click: () => {
          const valKopecks =
            preset.ratio === 1.0
              ? remainingKopecks
              : Math.max(1, Math.round(remainingKopecks * preset.ratio));
          amountInput.value = fromKopecks(valKopecks).toFixed(2);
          pendingIdemKey = generateClientIdempotencyKey("admin-ref");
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
          setVisible(errorBox, false);

          const rawAmount = Number(amountInput.value);
          const reqKopecks = Math.round(rawAmount * 100);
          if (
            !Number.isFinite(rawAmount) ||
            reqKopecks <= 0 ||
            reqKopecks > remainingKopecks
          ) {
            errorBox.textContent = `Сума повернення має бути від 0.01 до ${fmtUAH(remainingAmount)}.`;
            setVisible(errorBox, true);
            return;
          }
          const cleanReason = reasonInput.value.trim();
          if (!cleanReason) {
            errorBox.textContent = "Вкажіть причину повернення коштів.";
            setVisible(errorBox, true);
            return;
          }

          submitBtn.disabled = true;
          submitBtn.textContent = "Проведення повернення у ledger…";
          try {
            const res = await bankFetch(
              `/api/v1/admin/invoices/${encodeURIComponent(inv.invoice_id)}/refund`,
              {
                method: "POST",
                body: {
                  amount: fromKopecks(reqKopecks).toFixed(2),
                  reason: cleanReason,
                  idempotency_key: pendingIdemKey,
                },
              },
            );
            closeModalById("refund-modal");
            showToast(
              `Повернено ${fmtUAH(res.amount)} за замовленням №${inv.external_order_id}`,
              "check",
            );
            fireMacNotification(
              `CORPUS BANK · Повернення ${fmtUAH(res.amount)}`,
              `Замовлення №${inv.external_order_id} · Залишок до повернення: ${fmtUAH(res.remaining_amount)}`,
            );
            await loadDashboard();
          } catch (err) {
            errorBox.textContent = err.message || "Помилка повернення коштів";
            setVisible(errorBox, true);
          } finally {
            submitBtn.disabled = false;
            submitBtn.replaceChildren(
              createIcon("refund", 14),
              el("span", { text: "Провести повернення" }),
            );
          }
        },
      },
    },
    [
      el("div", { className: "pay-summary" }, [
        el("span", {
          className: "micro-label",
          text: `${inv.merchant_name || "CORPUS TERRAE"} · ЗАМОВЛЕННЯ №${inv.external_order_id}`,
        }),
        el("div", {
          className: "pay-card-option__title",
          text: inv.payer_name
            ? `${inv.payer_name}${inv.card_last4 ? ` · •••• ${inv.card_last4}` : ""}`
            : inv.customer_email || "Платник CORPUS BANK",
        }),
        el("div", {
          className: "pay-card-option__meta",
          text: `UUID: ${inv.invoice_id}`,
        }),
      ]),
      el("div", { className: "refund-summary-grid" }, [
        el("div", { className: "refund-summary-cell" }, [
          el("span", {
            className: "refund-summary-cell__label",
            text: "Оплачено",
          }),
          el("span", {
            className: "refund-summary-cell__value",
            text: fmtUAH(inv.amount),
          }),
        ]),
        el("div", { className: "refund-summary-cell" }, [
          el("span", {
            className: "refund-summary-cell__label",
            text: "Вже повернено",
          }),
          el("span", {
            className: "refund-summary-cell__value",
            text: fmtUAH(inv.refunded_amount),
          }),
        ]),
        el("div", { className: "refund-summary-cell" }, [
          el("span", {
            className: "refund-summary-cell__label",
            text: "Доступно до повернення",
          }),
          el("span", {
            className:
              "refund-summary-cell__value refund-summary-cell__value--accent",
            text: fmtUAH(remainingAmount),
          }),
        ]),
      ]),
      errorBox,
      el("div", { className: "auth-field" }, [
        el("label", { text: "Швидкий розподіл" }),
        el("div", { className: "topup-presets" }, pctPresets),
      ]),
      el("div", { className: "auth-field" }, [
        el("label", {
          text: `Сума повернення (${inv.currency || "UAH"}, максимум ${remainingAmount.toFixed(2)})`,
        }),
        amountInput,
      ]),
      el("div", { className: "auth-field" }, [
        el("label", { text: "Причина повернення (аудит Ledger & Webhook)" }),
        reasonInput,
      ]),
      el("div", { className: "bank-modal__actions" }, [
        el("button", {
          className: "bank-btn bank-btn--subtle",
          text: "Скасувати",
          attrs: { type: "button" },
          on: { click: () => closeModalById("refund-modal") },
        }),
        submitBtn,
      ]),
    ],
  );

  setChildren(body, form);
  setVisible(modal, true);
  amountInput.focus();
}

function openWebhookModal(wh) {
  const modal = document.getElementById("webhook-modal");
  const body = document.getElementById("webhook-modal-body");
  if (!modal || !body) return;

  const isOk = wh.http_status >= 200 && wh.http_status < 300;
  const isFailed = !wh.http_status || wh.http_status === 0 || wh.http_status >= 400;
  const canRetry = isAdminUser(currentUser);
  const statusBanner = el("div", {
    className: "webhook-retry-result is-hidden",
    attrs: { hidden: "" },
  });
  const errorBox = el("div", {
    className: "pay-error is-hidden",
    attrs: { hidden: "" },
  });

  const retryBtn = canRetry
    ? el(
        "button",
        {
          className: isFailed
            ? "bank-btn bank-btn--rust"
            : "bank-btn bank-btn--primary",
          attrs: { type: "button" },
          on: {
            click: async () => {
              if (retryBtn.disabled) return;
              setVisible(errorBox, false);
              setVisible(statusBanner, false);
              retryBtn.disabled = true;
              retryBtn.textContent = "Надсилання HMAC-вебхука…";
              try {
                const res = await bankFetch(
                  `/api/v1/admin/webhooks/${encodeURIComponent(wh.id)}/retry`,
                  { method: "POST" },
                );
                const delivered = Boolean(res.delivered);
                statusBanner.className = delivered
                  ? "webhook-retry-result"
                  : "webhook-retry-result webhook-retry-result--warn";
                setChildren(
                  statusBanner,
                  createIcon(delivered ? "check" : "webhook", 14),
                  el("span", {
                    text: delivered
                      ? `Доставлено! Нова спроба #${res.delivery_id} · HTTP ${res.http_status}`
                      : `Спробу #${res.delivery_id} зафіксовано (HTTP ${res.http_status ?? 0}) · поставлено в Outbox для воркера`,
                  }),
                );
                setVisible(statusBanner, true);
                showToast(
                  delivered
                    ? `Вебхук ${res.event_type} доставлено (HTTP ${res.http_status})`
                    : `Повтор вебхука ${res.event_type}: HTTP ${res.http_status ?? 0}`,
                  delivered ? "check" : "webhook",
                );
                await loadDashboard();
              } catch (err) {
                errorBox.textContent =
                  err.message || "Не вдалося повторити доставку вебхука";
                setVisible(errorBox, true);
              } finally {
                retryBtn.disabled = false;
                retryBtn.replaceChildren(
                  createIcon("refresh", 14),
                  el("span", { text: "Повторити доставку" }),
                );
              }
            },
          },
        },
        [createIcon("refresh", 14), el("span", { text: "Повторити доставку" })],
      )
    : null;

  const detailRows = [
    el("div", { className: "webhook-detail-row" }, [
      el("span", { className: "webhook-detail-row__label", text: "Подія" }),
      el("div", { className: "webhook-detail-row__value" }, [
        el("strong", { className: "mono", text: wh.event_type }),
        el("span", {
          className: `status-badge ${isOk ? "status-badge--ok" : "status-badge--declined"}`,
          text: `HTTP ${wh.http_status ?? "ERR"} · ${wh.attempts}x`,
        }),
      ]),
    ]),
    el("div", { className: "webhook-detail-row" }, [
      el("span", { className: "webhook-detail-row__label", text: "Delivery ID" }),
      el("div", { className: "webhook-detail-row__value mono", text: `#${wh.id}` }),
    ]),
    el("div", { className: "webhook-detail-row" }, [
      el("span", { className: "webhook-detail-row__label", text: "Інвойс UUID" }),
      el("div", { className: "webhook-detail-row__value mono" }, [
        el("span", { text: wh.invoice_id || "—" }),
        wh.invoice_id
          ? buildCopyButton({
              text: wh.invoice_id,
              label: "UUID",
              toastMessage: `Invoice UUID ${wh.invoice_id} скопійовано`,
            })
          : null,
      ]),
    ]),
    el("div", { className: "webhook-detail-row" }, [
      el("span", { className: "webhook-detail-row__label", text: "Цільовий URL" }),
      el("div", {
        className: "webhook-detail-row__value mono",
        text: wh.target_url || "—",
      }),
    ]),
    el("div", { className: "webhook-detail-row" }, [
      el("span", {
        className: "webhook-detail-row__label",
        text: "HMAC-SHA256",
      }),
      el("div", {
        className: "webhook-detail-row__value mono",
        text: wh.signature_preview || "—",
      }),
    ]),
    el("div", { className: "webhook-detail-row" }, [
      el("span", { className: "webhook-detail-row__label", text: "Час спроби" }),
      el("div", {
        className: "webhook-detail-row__value mono",
        text: fmtTime(wh.created_at),
        attrs: { title: wh.created_at || "" },
      }),
    ]),
  ];

  const responseSection = wh.response_body
    ? el("div", { className: "auth-field" }, [
        el("label", { text: "Відповідь / діагностика отримувача" }),
        el("pre", { className: "webhook-response-box", text: wh.response_body }),
      ])
    : null;

  setChildren(
    body,
    statusBanner,
    errorBox,
    el("div", { className: "webhook-detail-list" }, detailRows),
    responseSection,
    el("div", { className: "bank-modal__actions" }, [
      retryBtn,
      el("button", {
        className: "bank-btn bank-btn--subtle",
        text: "Закрити",
        attrs: { type: "button" },
        on: { click: () => closeModalById("webhook-modal") },
      }),
    ]),
  );
  setVisible(modal, true);
}

// =============================================================================
// DASHBOARD PAGE (/)
// =============================================================================
function buildDashboardFingerprint(data) {
  return JSON.stringify({
    scope: data.scope || "",
    user: data.current_user || null,
    accounts: data.accounts || [],
    invoices: data.invoices || [],
    ledger: data.ledger || [],
    ledger_checksum: data.ledger_checksum || 0,
    webhooks: data.webhooks || [],
    store_url: data.store_url || "",
  });
}

async function loadDashboard({ notifyNew = false, isBackground = false } = {}) {
  if (isBackground) {
    if (
      activeDashboardPromise !== null ||
      isAuthGateVisible ||
      !currentUser ||
      isAnyModalOpen() ||
      isFormControlFocused() ||
      document.hidden
    ) {
      return;
    }
  } else if (activeDashboardPromise !== null) {
    return activeDashboardPromise;
  }

  const runFetch = async () => {
    try {
      const data = await bankFetch("/api/v1/dashboard");
      if (isBackground && (isAuthGateVisible || !currentUser)) {
        return;
      }

      lastDashboardData = data;
      isAuthGateVisible = false;
      if (data.store_url) {
        publicStoreUrl = data.store_url;
      }

      const nextHash = buildDashboardFingerprint(data);
      const isInitialRender = lastDashboardHash === "";
      const hasDataChanged = nextHash !== lastDashboardHash;

      if (isInitialRender || !isBackground) {
        updateHeaderAuthState(data.current_user || currentUser);
      }

      const gate = document.getElementById("bank-auth-gate");
      const content = document.getElementById("bank-dashboard-content");
      setVisible(gate, false);
      setVisible(content, true);

      const canSeeWebhooks = isStaffUser(currentUser);
      const webhooksTabBtn = document.getElementById("tab-webhooks-btn");
      setVisible(webhooksTabBtn, canSeeWebhooks);
      if (!canSeeWebhooks && activeWorkspaceTab === "webhooks") {
        switchWorkspaceTab("overview");
      }

      if (hasDataChanged) {
        const accounts = data.accounts || [];
        const invoices = data.invoices || [];
        const ledger = data.ledger || [];
        const webhooks = data.webhooks || [];
        const userRole = currentUser ? currentUser.role : "";

        const navHash = JSON.stringify({
          invoicesCount: invoices.length,
          webhooksCount: webhooks.length,
        });
        if (navHash !== lastSectionHashes.nav) {
          renderWorkspaceNavLabels({
            invoicesCount: invoices.length,
            webhooksCount: webhooks.length,
          });
          lastSectionHashes.nav = navHash;
        }

        const kpiHash = JSON.stringify({
          accounts,
          invoices,
          ledger_checksum: data.ledger_checksum,
        });
        if (kpiHash !== lastSectionHashes.kpi) {
          renderKpiHeroStrip(data);
          lastSectionHashes.kpi = kpiHash;
        }

        const checksumHash = String(data.ledger_checksum);
        if (checksumHash !== lastSectionHashes.checksum) {
          renderChecksumBadge(data.ledger_checksum);
          lastSectionHashes.checksum = checksumHash;
        }

        const cardsHash = JSON.stringify({ accounts, userRole });
        if (cardsHash !== lastSectionHashes.cards) {
          renderDashboardCards(accounts);
          lastSectionHashes.cards = cardsHash;
        }

        const ledgerHash = JSON.stringify({
          ledger,
          ledger_checksum: data.ledger_checksum,
          userRole,
        });
        if (ledgerHash !== lastSectionHashes.ledger) {
          renderRecentActivity(ledger);
          renderDashboardLedger(ledger, data.ledger_checksum);
          lastSectionHashes.ledger = ledgerHash;
        }

        const invoicesHash = JSON.stringify({
          invoices,
          scope: data.scope || "",
          userRole,
        });
        if (invoicesHash !== lastSectionHashes.invoices) {
          renderDashboardInvoices(invoices);
          lastSectionHashes.invoices = invoicesHash;
        }

        const webhooksHash = JSON.stringify({ webhooks, userRole });
        if (webhooksHash !== lastSectionHashes.webhooks) {
          renderDashboardWebhooks(webhooks);
          lastSectionHashes.webhooks = webhooksHash;
        }

        lastDashboardHash = nextHash;
      }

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

      startDashboardPolling();
    } catch (err) {
      if (err.status === 401) {
        if (!isAuthGateVisible) {
          showDashboardAuthGate();
        }
        return;
      }
      if (!isBackground) {
        showToast(err.message || "Помилка завантаження дашборду", "close");
      }
    }
  };

  activeDashboardPromise = runFetch().finally(() => {
    activeDashboardPromise = null;
  });
  return activeDashboardPromise;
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

  const availableTotal = fromKopecks(
    customerAccounts.reduce((sum, a) => sum + toKopecks(a.balance), 0),
  );
  const merchantTotal = fromKopecks(
    merchantAccounts.reduce((sum, a) => sum + toKopecks(a.balance), 0),
  );
  const paidInvoices = invoices.filter((i) => i.status === "paid");
  const pendingInvoices = invoices.filter((i) => i.status === "pending");
  const partialRefundCount = paidInvoices.filter(
    (i) => Number(i.refunded_amount || 0) > 0,
  ).length;
  const paidVolume = fromKopecks(
    paidInvoices.reduce((sum, i) => {
      const netKopecks = Math.max(
        0,
        toKopecks(i.amount) - toKopecks(i.refunded_amount),
      );
      return sum + netKopecks;
    }, 0),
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
          : partialRefundCount > 0
            ? `${paidInvoices.length} оплат (${partialRefundCount} частк. поверн.) · нетто`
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

  const recent = entries
    .filter((entry) => entry.account_type !== "treasury")
    .slice(0, 8);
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
    return (
      inv.status === "refunded" ||
      inv.status === "partially_refunded" ||
      Number(inv.refunded_amount || 0) > 0
    );
  }
  return inv.status === filterKey;
}

function matchesInvoiceSearch(inv, rawQuery) {
  const q = String(rawQuery || "").trim().toLowerCase();
  if (!q) return true;
  const qNoPrefix = q.replace(/^[№#]+/, "");
  const fields = [
    inv.external_order_id,
    `№${inv.external_order_id || ""}`,
    inv.invoice_id,
    inv.customer_email,
    inv.payer_name,
    inv.card_last4,
    inv.bank_receipt_code,
    inv.merchant_name,
    inv.description,
  ];
  return fields.some((field) => {
    const text = String(field || "").toLowerCase();
    return text.includes(q) || (qNoPrefix && text.includes(qNoPrefix));
  });
}

function getFilteredInvoices(invoices) {
  return invoices.filter(
    (inv) =>
      matchesInvoiceFilter(inv, activeInvoiceFilter) &&
      matchesInvoiceSearch(inv, activeInvoiceSearch),
  );
}

function exportInvoicesCsv() {
  const allInvoices = (lastDashboardData && lastDashboardData.invoices) || [];
  const filtered = getFilteredInvoices(allInvoices);
  if (!filtered.length) {
    showToast("Немає інвойсів для експорту в CSV", "invoices");
    return;
  }
  const headers = [
    "invoice_id",
    "external_order_id",
    "merchant_name",
    "description",
    "status",
    "effective_status",
    "amount",
    "refunded_amount",
    "remaining_refundable",
    "currency",
    "payer_name",
    "customer_email",
    "card_last4",
    "bank_receipt_code",
    "decline_reason",
    "created_at",
    "paid_at",
    "refunded_at",
  ];
  const rows = filtered.map((inv) => [
    inv.invoice_id || "",
    inv.external_order_id || "",
    inv.merchant_name || "",
    inv.description || "",
    inv.status || "",
    getEffectiveInvoiceStatus(inv),
    Number(inv.amount || 0).toFixed(2),
    Number(inv.refunded_amount || 0).toFixed(2),
    fromKopecks(getRemainingRefundableKopecks(inv)).toFixed(2),
    inv.currency || "UAH",
    inv.payer_name || "",
    inv.customer_email || "",
    inv.card_last4 || "",
    inv.bank_receipt_code || "",
    inv.decline_reason || "",
    inv.created_at || "",
    inv.paid_at || "",
    inv.refunded_at || "",
  ]);
  downloadSafeCsv("corpus-bank-invoices.csv", headers, rows);
  showToast(
    `Експортовано ${filtered.length} інвойсів у corpus-bank-invoices.csv`,
    "download",
  );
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

  const searchMatched = invoices.filter((inv) =>
    matchesInvoiceSearch(inv, activeInvoiceSearch),
  );

  if (filtersHost) {
    filtersHost.replaceChildren(
      ...filterDefs.map((f) => {
        const count = searchMatched.filter((inv) =>
          matchesInvoiceFilter(inv, f.key),
        ).length;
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

  const filtered = searchMatched.filter((inv) =>
    matchesInvoiceFilter(inv, activeInvoiceFilter),
  );

  if (!filtered.length) {
    const hasSearch = activeInvoiceSearch.trim().length > 0;
    container.replaceChildren(
      el("div", { className: "bank-empty" }, [
        createIcon("invoices", 24),
        el("div", {
          className: "bank-empty__title",
          text:
            invoices.length === 0
              ? "Інвойсів ще немає"
              : "За цим фільтром або запитом інвойсів не знайдено",
        }),
        el("p", {
          className: "bank-muted",
          text:
            invoices.length === 0
              ? "Оформіть замовлення в CORPUS TERRAE та оберіть оплату через CORPUS BANK."
              : hasSearch
                ? "Спробуйте змінити пошуковий запит або перемкнути статусний фільтр на «Усі»."
                : "Спробуйте перемкнути фільтр на «Усі», щоб побачити повну історію рахунків.",
        }),
      ]),
    );
    return;
  }

  const canAdminRefund =
    lastDashboardData?.scope === "admin" && isAdminUser(currentUser);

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
    if (canAdminRefund && getRemainingRefundableKopecks(inv) > 0) {
      actionNodes.push(
        el(
          "button",
          {
            className: "bank-btn bank-btn--danger bank-btn--sm",
            attrs: { type: "button", title: "Провести часткове або повне повернення" },
            on: {
              click: (ev) => {
                ev.stopPropagation();
                openRefundModal(inv);
              },
            },
          },
          [createIcon("refund", 13), el("span", { text: "Повернення" })],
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

    const effectiveStatus = getEffectiveInvoiceStatus(inv);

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
            text: formatInvoiceSubtitle(inv),
          }),
          inv.decline_reason
            ? el("span", {
                className: "table-sub table-sub--danger",
                text: inv.decline_reason,
              })
            : null,
        ]),
        el("td", {}, [
          el("span", { text: inv.payer_name || inv.customer_email || "—" }),
          inv.card_last4
            ? el("span", {
                className: "table-sub mono",
                text: `•••• ${inv.card_last4}`,
              })
            : inv.payer_name && inv.customer_email
              ? el("span", {
                  className: "table-sub mono",
                  text: inv.customer_email,
                })
              : null,
        ]),
        el("td", {}, [
          el("span", {
            className: `status-badge status-badge--${effectiveStatus}`,
            text: fmtStatusLabel(effectiveStatus),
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
        el("td", { className: "col-actions" }, [
          el("div", { className: "table-actions-group" }, actionNodes),
        ]),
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

function matchesLedgerFilter(entry, filterKey) {
  if (filterKey === "all") return true;
  if (filterKey === "debit") return entry.entry_type === "debit";
  if (filterKey === "credit") return entry.entry_type === "credit";
  if (filterKey === "treasury") return entry.account_type === "treasury";
  return true;
}

function matchesLedgerSearch(entry, rawQuery) {
  const q = String(rawQuery || "").trim().toLowerCase();
  if (!q) return true;
  const fields = [
    entry.tx_group_id,
    entry.owner_name,
    entry.account_type,
    entry.entry_type,
    entry.description,
    String(entry.id || ""),
  ];
  return fields.some((field) => String(field || "").toLowerCase().includes(q));
}

function getFilteredLedger(entries) {
  return entries.filter(
    (entry) =>
      matchesLedgerFilter(entry, activeLedgerFilter) &&
      matchesLedgerSearch(entry, activeLedgerSearch),
  );
}

function exportLedgerCsv() {
  const allEntries = (lastDashboardData && lastDashboardData.ledger) || [];
  const filtered = getFilteredLedger(allEntries);
  if (!filtered.length) {
    showToast("Немає проводок для експорту в CSV", "ledger");
    return;
  }
  const headers = [
    "id",
    "tx_group_id",
    "owner_name",
    "account_type",
    "entry_type",
    "amount",
    "signed_amount",
    "balance_after",
    "description",
    "created_at",
  ];
  const rows = filtered.map((entry) => [
    entry.id,
    entry.tx_group_id || "",
    entry.owner_name || "",
    entry.account_type || "",
    entry.entry_type || "",
    Number(entry.amount || 0).toFixed(2),
    Number(entry.signed_amount || 0).toFixed(2),
    Number(entry.balance_after || 0).toFixed(2),
    entry.description || "",
    entry.created_at || "",
  ]);
  downloadSafeCsv("corpus-bank-ledger.csv", headers, rows);
  showToast(
    `Експортовано ${filtered.length} проводок у corpus-bank-ledger.csv`,
    "download",
  );
}

function renderDashboardLedger(entries, ledgerChecksum) {
  const filtersHost = document.getElementById("bank-ledger-filters");
  const verifyHost = document.getElementById("bank-ledger-verify-bar");
  const container = document.getElementById("bank-ledger-container");
  if (!container) return;

  const val = Number(ledgerChecksum || 0);
  const isBalanced = Math.abs(val) < 0.005;
  const staffView = isStaffUser(currentUser);

  const ledgerFilterDefs = [
    { key: "all", label: "Усі" },
    { key: "debit", label: "DEBIT" },
    { key: "credit", label: "CREDIT" },
    { key: "treasury", label: "TREASURY" },
  ];

  const searchMatched = entries.filter((entry) =>
    matchesLedgerSearch(entry, activeLedgerSearch),
  );

  if (filtersHost) {
    filtersHost.replaceChildren(
      ...ledgerFilterDefs.map((f) => {
        const count = searchMatched.filter((entry) =>
          matchesLedgerFilter(entry, f.key),
        ).length;
        const isActive = activeLedgerFilter === f.key;
        return el(
          "button",
          {
            className: `filter-pill${isActive ? " is-active" : ""}`,
            attrs: { type: "button" },
            on: {
              click: () => {
                activeLedgerFilter = f.key;
                renderDashboardLedger(entries, ledgerChecksum);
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

  const filtered = searchMatched.filter((entry) =>
    matchesLedgerFilter(entry, activeLedgerFilter),
  );

  if (verifyHost) {
    const countLabel =
      filtered.length === entries.length
        ? `${entries.length} проводок`
        : `${filtered.length} з ${entries.length} проводок`;
    setChildren(
      verifyHost,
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
                ? staffView
                  ? "Інваріант подвійного запису підтверджено · кожен DEBIT збалансовано парним CREDIT"
                  : "Глобальний інваріант подвійного запису банку підтверджено"
                : "УВАГА: порушення інваріанту подвійного запису!",
            }),
          ]),
          el("span", {
            className: "ledger-verify-bar__sum",
            text: staffView
              ? `SUM(signed_amount) = ${fmtUAH(val)} · ${countLabel}`
              : `SUM(ledger) = ${fmtUAH(val)} · ваші ${countLabel}`,
          }),
        ],
      ),
    );
  }

  if (!filtered.length) {
    container.replaceChildren(
      el("div", { className: "bank-empty" }, [
        createIcon("ledger", 24),
        el("div", {
          className: "bank-empty__title",
          text:
            entries.length === 0
              ? "Проводок ще немає"
              : "За цим фільтром або запитом проводок не знайдено",
        }),
        el("p", {
          className: "bank-muted",
          text:
            entries.length === 0
              ? "Усі рухи коштів автоматично фіксуються в append-only журналі ledger_entries."
              : "Спробуйте очистити пошук або обрати фільтр «Усі».",
        }),
      ]),
    );
    return;
  }

  const tbodyRows = filtered.map((entry) => {
    const isCredit = entry.entry_type === "credit";
    const txShort = String(entry.tx_group_id || "").slice(0, 12);
    return el("tr", {}, [
      el("td", {
        className: "col-mono col-tx",
        text: txShort,
        attrs: { title: entry.tx_group_id || "" },
      }),
      el("td", { className: "col-account" }, [
        el("strong", {
          text: entry.owner_name,
          attrs: { title: entry.owner_name || "" },
        }),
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
        className: "col-mono col-time",
        text: fmtTime(entry.created_at),
      }),
    ]);
  });

  container.replaceChildren(
    el("div", { className: "bank-table-wrap" }, [
      el("table", { className: "bank-table bank-table--ledger" }, [
        el("thead", {}, [
          el("tr", {}, [
            el("th", { text: "TX Group" }),
            el("th", { text: "Рахунок" }),
            el("th", { text: "Опис операції" }),
            el("th", { text: "Тип" }),
            el("th", { className: "col-num", text: "Сума" }),
            el("th", { className: "col-num", text: "Залишок після" }),
            el("th", { className: "col-time", text: "Час" }),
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
    return el(
      "tr",
      {
        className: "is-clickable",
        attrs: {
          tabindex: "0",
          title: "Натисніть для інспекції деталей та повтору доставки",
        },
        on: {
          click: () => openWebhookModal(wh),
          keydown: (ev) => {
            if (ev.key === "Enter" || ev.key === " ") {
              ev.preventDefault();
              openWebhookModal(wh);
            }
          },
        },
      },
      [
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
      ],
    );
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
function showHostedCheckoutAuthGate(root) {
  updateHeaderAuthState(null);
  setChildren(
    root,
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
}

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
      showHostedCheckoutAuthGate(root);
      return;
    }
    setChildren(
      root,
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

  setChildren(
    root,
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
async function bootstrapBankApp() {
  if (isBootstrapped) return;
  isBootstrapped = true;

  const page = document.body.dataset.page || "dashboard";
  hydrateStaticChrome(page);
  updateHeaderAuthState(null);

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
    for (const modalId of MODAL_IDS) {
      if (isModalVisible(modalId)) {
        closeModalById(modalId);
        return;
      }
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
      .getElementById("refund-modal-backdrop")
      ?.addEventListener("click", () => closeModalById("refund-modal"));
    document
      .getElementById("btn-close-refund-modal")
      ?.addEventListener("click", () => closeModalById("refund-modal"));

    document
      .getElementById("webhook-modal-backdrop")
      ?.addEventListener("click", () => closeModalById("webhook-modal"));
    document
      .getElementById("btn-close-webhook-modal")
      ?.addEventListener("click", () => closeModalById("webhook-modal"));

    document
      .getElementById("bank-invoice-search")
      ?.addEventListener("input", (ev) => {
        activeInvoiceSearch = ev.target.value || "";
        if (lastDashboardData) {
          renderDashboardInvoices(lastDashboardData.invoices || []);
        }
      });

    document
      .getElementById("btn-export-invoices-csv")
      ?.addEventListener("click", exportInvoicesCsv);

    document
      .getElementById("bank-ledger-search")
      ?.addEventListener("input", (ev) => {
        activeLedgerSearch = ev.target.value || "";
        if (lastDashboardData) {
          renderDashboardLedger(
            lastDashboardData.ledger || [],
            lastDashboardData.ledger_checksum,
          );
        }
      });

    document
      .getElementById("btn-export-ledger-csv")
      ?.addEventListener("click", exportLedgerCsv);

    document
      .getElementById("btn-view-all-ledger")
      ?.addEventListener("click", () => switchWorkspaceTab("ledger"));

    for (const tabBtn of document.querySelectorAll(".bank-nav__tab")) {
      tabBtn.addEventListener("click", () => {
        switchWorkspaceTab(tabBtn.dataset.workspaceTab);
        if (lastDashboardData && tabBtn.dataset.workspaceTab === "invoices") {
          renderDashboardInvoices(lastDashboardData.invoices || []);
        } else if (lastDashboardData && tabBtn.dataset.workspaceTab === "ledger") {
          renderDashboardLedger(
            lastDashboardData.ledger || [],
            lastDashboardData.ledger_checksum,
          );
        }
      });
    }

    const session = await fetchAuthSession();
    if (session.authenticated && session.user) {
      updateHeaderAuthState(session.user);
      await loadDashboard();
    } else {
      showDashboardAuthGate();
    }
  } else if (page === "pay") {
    const session = await fetchAuthSession();
    const root = document.getElementById("pay-root");
    if (session.authenticated && session.user) {
      updateHeaderAuthState(session.user);
      await loadHostedCheckout();
    } else if (root) {
      showHostedCheckoutAuthGate(root);
    }
  }
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", bootstrapBankApp, { once: true });
} else {
  bootstrapBankApp();
}
