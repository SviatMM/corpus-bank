/**
 * CORPUS BANK · Frontend UI (Auth + Dashboard + Hosted Checkout + Receipts + Notifications)
 * Zero XSS: exclusively safe DOM node creation (no raw HTML injection).
 */

function el(tag, opts = {}, children = []) {
  const node = document.createElement(tag);
  if (opts.className) node.className = opts.className;
  if (opts.text !== undefined && opts.text !== null) node.textContent = String(opts.text);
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
      node.appendChild(typeof child === "string" ? document.createTextNode(child) : child);
    }
  }
  return node;
}

function fmtUAH(val) {
  return `${Number(val || 0).toLocaleString("uk-UA", {
    minimumFractionDigits: 2,
    maximumFractionDigits: 2,
  })} ₴`;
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

let toastTimer = null;
function showToast(message) {
  const box = document.getElementById("bank-toast");
  if (!box) return;
  box.textContent = message;
  box.classList.remove("is-hidden");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => box.classList.add("is-hidden"), 3500);
}

function updatePushButtonLabel() {
  const btn = document.getElementById("btn-enable-push");
  if (!btn) return;
  if (!("Notification" in window)) {
    btn.textContent = "Push недоступний у браузері";
    btn.disabled = true;
    return;
  }
  if (Notification.permission === "granted") {
    btn.textContent = "Сповіщення macOS увімкнено";
  } else if (Notification.permission === "denied") {
    btn.textContent = "Сповіщення заблоковано в браузері";
  } else {
    btn.textContent = "Увімкнути сповіщення macOS";
  }
}

async function requestMacNotificationPermission() {
  if (!("Notification" in window)) {
    showToast("Браузер не підтримує Web Notifications");
    return false;
  }
  const perm = await Notification.requestPermission();
  updatePushButtonLabel();
  if (perm === "granted") {
    fireMacNotification(
      "CORPUS BANK · Сповіщення активні",
      "Тепер кожне списання, поповнення й повернення з'являтиметься на Mac.",
    );
    return true;
  }
  showToast("Дозвіл на сповіщення не надано");
  return false;
}

function fireMacNotification(title, body) {
  if ("Notification" in window && Notification.permission === "granted") {
    try {
      new Notification(title, { body, silent: false });
    } catch {
      // Fallback handled by toast below
    }
  }
}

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
// AUTH STATE & ZERO-XSS LOGIN CARD
// =============================================================================
let currentUser = null;
let isAuthGateVisible = false;

function isStaffUser(user) {
  return Boolean(user && (user.role === "admin" || user.role === "operator"));
}

function updateHeaderAuthState(user) {
  currentUser = user || null;
  const badge = document.getElementById("bank-user-badge");
  const logoutBtn = document.getElementById("btn-logout-bank");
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
}

function buildLoginCard({ title, subtitle, onAuthenticated }) {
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
    className: "bank-btn bank-btn--primary",
    text: "Увійти в CORPUS BANK",
    attrs: { type: "submit", style: "width:100%;padding:12px;font-size:13px" },
  });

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
            showToast(`Вітаємо, ${res.user.full_name}`);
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
        el("span", { className: "bank-subtitle", text: "ЗАХИЩЕНА СЕСІЯ · PBKDF2-HMAC-SHA256" }),
        el("div", { className: "bank-title", text: title }),
        el("div", { className: "bank-muted", text: subtitle }),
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
    ],
  );

  return el("div", { className: "pay-card" }, [form]);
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
      subtitle: "Увійдіть під власним клієнтським або операторським обліковим записом.",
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
  selectedCardId = null;
  showToast("Сесію CORPUS BANK завершено");
  if (page === "dashboard") {
    showDashboardAuthGate();
  } else if (page === "pay") {
    await loadHostedCheckout();
  }
}

function buildReceiptElement(rec) {
  return el("div", { className: "receipt-paper" }, [
    el("div", { className: "receipt-paper__head" }, [
      el("div", { text: "CORPUS BANK · ЕЛЕКТРОННА КВИТАНЦІЯ" }),
      el("div", { text: `КОД: ${rec.bank_receipt_code || "—"}` }),
    ]),
    el("div", { className: "receipt-paper__row" }, [
      el("span", { text: "Мерчант:" }),
      el("strong", { text: rec.merchant_name || "CORPUS TERRAE" }),
    ]),
    el("div", { className: "receipt-paper__row" }, [
      el("span", { text: "Замовлення:" }),
      el("strong", { text: `№${rec.external_order_id}` }),
    ]),
    el("div", { className: "receipt-paper__row" }, [
      el("span", { text: "Статус:" }),
      el("strong", { text: String(rec.status || "").toUpperCase() }),
    ]),
    el("div", { className: "receipt-paper__row" }, [
      el("span", { text: "Платник:" }),
      el("span", {
        text: rec.payer_name
          ? `${rec.payer_name}${rec.card_last4 ? ` (•••• ${rec.card_last4})` : ""}`
          : "—",
      }),
    ]),
    el("div", { className: "receipt-paper__row" }, [
      el("span", { text: "Сума:" }),
      el("strong", { text: fmtUAH(rec.amount) }),
    ]),
    rec.balance_after !== undefined
      ? el("div", { className: "receipt-paper__row" }, [
          el("span", { text: "Залишок на картці:" }),
          el("strong", { text: fmtUAH(rec.balance_after) }),
        ])
      : null,
    el("div", { className: "receipt-paper__row" }, [
      el("span", { text: "Дата/час:" }),
      el("span", { text: fmtTime(rec.paid_at || rec.created_at) }),
    ]),
    el("div", { className: "receipt-paper__row" }, [
      el("span", { text: "Інвойс UUID:" }),
      el("span", { text: String(rec.invoice_id || "").slice(0, 18) + "…" }),
    ]),
  ]);
}

function openReceiptModal(invoice) {
  const modal = document.getElementById("receipt-modal");
  const body = document.getElementById("receipt-modal-body");
  if (!modal || !body) return;

  body.replaceChildren(
    buildReceiptElement(invoice),
    el("div", { className: "virtual-card__actions", attrs: { style: "margin-top:14px" } }, [
      el("button", {
        className: "bank-btn bank-btn--primary",
        text: "Друкувати / Зберегти PDF",
        attrs: { type: "button" },
        on: { click: () => window.print() },
      }),
      el("button", {
        className: "bank-btn",
        text: "Закрити",
        attrs: { type: "button" },
        on: { click: () => modal.classList.add("is-hidden") },
      }),
    ]),
  );
  modal.classList.remove("is-hidden");
}

// =============================================================================
// DASHBOARD PAGE (/)
// =============================================================================
let lastSeenLedgerId = 0;

async function loadDashboard({ notifyNew = false } = {}) {
  try {
    const data = await bankFetch("/api/v1/dashboard");
    isAuthGateVisible = false;
    updateHeaderAuthState(data.current_user || currentUser);

    const gate = document.getElementById("bank-auth-gate");
    const content = document.getElementById("bank-dashboard-content");
    if (gate) gate.classList.add("is-hidden");
    if (content) content.classList.remove("is-hidden");

    const storeLink = document.getElementById("link-back-store");
    if (storeLink && data.store_url) {
      storeLink.href = data.store_url;
      storeLink.classList.remove("is-hidden");
    }

    const webhooksTabBtn = document.getElementById("tab-webhooks-btn");
    const webhooksList = document.getElementById("bank-webhooks-list");
    const ledgerList = document.getElementById("bank-ledger-list");
    const canSeeWebhooks = isStaffUser(currentUser);
    if (webhooksTabBtn) {
      webhooksTabBtn.classList.toggle("is-hidden", !canSeeWebhooks);
      if (!canSeeWebhooks && webhooksTabBtn.classList.contains("is-active")) {
        webhooksTabBtn.classList.remove("is-active");
        document.querySelector('.bank-tab[data-tab="ledger"]')?.classList.add("is-active");
        ledgerList?.classList.remove("is-hidden");
        webhooksList?.classList.add("is-hidden");
      }
    }

    const checksumEl = document.getElementById("ledger-checksum-badge");
    if (checksumEl) {
      const checksumVal = Number(data.ledger_checksum || 0);
      const isBalanced = Math.abs(checksumVal) < 0.005;
      checksumEl.textContent = isBalanced
        ? `Double-Entry Checksum: ${fmtUAH(checksumVal)} (OK)`
        : `Double-Entry Checksum: ${fmtUAH(checksumVal)} (ПОМИЛКА БАЛАНСУ!)`;
      checksumEl.style.color = isBalanced ? "" : "var(--red)";
      checksumEl.style.borderColor = isBalanced ? "" : "rgba(255, 92, 108, 0.55)";
    }

    renderDashboardCards(data.accounts || []);
    renderDashboardInvoices(data.invoices || []);
    renderDashboardLedger(data.ledger || []);
    renderDashboardWebhooks(data.webhooks || []);

    const custEntries = (data.ledger || []).filter((e) => e.account_type === "customer");
    if (custEntries.length) {
      const maxId = Math.max(...custEntries.map((e) => e.id));
      if (notifyNew && lastSeenLedgerId > 0 && maxId > lastSeenLedgerId) {
        const fresh = custEntries.filter((e) => e.id > lastSeenLedgerId).reverse();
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
    showToast(err.message);
  }
}

function renderDashboardCards(accounts) {
  const grid = document.getElementById("bank-cards-grid");
  if (!grid) return;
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
        const topupBtn = el("button", {
          className: "bank-btn bank-btn--primary bank-btn--sm",
          text: "+10 000 ₴",
          attrs: { type: "button" },
          on: {
            click: async () => {
              if (topupBtn.disabled) return;
              topupBtn.disabled = true;
              try {
                const res = await bankFetch(`/api/v1/accounts/${acc.id}/topup`, {
                  method: "POST",
                  body: { amount: 10000 },
                });
                showToast(`Поповнено ${acc.owner_name} на +10 000 ₴`);
                fireMacNotification(
                  `CORPUS BANK · +${fmtUAH(res.amount)}`,
                  `${acc.owner_name} · Новий залишок: ${fmtUAH(res.balance_after)}`,
                );
                await loadDashboard();
              } catch (err) {
                showToast(err.message || "Помилка поповнення рахунку");
              } finally {
                topupBtn.disabled = false;
              }
            },
          },
        });
        actions.push(topupBtn);
      }
      if (acc.card_id) {
        const freezeBtn = el("button", {
          className: acc.is_frozen
            ? "bank-btn bank-btn--sm"
            : "bank-btn bank-btn--danger bank-btn--sm",
          text: acc.is_frozen ? "Розморозити" : "Заморозити",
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
                showToast(acc.is_frozen ? "Картку розморожено" : "Картку заморожено");
                await loadDashboard();
              } catch (err) {
                showToast(err.message || "Помилка зміни статусу картки");
              } finally {
                freezeBtn.disabled = false;
              }
            },
          },
        });
        actions.push(freezeBtn);
      }
    }

    return el("article", { className: cardClasses }, [
      el("div", { className: "virtual-card__top" }, [
        el("div", {
          className: "virtual-card__label",
          text: acc.card_label || acc.owner_name,
        }),
        el("span", {
          className: "virtual-card__brand",
          text: isMerchant ? "MERCHANT" : acc.is_frozen ? "FROZEN" : acc.brand || "CARD",
        }),
      ]),
      el("div", { className: "virtual-card__balance", text: fmtUAH(acc.balance) }),
      el("div", { className: "virtual-card__meta" }, [
        el("span", {
          text: acc.last4
            ? `•••• •••• •••• ${acc.last4} · ${String(acc.exp_month).padStart(2, "0")}/${String(acc.exp_year).slice(-2)}`
            : acc.account_number,
        }),
        el("span", { text: `${acc.owner_name} · ${acc.owner_email}` }),
      ]),
      actions.length ? el("div", { className: "virtual-card__actions" }, actions) : null,
    ]);
  });

  grid.replaceChildren(...cards);
}

function renderDashboardInvoices(invoices) {
  const list = document.getElementById("bank-invoices-list");
  if (!list) return;
  if (!invoices.length) {
    list.replaceChildren(
      el("div", { className: "bank-row" }, [
        el("span", {
          className: "bank-muted",
          text: "Інвойсів ще немає. Оформіть замовлення в CORPUS TERRAE і натисніть «Оплатити через CORPUS BANK».",
        }),
      ]),
    );
    return;
  }

  const rows = invoices.map((inv) => {
    const actions = [];
    if (inv.status === "pending" || inv.status === "declined") {
      actions.push(
        el("a", {
          className: "bank-btn bank-btn--primary bank-btn--sm",
          text: "Відкрити оплату ↗",
          attrs: { href: `/pay/${inv.invoice_id}` },
        }),
      );
    }
    if (inv.bank_receipt_code) {
      actions.push(
        el("button", {
          className: "bank-btn bank-btn--sm",
          text: `Квитанція ${inv.bank_receipt_code}`,
          attrs: { type: "button" },
          on: { click: () => openReceiptModal(inv) },
        }),
      );
    }

    return el("article", { className: "bank-row" }, [
      el("div", { className: "bank-row__top" }, [
        el("span", {
          className: "bank-row__title",
          text: `${inv.merchant_name} · Замовлення №${inv.external_order_id}`,
        }),
        el("span", {
          className: `status-badge status-badge--${inv.status}`,
          text: inv.status,
        }),
      ]),
      el("div", { className: "bank-row__top" }, [
        el("span", {
          className: "bank-row__meta",
          text: [
            inv.payer_name ? `${inv.payer_name} (•••• ${inv.card_last4 || "—"})` : inv.description,
            fmtTime(inv.paid_at || inv.created_at),
          ]
            .filter(Boolean)
            .join(" · "),
        }),
        el("span", { className: "bank-amount", text: fmtUAH(inv.amount) }),
      ]),
      inv.decline_reason
        ? el("div", { className: "pay-card-option__low", text: inv.decline_reason })
        : null,
      actions.length ? el("div", { className: "virtual-card__actions" }, actions) : null,
    ]);
  });

  list.replaceChildren(...rows);
}

function renderDashboardLedger(entries) {
  const list = document.getElementById("bank-ledger-list");
  if (!list) return;
  const rows = entries.map((e) => {
    const isCredit = e.entry_type === "credit";
    return el("article", { className: "bank-row" }, [
      el("div", { className: "bank-row__top" }, [
        el("span", { className: "bank-row__title", text: e.owner_name }),
        el("span", {
          className: `bank-amount ${isCredit ? "bank-amount--credit" : "bank-amount--debit"}`,
          text: `${isCredit ? "+" : "−"}${fmtUAH(e.amount)}`,
        }),
      ]),
      el("div", { className: "bank-row__meta", text: e.description }),
      el("div", {
        className: "bank-row__meta",
        text: `Баланс після: ${fmtUAH(e.balance_after)} · ${fmtTime(e.created_at)}`,
      }),
    ]);
  });
  list.replaceChildren(...rows);
}

function renderDashboardWebhooks(webhooks) {
  const list = document.getElementById("bank-webhooks-list");
  if (!list) return;
  if (!webhooks.length) {
    list.replaceChildren(
      el("div", { className: "bank-row" }, [
        el("span", { className: "bank-muted", text: "HMAC-вебхуки з'являться після першої оплати." }),
      ]),
    );
    return;
  }
  const rows = webhooks.map((wh) =>
    el("article", { className: "bank-row" }, [
      el("div", { className: "bank-row__top" }, [
        el("span", { className: "bank-row__title", text: wh.event_type }),
        el("span", {
          className: `status-badge ${wh.http_status >= 200 && wh.http_status < 300 ? "status-badge--paid" : "status-badge--declined"}`,
          text: `HTTP ${wh.http_status ?? "ERR"} · ${wh.attempts}x`,
        }),
      ]),
      el("div", { className: "bank-row__meta", text: `URL: ${wh.target_url}` }),
      el("div", {
        className: "bank-row__meta",
        text: `HMAC: ${wh.signature_preview} · ${fmtTime(wh.created_at)}`,
      }),
    ]),
  );
  list.replaceChildren(...rows);
}

// =============================================================================
// HOSTED PAYMENT PAGE (/pay/{invoice_id})
// =============================================================================
let selectedCardId = null;

async function loadHostedCheckout() {
  const root = document.getElementById("pay-root");
  if (!root) return;
  const parts = window.location.pathname.split("/").filter(Boolean);
  const invoiceId = parts[parts.length - 1];

  try {
    const data = await bankFetch(`/api/v1/invoices/${encodeURIComponent(invoiceId)}`);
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
          subtitle: "Увійдіть у свій акаунт CORPUS BANK, щоб обрати власну картку та сплатити інвойс.",
          onAuthenticated: async () => {
            await loadHostedCheckout();
          },
        }),
      );
      return;
    }
    root.replaceChildren(
      el("div", { className: "pay-error", text: err.message }),
      el("a", { className: "bank-btn", text: "Повернутися в кабінет банку", attrs: { href: "/" } }),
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
  if (paidResult || inv.status === "paid") {
    const receiptObj = paidResult || inv;
    const webhookDelivered = Boolean(paidResult?.webhook?.delivered);
    const badgeText = paidResult
      ? webhookDelivered
        ? "ОПЛАЧЕНО · WEBHOOK ДОСТАВЛЕНО"
        : "ОПЛАЧЕНО · WEBHOOK У ЧЕРЗІ/ПОМИЛКА"
      : "ОПЛАЧЕНО";
    const badgeClass =
      paidResult && !webhookDelivered
        ? "status-badge status-badge--pending"
        : "status-badge status-badge--paid";
    const returnHref = `${inv.return_url}${inv.return_url.includes("?") ? "&" : "?"}paid_order=${encodeURIComponent(inv.external_order_id)}&bank_receipt=${encodeURIComponent(receiptObj.bank_receipt_code || "")}`;
    root.replaceChildren(
      el("div", { className: "pay-summary" }, [
        el("span", { className: badgeClass, text: badgeText }),
        el("div", { className: "pay-amount-hero", text: fmtUAH(inv.amount) }),
        el("div", {
          className: "bank-muted",
          text: `${inv.merchant_name} · Замовлення №${inv.external_order_id}`,
        }),
      ]),
      buildReceiptElement(receiptObj),
      el("div", { className: "virtual-card__actions" }, [
        el("a", {
          className: "bank-btn bank-btn--primary",
          text: "Повернутися в CORPUS TERRAE",
          attrs: { href: returnHref },
        }),
        el("button", {
          className: "bank-btn",
          text: "Друкувати квитанцію",
          attrs: { type: "button" },
          on: { click: () => window.print() },
        }),
      ]),
    );
    return;
  }

  const cardButtons = cards.map((card) => {
    const lowFunds = Number(card.balance) < Number(inv.amount);
    const isSel = Number(card.card_id) === Number(selectedCardId);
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
        el("div", {}, [
          el("div", { className: "bank-row__title", text: card.card_label }),
          el("div", {
            className: "bank-row__meta",
            text: `${card.brand} •••• ${card.last4} · ${card.owner_name}${card.is_frozen ? " · ЗАМОРОЖЕНА" : ""}`,
          }),
          lowFunds
            ? el("div", {
                className: "pay-card-option__low",
                text: "Недостатньо коштів (можна протестувати реальну відмову 402)",
              })
            : null,
        ]),
        el("strong", { className: "bank-amount", text: fmtUAH(card.balance) }),
      ],
    );
  });

  const payBtn = el("button", {
    className: "bank-btn bank-btn--primary",
    text: `Сплатити ${fmtUAH(inv.amount)}`,
    attrs: {
      type: "button",
      style: "width:100%;padding:14px;font-size:14px",
      ...(cards.length ? {} : { disabled: "disabled" }),
    },
    on: {
      click: async () => {
        if (!selectedCardId) return;
        payBtn.disabled = true;
        payBtn.textContent = "Проведення транзакції в bank_db…";
        try {
          const res = await bankFetch(`/api/v1/invoices/${encodeURIComponent(inv.invoice_id)}/pay`, {
            method: "POST",
            body: { card_id: selectedCardId },
          });
          fireMacNotification(
            `CORPUS BANK · −${fmtUAH(res.amount)}`,
            `${res.merchant_name} (№${res.external_order_id}) · Залишок: ${fmtUAH(res.balance_after)}`,
          );
          if (window.opener && !window.opener.closed) {
            try {
              const targetOrigin = resolveTargetOrigin(res.return_url || inv.return_url);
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
              // ignore cross-window postMessage issues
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
            const refreshed = await bankFetch(`/api/v1/invoices/${encodeURIComponent(inv.invoice_id)}`);
            renderHostedCheckout(root, refreshed.invoice, refreshed.cards || [], err.message);
          } catch {
            payBtn.disabled = false;
            payBtn.textContent = `Сплатити ${fmtUAH(inv.amount)}`;
            renderHostedCheckout(root, inv, cards, err.message);
          }
        }
      },
    },
  });

  root.replaceChildren(
    el("div", { className: "pay-summary" }, [
      el("span", { className: "bank-subtitle", text: `${inv.merchant_name} · ЗАМОВЛЕННЯ №${inv.external_order_id}` }),
      el("div", { className: "pay-amount-hero", text: fmtUAH(inv.amount) }),
      el("div", { className: "bank-muted", text: inv.description || "Оплата замовлення інтернет-магазину" }),
    ]),
    errorMsg ? el("div", { className: "pay-error", text: errorMsg }) : null,
    el("div", { className: "bank-list" }, [
      el("span", { className: "bank-subtitle", text: "ОБЕРІТЬ ВЛАСНУ КАРТКУ CORPUS BANK:" }),
      ...(cardButtons.length
        ? cardButtons
        : [el("div", { className: "bank-muted", text: "До цього акаунта не прив'язано жодної активної картки." })]),
    ]),
    payBtn,
    el("div", { className: "virtual-card__actions" }, [
      el("a", {
        className: "bank-btn bank-btn--sm",
        text: "← Повернутися в магазин",
        attrs: { href: inv.return_url },
      }),
      el("a", {
        className: "bank-btn bank-btn--sm",
        text: "Кабінет CORPUS BANK ↗",
        attrs: { href: "/", target: "_blank", rel: "noopener noreferrer" },
      }),
    ]),
  );
}

// =============================================================================
// INIT
// =============================================================================
document.addEventListener("DOMContentLoaded", () => {
  updatePushButtonLabel();
  document.getElementById("btn-enable-push")?.addEventListener("click", requestMacNotificationPermission);

  const page = document.body.dataset.page;
  document.getElementById("btn-logout-bank")?.addEventListener("click", () => handleLogout(page));

  if (page === "dashboard") {
    const refreshBtn = document.getElementById("btn-refresh-bank");
    refreshBtn?.addEventListener("click", async () => {
      if (refreshBtn.disabled) return;
      refreshBtn.disabled = true;
      try {
        await loadDashboard();
      } catch (err) {
        showToast(err.message || "Не вдалося оновити дані банку");
      } finally {
        refreshBtn.disabled = false;
      }
    });
    document.getElementById("receipt-modal-backdrop")?.addEventListener("click", () => {
      document.getElementById("receipt-modal")?.classList.add("is-hidden");
    });
    for (const tabBtn of document.querySelectorAll(".bank-tab")) {
      tabBtn.addEventListener("click", () => {
        for (const b of document.querySelectorAll(".bank-tab")) b.classList.remove("is-active");
        tabBtn.classList.add("is-active");
        const mode = tabBtn.dataset.tab;
        document.getElementById("bank-ledger-list")?.classList.toggle("is-hidden", mode !== "ledger");
        document.getElementById("bank-webhooks-list")?.classList.toggle("is-hidden", mode !== "webhooks");
      });
    }
    loadDashboard();
    setInterval(() => {
      if (!isAuthGateVisible) {
        loadDashboard({ notifyNew: true });
      }
    }, 4000);
  } else if (page === "pay") {
    loadHostedCheckout();
  }
});
