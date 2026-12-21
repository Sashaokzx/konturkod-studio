(function () {
  "use strict";

  var STATUS_LABELS = {
    pending: "Новый",
    confirmed: "Подтверждён",
    preparing: "В работе",
    shipped: "На проверке",
    delivered: "Сдан",
    cancelled: "Отменён"
  };

  var PIPELINE_STEPS = [
    { key: "pending", label: "Новый" },
    { key: "confirmed", label: "Подтверждён" },
    { key: "preparing", label: "В работе" },
    { key: "shipped", label: "На проверке" },
    { key: "delivered", label: "Сдан" }
  ];

  function statusLabel(st) {
    return STATUS_LABELS[st] || st;
  }

  function statusBadgeClass(st) {
    switch (st) {
      case "delivered": return "badge badge-ok";
      case "cancelled": return "badge badge-danger";
      case "pending": return "badge badge-warn";
      case "shipped": return "badge badge-accent";
      default: return "badge badge-info";
    }
  }

  function getCSRFToken() {
    var meta = document.querySelector('meta[name="csrf-token"]');
    if (meta && meta.content) return meta.content;
    var cookies = document.cookie ? document.cookie.split(";") : [];
    for (var i = 0; i < cookies.length; i++) {
      var part = cookies[i].trim();
      if (part.indexOf("rc_csrf=") === 0) {
        return decodeURIComponent(part.slice("rc_csrf=".length));
      }
    }
    return "";
  }

  function setCSRFToken(token) {
    if (!token) return;
    var meta = document.querySelector('meta[name="csrf-token"]');
    if (meta) meta.content = token;
  }

  function formatCents(amount) {
    var n = Math.trunc(Number(amount) || 0);
    var neg = n < 0;
    var spaced = String(Math.abs(n)).replace(/\B(?=(\d{3})+(?!\d))/g, " ");
    return (neg ? "-" : "") + spaced + " ₽";
  }

  function showToast(message, isError) {
    var region = document.getElementById("toast-region");
    if (!region) return;
    var node = document.createElement("div");
    node.className = "toast" + (isError ? " is-error" : "");
    node.textContent = message;
    region.appendChild(node);
    window.setTimeout(function () {
      if (node.parentNode) node.parentNode.removeChild(node);
    }, 3200);
  }

  async function apiFetch(url, options) {
    var opts = options ? Object.assign({}, options) : {};
    var headers = new Headers(opts.headers || {});
    var method = (opts.method || "GET").toUpperCase();

    if (method !== "GET" && method !== "HEAD") {
      var token = getCSRFToken();
      if (token) headers.set("X-CSRF-Token", token);
      if (opts.body && !headers.has("Content-Type")) {
        headers.set("Content-Type", "application/json");
      }
    }
    opts.headers = headers;
    opts.credentials = "same-origin";

    var resp = await fetch(url, opts);
    var data = null;
    try { data = await resp.json(); } catch (_) { data = null; }

    if (!resp.ok) {
      var msg = (data && data.error && data.error.message) ? data.error.message : ("Ошибка запроса (" + resp.status + ")");
      var err = new Error(msg);
      err.status = resp.status;
      err.data = data;
      throw err;
    }

    if (data && data.csrf_token) setCSRFToken(data.csrf_token);
    return data;
  }

  function updateCartBadge(count) {
    var badge = document.getElementById("nav-cart-count");
    if (badge) badge.textContent = String(count || 0);
  }

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function buildStatusStepper(status) {
    if (status === "cancelled") {
      var cancelledBox = el("div", "tracker-cancelled-banner");
      cancelledBox.appendChild(el("strong", "", "Заказ отменён"));
      cancelledBox.appendChild(el("span", "muted small-text", "Слоты возвращены в каталог, оплата переведена в статус возврата."));
      return cancelledBox;
    }

    var currentIdx = 0;
    for (var i = 0; i < PIPELINE_STEPS.length; i++) {
      if (PIPELINE_STEPS[i].key === status) {
        currentIdx = i;
        break;
      }
    }

    var wrap = el("div", "tracker-stepper");
    PIPELINE_STEPS.forEach(function (step, idx) {
      var cls = "tstep";
      if (idx < currentIdx) cls += " is-done";
      else if (idx === currentIdx) cls += " is-current";
      var item = el("div", cls);
      item.appendChild(el("span", "tstep-dot", idx < currentIdx ? "✓" : String(idx + 1)));
      item.appendChild(el("span", "tstep-label", step.label));
      wrap.appendChild(item);
    });
    return wrap;
  }

  function renderReceiptDetails(container, receipt) {
    container.replaceChildren();

    // Визуальная 5-шаговая шкала прогресса
    container.appendChild(buildStatusStepper(receipt.status));

    // Карточка метаданных клиента и оплаты
    var metaGrid = el("div", "tracker-meta-grid");
    var m1 = el("div", "tracker-meta-box");
    m1.appendChild(el("span", "muted small-text", "Клиент"));
    m1.appendChild(el("strong", "", receipt.customer_name + " (" + receipt.masked_email + ")"));
    metaGrid.appendChild(m1);

    var m2 = el("div", "tracker-meta-box");
    m2.appendChild(el("span", "muted small-text", "Локация"));
    m2.appendChild(el("strong", "", receipt.shipping_city + ", " + receipt.shipping_postal_code));
    metaGrid.appendChild(m2);

    var m3 = el("div", "tracker-meta-box");
    m3.appendChild(el("span", "muted small-text", "Статус оплаты"));
    m3.appendChild(el("strong", "", receipt.payment_status));
    metaGrid.appendChild(m3);
    container.appendChild(metaGrid);

    // Состав услуг
    container.appendChild(el("h3", "tracker-subhead", "Состав заказа"));
    var list = el("ul", "checkout-items");
    (receipt.items || []).forEach(function (item) {
      var li = el("li", "checkout-item");
      var left = el("div");
      left.appendChild(el("strong", "", item.name));
      left.appendChild(el("small", "muted", item.sku + " • " + item.quantity + " × " + formatCents(item.unit_price_cents)));
      li.appendChild(left);
      li.appendChild(el("span", "tracker-line-price", formatCents(item.line_total_cents)));
      list.appendChild(li);
    });
    container.appendChild(list);

    var totals = el("dl", "summary-rows");
    var rows = [
      ["Сумма услуг", formatCents(receipt.subtotal_cents)],
      ["Стартовый онбординг", receipt.shipping_cents === 0 ? "Бесплатно" : formatCents(receipt.shipping_cents)],
      ["Итого", formatCents(receipt.total_cents)]
    ];
    rows.forEach(function (r, idx) {
      var row = el("div", idx === 2 ? "summary-row summary-total" : "summary-row");
      row.appendChild(el("dt", "", r[0]));
      row.appendChild(el("dd", "", r[1]));
      totals.appendChild(row);
    });
    container.appendChild(totals);

    if (receipt.status_events && receipt.status_events.length > 0) {
      container.appendChild(el("h3", "tracker-subhead", "Хронология этапов"));
      var timeline = el("ul", "timeline-v2");
      receipt.status_events.forEach(function (ev, idx) {
        var li = el("li", "timeline-v2-item" + (idx === receipt.status_events.length - 1 ? " is-latest" : ""));
        var dot = el("span", "timeline-v2-dot");
        var body = el("div", "timeline-v2-body");
        var top = el("div", "timeline-v2-top");
        top.appendChild(el("strong", "", statusLabel(ev.status)));
        if (ev.at) {
          top.appendChild(el("span", "muted small-text", new Date(ev.at).toLocaleString("ru-RU")));
        }
        body.appendChild(top);
        li.appendChild(dot);
        li.appendChild(body);
        timeline.appendChild(li);
      });
      container.appendChild(timeline);
    }
  }

  function initCatalogInteractions() {
    var sortSelect = document.getElementById("filter-sort");
    var filterForm = document.getElementById("catalog-filter-form");
    if (sortSelect && filterForm) {
      sortSelect.addEventListener("change", function () {
        filterForm.submit();
      });
    }

    document.addEventListener("click", async function (evt) {
      var btn = evt.target.closest("[data-add-to-cart]");
      if (!btn) return;
      var productID = btn.getAttribute("data-add-to-cart");
      var name = btn.getAttribute("data-product-name") || "Услуга";
      btn.disabled = true;
      try {
        var data = await apiFetch("/api/cart/items", {
          method: "POST",
          body: JSON.stringify({ product_id: productID, quantity: 1 })
        });
        updateCartBadge(data.cart ? data.cart.item_count : 0);
        showToast("Добавлено в корзину: " + name, false);
      } catch (err) {
        showToast(err.message, true);
      } finally {
        btn.disabled = false;
      }
    });
  }

  function initHomeExtras() {
    document.addEventListener("click", async function (evt) {
      var btn = evt.target.closest("[data-add-bundle]");
      if (!btn) return;
      var rawIds = btn.getAttribute("data-add-bundle") || "";
      var ids = rawIds.split(",").map(function (s) { return s.trim(); }).filter(Boolean);
      var bundleName = btn.getAttribute("data-bundle-name") || "Комплект";
      if (!ids.length) return;

      btn.disabled = true;
      var lastCount = 0;
      var added = 0;
      try {
        for (var i = 0; i < ids.length; i++) {
          var data = await apiFetch("/api/cart/items", {
            method: "POST",
            body: JSON.stringify({ product_id: ids[i], quantity: 1 })
          });
          added++;
          if (data && data.cart) lastCount = data.cart.item_count;
        }
        updateCartBadge(lastCount);
        showToast("Комплект «" + bundleName + "» (" + added + " услуги) добавлен в корзину.", false);
      } catch (err) {
        showToast(err.message, true);
      } finally {
        btn.disabled = false;
      }
    });

    var tabsWrap = document.getElementById("home-showcase-tabs");
    var stage = document.getElementById("home-showcase-stage");
    if (tabsWrap && stage) {
      tabsWrap.addEventListener("click", function (evt) {
        var tab = evt.target.closest("[data-showcase-tab]");
        if (!tab) return;
        var target = tab.getAttribute("data-showcase-tab");
        tabsWrap.querySelectorAll("[data-showcase-tab]").forEach(function (b) {
          var active = b === tab;
          b.classList.toggle("is-active", active);
          b.setAttribute("aria-selected", active ? "true" : "false");
        });
        stage.querySelectorAll("[data-showcase-panel]").forEach(function (panel) {
          panel.hidden = panel.getAttribute("data-showcase-panel") !== target;
        });
      });
    }
  }

  function initProductDetail() {
    var addBtn = document.getElementById("product-detail-add");
    var qtyInput = document.getElementById("product-detail-qty");
    if (!addBtn || !qtyInput) return;

    addBtn.addEventListener("click", async function () {
      var productID = addBtn.getAttribute("data-product-id");
      var name = addBtn.getAttribute("data-product-name") || "Услуга";
      var qty = parseInt(qtyInput.value, 10);
      if (!Number.isFinite(qty) || qty < 1) {
        showToast("Укажите корректное количество.", true);
        return;
      }
      addBtn.disabled = true;
      try {
        var data = await apiFetch("/api/cart/items", {
          method: "POST",
          body: JSON.stringify({ product_id: productID, quantity: qty })
        });
        updateCartBadge(data.cart ? data.cart.item_count : 0);
        showToast("Добавлено: " + qty + " × " + name, false);
      } catch (err) {
        showToast(err.message, true);
      } finally {
        addBtn.disabled = false;
      }
    });
  }

  function nowHHMM() {
    var d = new Date();
    return String(d.getHours()).padStart(2, "0") + ":" + String(d.getMinutes()).padStart(2, "0");
  }

  function initProductInteractiveDemos() {
    // 1. Web preview viewport switcher + demo form ping
    var webStage = document.getElementById("web-demo-stage");
    var webFrame = document.getElementById("web-preview-frame");
    if (webStage && webFrame) {
      webStage.addEventListener("click", function (evt) {
        var btn = evt.target.closest("[data-preview-viewport]");
        if (!btn) return;
        var vp = btn.getAttribute("data-preview-viewport");
        webFrame.setAttribute("data-viewport", vp);
        webStage.querySelectorAll("[data-preview-viewport]").forEach(function (b) {
          var active = b === btn;
          b.classList.toggle("btn-secondary", active);
          b.classList.toggle("btn-outline", !active);
          b.classList.toggle("is-active", active);
        });
      });
      var pingBtn = document.getElementById("web-demo-ping-btn");
      var pingOut = document.getElementById("web-demo-ping-out");
      if (pingBtn && pingOut) {
        pingBtn.addEventListener("click", function () {
          pingOut.textContent = "Заявка проверена (CSRF + валидация · 38 мс)";
        });
      }
    }

    // 2. Authentic Telegram client simulator (inline buttons + live text input + manager alert)
    var botStage = document.getElementById("bot-demo-stage");
    var botLog = document.getElementById("bot-sim-log");
    var botForm = document.getElementById("bot-sim-form");
    var botInput = document.getElementById("bot-sim-input");
    var mgrText = document.getElementById("tg-manager-text");
    if (botStage && botLog) {
      function appendTgMsg(isUser, text, buttons) {
        var grp = el("div", "tg-msg-group " + (isUser ? "tg-out" : "tg-in"));
        var bubble = el("div", "tg-bubble");
        bubble.appendChild(el("div", "tg-bubble-text", text));
        bubble.appendChild(el("span", "tg-time", nowHHMM() + (isUser ? " ✓✓" : "")));
        grp.appendChild(bubble);

        if (buttons && buttons.length) {
          var kb = el("div", "tg-inline-kb");
          buttons.forEach(function (b) {
            var btn = el("button", "tg-kb-btn", b.label);
            btn.type = "button";
            btn.setAttribute("data-bot-cmd", b.cmd);
            kb.appendChild(btn);
          });
          grp.appendChild(kb);
        }

        botLog.appendChild(grp);
        botLog.scrollTop = botLog.scrollHeight;
      }

      var scripts = {
        price: {
          user: "Прайс и сроки",
          bot: "Фиксированные пакеты:\n• Telegram-бот заявок — 6 800 ₽ (3–4 дня)\n• Скрипт автоматизации — 3 400 ₽ (2–3 дня)\n• ИИ-ассистент по базе знаний — 11 500 ₽ (4–5 дней)",
          buttons: [
            { label: "Оставить заявку", cmd: "book" },
            { label: "Свободные слоты", cmd: "slots" }
          ]
        },
        book: {
          user: "Оставить заявку",
          bot: "Готово! Ваша тестовая заявка #TG-408 принята и мгновенно отправлена менеджеру. В реальном боте здесь запрашивается контакт или удобное время.",
          manager: "Новая заявка #TG-408 · Клиент: Посетитель сайта · Услуга: Telegram-бот под ключ · Время: " + nowHHMM(),
          buttons: [
            { label: "Спросить ИИ по базе", cmd: "ai" },
            { label: "Прайс и сроки", cmd: "price" }
          ]
        },
        ai: {
          user: "Спросить ИИ по базе",
          bot: "ИИ-режим подключён к вашим PDF/прайсам: отвечает строго по фактам компании, не выдумывает скидки и при нестандартном вопросе зовёт живого оператора.",
          buttons: [
            { label: "Оставить заявку", cmd: "book" },
            { label: "Свободные слоты", cmd: "slots" }
          ]
        },
        slots: {
          user: "Свободные слоты",
          bot: "На этой неделе открыты слоты на старт разработки. При заказе от 5 000 ₽ настройка сервера и вводный разбор включены бесплатно.",
          buttons: [
            { label: "Оставить заявку", cmd: "book" },
            { label: "Прайс и сроки", cmd: "price" }
          ]
        }
      };

      function resetChat() {
        botLog.replaceChildren();
        botLog.appendChild(el("div", "tg-day-pill", "Сегодня"));
        appendTgMsg(false, "Привет! Я демо-версия бота для вашего бизнеса. Могу показать прайс, ответить на вопрос по базе знаний или оформить заявку менеджеру.", [
          { label: "Прайс и сроки", cmd: "price" },
          { label: "Оставить заявку", cmd: "book" },
          { label: "Спросить ИИ по базе", cmd: "ai" },
          { label: "Свободные слоты", cmd: "slots" }
        ]);
        if (mgrText) {
          mgrText.textContent = "Нажмите «Оставить заявку» в боте слева — здесь сразу появится структурированная карточка нового лида, как в вашем рабочем Telegram-чате.";
        }
      }

      botStage.addEventListener("click", function (evt) {
        var btn = evt.target.closest("[data-bot-cmd]");
        if (!btn) return;
        var cmd = btn.getAttribute("data-bot-cmd");
        if (cmd === "reset") {
          resetChat();
          return;
        }
        var sc = scripts[cmd];
        if (!sc) return;
        appendTgMsg(true, sc.user);
        window.setTimeout(function () {
          appendTgMsg(false, sc.bot, sc.buttons);
          if (sc.manager && mgrText) {
            mgrText.textContent = sc.manager;
          }
        }, 180);
      });

      if (botForm && botInput) {
        botForm.addEventListener("submit", function (evt) {
          evt.preventDefault();
          var text = botInput.value.trim();
          if (!text) return;
          botInput.value = "";
          appendTgMsg(true, text);

          var lower = text.toLowerCase();
          var reply = "Понял запрос «" + text + "». В боевом боте здесь срабатывает ваш сценарий или поиск по базе знаний, а заявка улетает в Telegram-чат менеджера.";
          if (lower.indexOf("цен") !== -1 || lower.indexOf("стои") !== -1 || lower.indexOf("прайс") !== -1) {
            reply = "Стоимость фиксирована: бот для заявок — 6 800 ₽, ИИ-ассистент — 11 500 ₽. Никаких скрытых доплат после старта.";
          } else if (lower.indexOf("срок") !== -1 || lower.indexOf("когда") !== -1) {
            reply = "Средний срок запуска бота — 3–5 дней с передачей исходного кода и инструкцией.";
          } else if (lower.indexOf("заказ") !== -1 || lower.indexOf("запис") !== -1) {
            reply = "Отлично! Передаю заявку менеджеру. Вы также можете сразу добавить пакет в корзину выше на странице.";
            if (mgrText) {
              mgrText.textContent = "Новая текстовая заявка · Сообщение: «" + text + "» · Время: " + nowHHMM();
            }
          }
          window.setTimeout(function () {
            appendTgMsg(false, reply, [
              { label: "Оставить заявку", cmd: "book" },
              { label: "Прайс и сроки", cmd: "price" }
            ]);
          }, 220);
        });
      }
    }

    // 3. UI Design System token switcher
    var uiStage = document.getElementById("ui-demo-stage");
    var uiPlay = document.getElementById("ui-playground");
    if (uiStage && uiPlay) {
      uiStage.addEventListener("click", function (evt) {
        var btn = evt.target.closest("[data-ui-theme]");
        if (!btn) return;
        var theme = btn.getAttribute("data-ui-theme");
        uiPlay.setAttribute("data-theme", theme);
        uiStage.querySelectorAll("[data-ui-theme]").forEach(function (b) {
          var active = b === btn;
          b.classList.toggle("btn-secondary", active);
          b.classList.toggle("btn-outline", !active);
          b.classList.toggle("is-active", active);
        });
      });
    }

    // 4. Security & VPS interactive audit runner
    var secBtn = document.getElementById("run-sec-demo-btn");
    var secConsole = document.getElementById("sec-demo-console");
    if (secBtn && secConsole) {
      var checks = [
        ["PASS", "TLS 1.3 + Let’s Encrypt SSL и HSTS активны"],
        ["PASS", "Скрытый hash-адрес админки: /admin и /admin/login отдают 404 + honeypot-лог"],
        ["PASS", "PBKDF2-SHA256 (600 000 итераций) + семафор от CPU DoS + опциональный TOTP 2FA"],
        ["PASS", "CSRF-изоляция по scope, HttpOnly cookies, Sec-Fetch-Site и строгий CSP"],
        ["PASS", "Серверный расчёт цен: подмена суммы в запросе заблокирована"],
        ["PASS", "Атомарное сохранение + SHA-256 контроль целостности и автобэкап"]
      ];
      secBtn.addEventListener("click", function () {
        secBtn.disabled = true;
        secConsole.replaceChildren();
        checks.forEach(function (row, idx) {
          window.setTimeout(function () {
            var line = el("div", "sec-line", "");
            line.appendChild(el("span", "sec-tag pass", row[0]));
            line.appendChild(document.createTextNode(" " + row[1]));
            secConsole.appendChild(line);
            if (idx === checks.length - 1) {
              secConsole.appendChild(el("div", "sec-line sec-summary", "Итог: 6/6 проверок пройдено · 0 критических уязвимостей."));
              secBtn.disabled = false;
            }
          }, idx * 140);
        });
      });
    }
  }

  function initCartPage() {
    var cartContainer = document.getElementById("cart-container");
    if (!cartContainer) return;

    async function setQty(productID, qty) {
      try {
        await apiFetch("/api/cart/items/" + encodeURIComponent(productID), {
          method: "PATCH",
          body: JSON.stringify({ quantity: qty })
        });
        window.location.reload();
      } catch (err) {
        showToast(err.message, true);
      }
    }

    cartContainer.addEventListener("click", async function (evt) {
      var decBtn = evt.target.closest("[data-cart-dec]");
      if (decBtn) {
        var idDec = decBtn.getAttribute("data-cart-dec");
        var curDec = parseInt(decBtn.getAttribute("data-qty"), 10) || 1;
        await setQty(idDec, Math.max(0, curDec - 1));
        return;
      }
      var incBtn = evt.target.closest("[data-cart-inc]");
      if (incBtn) {
        var idInc = incBtn.getAttribute("data-cart-inc");
        var curInc = parseInt(incBtn.getAttribute("data-qty"), 10) || 0;
        await setQty(idInc, Math.min(99, curInc + 1));
        return;
      }
      var rmBtn = evt.target.closest("[data-cart-remove]");
      if (rmBtn) {
        var idRm = rmBtn.getAttribute("data-cart-remove");
        try {
          await apiFetch("/api/cart/items/" + encodeURIComponent(idRm), { method: "DELETE" });
          window.location.reload();
        } catch (err) {
          showToast(err.message, true);
        }
      }
    });

    cartContainer.addEventListener("change", async function (evt) {
      var input = evt.target.closest("[data-cart-qty]");
      if (!input) return;
      var id = input.getAttribute("data-cart-qty");
      var qty = parseInt(input.value, 10);
      if (!Number.isFinite(qty) || qty < 0) {
        showToast("Количество не может быть меньше 0.", true);
        return;
      }
      await setQty(id, qty);
    });

    var clearBtn = document.getElementById("cart-clear-btn");
    if (clearBtn) {
      clearBtn.addEventListener("click", async function () {
        try {
          await apiFetch("/api/cart", { method: "DELETE" });
          window.location.reload();
        } catch (err) {
          showToast(err.message, true);
        }
      });
    }
  }

  function generateIdempotencyKey() {
    if (window.crypto && typeof window.crypto.randomUUID === "function") {
      return "chk-" + window.crypto.randomUUID();
    }
    return "chk-" + Date.now() + "-" + Math.floor(Math.random() * 1e9);
  }

  function initCheckoutPage() {
    var form = document.getElementById("checkout-form");
    if (!form) return;

    var idempotencyKey = generateIdempotencyKey();
    var payMethod = document.getElementById("checkout-payment-method");
    var last4Field = document.getElementById("card-last4-field");
    var last4Input = document.getElementById("checkout-card-last4");
    var errorBox = document.getElementById("checkout-error-box");
    var submitBtn = document.getElementById("checkout-submit-btn");

    function syncPaymentMethod() {
      if (!payMethod || !last4Field || !last4Input) return;
      if (payMethod.value === "wallet_sim") {
        last4Field.hidden = true;
        last4Input.value = "";
      } else {
        last4Field.hidden = false;
        if (!last4Input.value) last4Input.value = "4242";
      }
    }

    if (payMethod) {
      payMethod.addEventListener("change", syncPaymentMethod);
      syncPaymentMethod();
    }

    form.addEventListener("submit", async function (evt) {
      evt.preventDefault();
      if (errorBox) {
        errorBox.hidden = true;
        errorBox.textContent = "";
      }

      var fd = new FormData(form);
      var payload = {
        full_name: String(fd.get("full_name") || "").trim(),
        email: String(fd.get("email") || "").trim(),
        phone: String(fd.get("phone") || "").trim(),
        address_line: String(fd.get("address_line") || "").trim(),
        city: String(fd.get("city") || "").trim(),
        postal_code: String(fd.get("postal_code") || "").trim(),
        notes: String(fd.get("notes") || "").trim(),
        cardholder_name: String(fd.get("cardholder_name") || "").trim(),
        payment_method: String(fd.get("payment_method") || "card_sim").trim(),
        card_last4: String(fd.get("card_last4") || "").trim(),
        payment_token: String(fd.get("payment_token") || "").trim()
      };

      submitBtn.disabled = true;
      try {
        var data = await apiFetch("/api/checkout", {
          method: "POST",
          headers: { "Idempotency-Key": idempotencyKey },
          body: JSON.stringify(payload)
        });

        updateCartBadge(0);
        document.getElementById("checkout-main-section").hidden = true;
        var receiptSection = document.getElementById("checkout-receipt-section");
        receiptSection.hidden = false;

        document.getElementById("receipt-order-number").textContent = data.order_number;
        document.getElementById("receipt-lookup-token").textContent = data.lookup_token;
        var trackLink = document.getElementById("track-order-link");
        if (trackLink) {
          trackLink.href = "/orders/lookup?order_number=" + encodeURIComponent(data.order_number);
        }
        renderReceiptDetails(document.getElementById("checkout-receipt-details"), data.receipt);

        var copyBtn = document.getElementById("copy-lookup-btn");
        if (copyBtn) {
          copyBtn.addEventListener("click", function () {
            var text = "Номер заказа: " + data.order_number + "\nТокен: " + data.lookup_token;
            if (navigator.clipboard && navigator.clipboard.writeText) {
              navigator.clipboard.writeText(text).then(function () {
                showToast("Данные для проверки заказа скопированы.", false);
              });
            }
          });
        }
      } catch (err) {
        if (errorBox) {
          errorBox.textContent = err.message;
          errorBox.hidden = false;
        }
        submitBtn.disabled = false;
      }
    });
  }

  function initOrderLookupPage() {
    var form = document.getElementById("order-lookup-form");
    if (!form) return;

    var errorBox = document.getElementById("lookup-error-box");
    var resultCard = document.getElementById("lookup-result-card");
    var placeholderCard = document.getElementById("lookup-placeholder-card");
    var detailsBox = document.getElementById("lookup-receipt-details");
    var headingEl = document.getElementById("lookup-order-heading");
    var statusPill = document.getElementById("lookup-status-pill");

    form.addEventListener("submit", async function (evt) {
      evt.preventDefault();
      errorBox.hidden = true;
      errorBox.textContent = "";
      resultCard.hidden = true;

      var orderNumber = document.getElementById("lookup-order-number").value.trim();
      var lookupToken = document.getElementById("lookup-token-input").value.trim();

      try {
        var data = await apiFetch("/api/orders/lookup", {
          method: "POST",
          body: JSON.stringify({
            order_number: orderNumber,
            lookup_token: lookupToken
          })
        });
        if (headingEl) headingEl.textContent = data.receipt.order_number;
        if (statusPill) {
          statusPill.className = statusBadgeClass(data.receipt.status);
          statusPill.textContent = statusLabel(data.receipt.status);
        }
        renderReceiptDetails(detailsBox, data.receipt);
        if (placeholderCard) placeholderCard.hidden = true;
        resultCard.hidden = false;
      } catch (err) {
        errorBox.textContent = err.message;
        errorBox.hidden = false;
      }
    });
  }

  document.addEventListener("DOMContentLoaded", function () {
    initCatalogInteractions();
    initHomeExtras();
    initProductDetail();
    initProductInteractiveDemos();
    initCartPage();
    initCheckoutPage();
    initOrderLookupPage();
  });
})();
