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

  function statusLabel(st) {
    return STATUS_LABELS[st] || st;
  }

  function getAdminBase() {
    var meta = document.querySelector('meta[name="admin-base"]');
    return meta && meta.content ? meta.content.replace(/\/+$/, "") : "";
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

  function formatRubles(amount) {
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
    }, 3400);
  }

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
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
      throw err;
    }
    if (data && data.csrf_token) setCSRFToken(data.csrf_token);
    return data;
  }

  function initAdminAuth() {
    var loginForm = document.getElementById("admin-login-form");
    if (loginForm) {
      var errBox = document.getElementById("admin-login-error");
      var submitBtn = document.getElementById("admin-login-submit");

      loginForm.addEventListener("submit", async function (evt) {
        evt.preventDefault();
        errBox.hidden = true;
        errBox.textContent = "";
        submitBtn.disabled = true;

        var username = document.getElementById("login-username").value.trim();
        var password = document.getElementById("login-password").value;
        var totpInput = document.getElementById("login-totp");
        var payload = { username: username, password: password };
        if (totpInput) payload.totp_code = totpInput.value.trim();

        try {
          await apiFetch("/api/admin/login", {
            method: "POST",
            body: JSON.stringify(payload)
          });
          var ab = getAdminBase();
          window.location.assign(ab || "/");
        } catch (err) {
          errBox.textContent = err.message;
          errBox.hidden = false;
          submitBtn.disabled = false;
        }
      });
    }

    var logoutBtn = document.getElementById("admin-logout-btn");
    if (logoutBtn) {
      logoutBtn.addEventListener("click", async function () {
        try {
          await apiFetch("/api/admin/logout", { method: "POST", body: JSON.stringify({}) });
          var ab = getAdminBase();
          window.location.assign(ab ? (ab + "/login") : "/");
        } catch (err) {
          showToast(err.message, true);
        }
      });
    }

    var logoutAllBtn = document.getElementById("admin-logout-all-btn");
    if (logoutAllBtn) {
      logoutAllBtn.addEventListener("click", async function () {
        if (!window.confirm("Завершить ВСЕ активные сессии администратора на всех устройствах?")) return;
        try {
          await apiFetch("/api/admin/logout-all", { method: "POST", body: JSON.stringify({}) });
          var ab = getAdminBase();
          window.location.assign(ab ? (ab + "/login") : "/");
        } catch (err) {
          showToast(err.message, true);
        }
      });
    }
  }

  function initTestOrderButton() {
    var btn = document.getElementById("admin-create-test-order-btn");
    var banner = document.getElementById("test-order-result");
    if (!btn || !banner) return;

    var numEl = document.getElementById("test-order-number");
    var tokEl = document.getElementById("test-order-token");
    var copyBtn = document.getElementById("test-order-copy-btn");
    var trackLink = document.getElementById("test-order-track-link");
    var closeBtn = document.getElementById("test-order-close");
    var reloadBtn = document.getElementById("test-order-reload-btn");

    var lastOrderNum = "";
    var lastToken = "";

    if (closeBtn) {
      closeBtn.addEventListener("click", function () { banner.hidden = true; });
    }
    if (reloadBtn) {
      reloadBtn.addEventListener("click", function () { window.location.reload(); });
    }
    if (copyBtn) {
      copyBtn.addEventListener("click", function () {
        var text = "Номер заказа: " + lastOrderNum + "\nТокен: " + lastToken;
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(text).then(function () {
            showToast("Номер и токен тест-заказа скопированы.", false);
          });
        }
      });
    }

    btn.addEventListener("click", async function () {
      btn.disabled = true;
      try {
        var data = await apiFetch("/api/admin/orders/test", {
          method: "POST",
          body: JSON.stringify({})
        });
        lastOrderNum = data.order_number || "";
        lastToken = data.lookup_token || "";
        if (numEl) numEl.textContent = lastOrderNum;
        if (tokEl) tokEl.textContent = lastToken;
        if (trackLink) {
          trackLink.href = "/orders/lookup?order_number=" + encodeURIComponent(lastOrderNum);
        }
        banner.hidden = false;
        showToast("Тест-заказ " + lastOrderNum + " создан!", false);
      } catch (err) {
        showToast(err.message, true);
      } finally {
        btn.disabled = false;
      }
    });
  }

  function initAdminCatalog() {
    var table = document.getElementById("admin-products-table");
    if (!table) return;

    var panel = document.getElementById("product-editor-panel");
    var form = document.getElementById("admin-product-form");
    var titleEl = document.getElementById("product-editor-title");
    var errBox = document.getElementById("product-form-error");
    var openCreateBtn = document.getElementById("open-create-product-btn");
    var closeBtn = document.getElementById("close-product-editor-btn");
    var cancelBtn = document.getElementById("cancel-product-editor-btn");

    var editIdEl = document.getElementById("prod-edit-id");
    var skuEl = document.getElementById("prod-sku");
    var slugEl = document.getElementById("prod-slug");
    var nameEl = document.getElementById("prod-name");
    var catEl = document.getElementById("prod-category");
    var priceEl = document.getElementById("prod-price-cents");
    var stockEl = document.getElementById("prod-stock-qty");
    var activeEl = document.getElementById("prod-active");
    var descEl = document.getElementById("prod-description");

    function closeEditor() {
      panel.hidden = true;
      errBox.hidden = true;
      errBox.textContent = "";
    }

    function openCreate() {
      titleEl.textContent = "Новая услуга";
      editIdEl.value = "";
      skuEl.value = "";
      slugEl.value = "";
      nameEl.value = "";
      catEl.selectedIndex = 0;
      priceEl.value = "";
      stockEl.value = "10";
      activeEl.checked = true;
      descEl.value = "";
      errBox.hidden = true;
      panel.hidden = false;
    }

    function openEdit(prod) {
      titleEl.textContent = "Редактирование " + prod.sku;
      editIdEl.value = prod.id;
      skuEl.value = prod.sku;
      slugEl.value = prod.slug;
      nameEl.value = prod.name;
      catEl.value = prod.category;
      priceEl.value = String(prod.price_cents);
      stockEl.value = String(prod.stock_qty);
      activeEl.checked = Boolean(prod.active);
      descEl.value = prod.description;
      errBox.hidden = true;
      panel.hidden = false;
      panel.scrollIntoView({ behavior: "smooth", block: "start" });
    }

    if (openCreateBtn) openCreateBtn.addEventListener("click", openCreate);
    if (closeBtn) closeBtn.addEventListener("click", closeEditor);
    if (cancelBtn) cancelBtn.addEventListener("click", closeEditor);

    form.addEventListener("submit", async function (evt) {
      evt.preventDefault();
      errBox.hidden = true;
      errBox.textContent = "";

      var payload = {
        sku: skuEl.value.trim(),
        slug: slugEl.value.trim(),
        name: nameEl.value.trim(),
        category: catEl.value,
        description: descEl.value.trim(),
        price_cents: parseInt(priceEl.value, 10) || 0,
        stock_qty: parseInt(stockEl.value, 10) || 0,
        active: activeEl.checked
      };

      var editId = editIdEl.value.trim();
      var url = editId ? "/api/admin/products/" + encodeURIComponent(editId) : "/api/admin/products";
      var method = editId ? "PATCH" : "POST";

      try {
        await apiFetch(url, { method: method, body: JSON.stringify(payload) });
        window.location.reload();
      } catch (err) {
        errBox.textContent = err.message;
        errBox.hidden = false;
      }
    });

    table.addEventListener("click", async function (evt) {
      var editBtn = evt.target.closest("[data-edit-product]");
      if (editBtn) {
        var id = editBtn.getAttribute("data-edit-product");
        try {
          var data = await apiFetch("/api/admin/products");
          var found = (data.products || []).find(function (p) { return p.id === id; });
          if (found) openEdit(found);
        } catch (err) {
          showToast(err.message, true);
        }
        return;
      }

      var toggleBtn = evt.target.closest("[data-toggle-active]");
      if (toggleBtn) {
        var tid = toggleBtn.getAttribute("data-toggle-active");
        var isActive = toggleBtn.getAttribute("data-active") === "true";
        try {
          await apiFetch("/api/admin/products/" + encodeURIComponent(tid), {
            method: "PATCH",
            body: JSON.stringify({ active: !isActive })
          });
          window.location.reload();
        } catch (err) {
          showToast(err.message, true);
        }
        return;
      }

      var delBtn = evt.target.closest("[data-delete-product]");
      if (delBtn) {
        var did = delBtn.getAttribute("data-delete-product");
        var dname = delBtn.getAttribute("data-product-name") || did;
        if (!window.confirm("Удалить или архивировать услугу «" + dname + "»?")) return;
        try {
          await apiFetch("/api/admin/products/" + encodeURIComponent(did), { method: "DELETE" });
          window.location.reload();
        } catch (err) {
          showToast(err.message, true);
        }
      }
    });
  }

  function nextStatusesFor(status) {
    switch (status) {
      case "pending": return ["confirmed", "cancelled"];
      case "confirmed": return ["preparing", "cancelled"];
      case "preparing": return ["shipped", "cancelled"];
      case "shipped": return ["delivered"];
      default: return [];
    }
  }

  function initAdminOrders() {
    var table = document.getElementById("admin-orders-table");
    var drawer = document.getElementById("order-detail-drawer");
    var drawerBody = document.getElementById("order-drawer-body");
    var drawerTitle = document.getElementById("drawer-order-number");
    var closeBtn = document.getElementById("close-order-drawer-btn");
    var workspace = document.querySelector(".orders-workspace");
    if (!table || !drawer || !drawerBody) return;

    function closeDrawer() {
      drawer.hidden = true;
      if (workspace) workspace.classList.remove("has-drawer");
    }
    if (closeBtn) closeBtn.addEventListener("click", closeDrawer);

    function renderDrawer(ord) {
      drawerTitle.textContent = ord.order_number;
      drawerBody.replaceChildren();

      var meta = el("div", "drawer-section");
      var stLine = el("p", "");
      stLine.appendChild(el("strong", "", "Статус: "));
      stLine.appendChild(el("span", "badge badge-info", statusLabel(ord.status)));
      stLine.appendChild(document.createTextNode("  •  Оплата: " + ord.payment_status + " (" + ord.payment_ref + ")"));
      meta.appendChild(stLine);

      var cust = ord.customer || {};
      meta.appendChild(el("p", "", cust.full_name + " • " + cust.email + " • " + cust.phone));
      meta.appendChild(el("p", "muted", cust.address_line + ", " + cust.city + " " + cust.postal_code));
      if (cust.notes) meta.appendChild(el("p", "small-text", "Комментарий: " + cust.notes));
      drawerBody.appendChild(meta);

      var itemsSec = el("div", "drawer-section");
      itemsSec.appendChild(el("h3", "", "Выбранные услуги"));
      var ul = el("ul", "checkout-items");
      (ord.items || []).forEach(function (it) {
        var li = el("li", "checkout-item");
        var left = el("div");
        left.appendChild(el("strong", "", it.name));
        left.appendChild(el("small", "muted", it.sku + " • " + it.quantity + " × " + formatRubles(it.unit_price_cents)));
        li.appendChild(left);
        li.appendChild(el("span", "", formatRubles(it.line_total_cents)));
        ul.appendChild(li);
      });
      itemsSec.appendChild(ul);
      itemsSec.appendChild(el("p", "", "Итого: " + formatRubles(ord.total_cents) + " (онбординг: " + formatRubles(ord.shipping_cents) + ")"));
      drawerBody.appendChild(itemsSec);

      var nextStates = nextStatusesFor(ord.status);
      if (nextStates.length > 0) {
        var ctrlSec = el("div", "drawer-section");
        ctrlSec.appendChild(el("h3", "", "Обновить статус заказа"));
        var noteInput = el("input", "input");
        noteInput.type = "text";
        noteInput.id = "drawer-status-note";
        noteInput.maxLength = 300;
        noteInput.placeholder = "Комментарий к этапу (необязательно)...";
        ctrlSec.appendChild(noteInput);

        var btnRow = el("div", "transition-buttons");
        nextStates.forEach(function (targetStatus) {
          var b = el("button", targetStatus === "cancelled" ? "btn btn-danger-outline btn-sm" : "btn btn-primary btn-sm", "Перевести в «" + statusLabel(targetStatus) + "»");
          b.type = "button";
          b.addEventListener("click", async function () {
            try {
              var updated = await apiFetch("/api/admin/orders/" + encodeURIComponent(ord.id) + "/status", {
                method: "PATCH",
                body: JSON.stringify({ status: targetStatus, note: noteInput.value.trim() })
              });
              showToast("Статус обновлён: " + statusLabel(targetStatus), false);
              renderDrawer(updated.order);
              window.setTimeout(function () { window.location.reload(); }, 400);
            } catch (err) {
              showToast(err.message, true);
            }
          });
          btnRow.appendChild(b);
        });
        ctrlSec.appendChild(btnRow);
        drawerBody.appendChild(ctrlSec);
      }

      var histSec = el("div", "drawer-section");
      histSec.appendChild(el("h3", "", "История изменений"));
      var histList = el("ul", "timeline-list");
      (ord.status_history || []).forEach(function (ev) {
        var li = el("li", "timeline-item");
        var when = ev.at ? new Date(ev.at).toLocaleString("ru-RU") : "";
        var text = statusLabel(ev.status) + (when ? " • " + when : "");
        if (ev.actor) text += " • " + ev.actor;
        if (ev.note) text += " — " + ev.note;
        li.textContent = text;
        histList.appendChild(li);
      });
      histSec.appendChild(histList);
      drawerBody.appendChild(histSec);

      drawer.hidden = false;
      if (workspace) workspace.classList.add("has-drawer");
    }

    table.addEventListener("click", async function (evt) {
      var btn = evt.target.closest("[data-inspect-order]");
      if (!btn) return;
      var id = btn.getAttribute("data-inspect-order");
      try {
        var data = await apiFetch("/api/admin/orders/" + encodeURIComponent(id));
        renderDrawer(data.order);
      } catch (err) {
        showToast(err.message, true);
      }
    });
  }

  document.addEventListener("DOMContentLoaded", function () {
    initAdminAuth();
    initTestOrderButton();
    initAdminCatalog();
    initAdminOrders();
  });
})();
