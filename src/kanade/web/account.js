/* Account center: same-origin requests only. Session and CSRF data are held
 * in this closure; passwords are read for one request and immediately cleared. */
(function () {
  "use strict";

  var csrfToken = null;
  var accountRole = null;
  var loggedIn = false;
  var bindingDraft = null;
  var bindingTimer;
  var installations = [];
  var selectedDevice = null;
  var DEVICE_NAMES = { host: "Sunshine 服务端", client: "Moonlight 客户端" };
  var ROLE_NAMES = { owner: "所有者", admin: "管理员", user: "用户" };
  var CODE_MESSAGES = {
    invalid_credentials: "账户或密码不正确。",
    too_many_attempts: "尝试次数过多，请稍后再试。",
    user_disabled: "此账户已停用。",
    insecure_origin: "服务器拒绝了当前连接，请核对登录地址。",
    origin_mismatch: "请求来源校验失败，请从 Kanade 页面进入。",
    web_session_invalid: "登录状态已失效，请重新登录。",
    csrf_token_invalid: "安全校验失败，请刷新页面后重试。",
    admin_required: "此操作需要管理员权限。",
    owner_required: "只有 Owner 可以创建管理员。",
    login_exists: "这个账户名称已被使用。",
    grant_not_found: "找不到此授权请求。请回到应用重新发起登录。",
    grant_denied: "此授权请求已被拒绝。",
    grant_expired: "此授权请求已过期。请回到应用重新发起登录。",
    grant_already_decided: "此授权请求已经处理。请回到应用查看结果。",
    installation_revoked: "此设备授权已被撤销。请回到应用重新发起登录。",
    installation_key_in_use: "此设备凭据已被使用。请回到应用重新发起登录。"
  };

  function byId(id) { return document.getElementById(id); }

  function put(id, text) { var node = byId(id); if (node) node.textContent = text; }
  function hide(id, hidden) { var node = byId(id); if (node) node.hidden = hidden; }

  function authorizationCode() {
    if (location.pathname !== "/authorize") return null;
    var codes = new URLSearchParams(location.search).getAll("code");
    return codes.length === 1 && codes[0].length > 0 && codes[0].length <= 128 ? codes[0] : null;
  }

  function loginDestination() {
    var code = authorizationCode();
    if (location.pathname === "/authorize") return code ? "/authorize?" + new URLSearchParams({ code: code }) : "/authorize";
    return location.pathname === "/devices" ? "/devices" : "/";
  }

  function make(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function showBanner(id, message) {
    var banner = byId(id);
    if (!banner) return;
    banner.textContent = message;
    banner.hidden = false;
  }

  function clearBanner(id) {
    var banner = byId(id);
    if (!banner) return;
    banner.hidden = true;
    banner.textContent = "";
    if (id === "account-banner") banner.className = "banner";
  }

  function errorMessage(status, body, fallback) {
    var detail = body && body.detail;
    if (detail && typeof detail === "object") {
      if (detail.code && CODE_MESSAGES[detail.code]) return CODE_MESSAGES[detail.code];
      if (detail.message) return detail.message;
    }
    if (typeof detail === "string" && detail) return detail;
    return fallback + "（HTTP " + status + "）";
  }

  async function request(path, options) {
    options = options || {};
    var headers = { Accept: "application/json" };
    var body;
    if (options.json !== undefined) {
      headers["Content-Type"] = "application/json";
      body = JSON.stringify(options.json);
    }
    if (options.write) headers["X-CSRF-Token"] = csrfToken || "";
    var resp = await fetch(path, {
      method: options.method || "GET",
      headers: headers,
      body: body,
      credentials: "same-origin",
      mode: "same-origin",
      redirect: "error",
      cache: "no-store"
    });
    if (resp.status === 204) {
      if (!resp.ok) throw new Error("请求失败（HTTP " + resp.status + "）");
      return null;
    }
    var data = null;
    try { data = await resp.json(); } catch (ignore) { data = null; }
    if (resp.status === 401 && options.authenticated && data?.detail?.code !== "installation_revoked") {
      clearAccountData();
      window.location.replace(loginDestination());
      throw new Error("session expired");
    }
    if (!resp.ok) throw new Error(errorMessage(resp.status, data, "请求失败"));
    return data;
  }

  function roleName(role) { return ROLE_NAMES[role] || role || "未知"; }

  function clearAccountData() {
    if (byId("host-code-form")) {
      clearHostCode();
      hide("host-code-form", true);
    }
    if (byId("host-binding")) {
      resetBinding();
      byId("binding-form").reset();
      byId("host-binding").hidden = true;
    }
    loggedIn = false;
    csrfToken = null;
    accountRole = null;
    var login = byId("account-login");
    if (login) login.textContent = "";
    var role = byId("account-role");
    if (role) role.textContent = "";
    var avatar = byId("account-avatar");
    if (avatar) avatar.textContent = "";
    var installations = byId("installations-list");
    if (installations) {
      while (installations.firstChild) installations.removeChild(installations.firstChild);
      installations.setAttribute("aria-busy", "false");
    }
    var empty = byId("installations-empty");
    if (empty) empty.hidden = true;
    var accounts = byId("accounts-body");
    if (accounts) while (accounts.firstChild) accounts.removeChild(accounts.firstChild);
    var count = byId("installations-count");
    if (count) count.textContent = "";
    var sessionStatus = byId("account-session-status");
    if (sessionStatus) sessionStatus.textContent = "已退出";
    var logout = byId("account-logout");
    if (logout) logout.disabled = true;
    var panel = byId("account-management");
    if (panel) panel.hidden = true;
    var adminLink = byId("rail-admin-link");
    if (adminLink) adminLink.hidden = true;
    var createForm = byId("account-create-form");
    if (createForm) createForm.reset();
    var banner = byId("account-banner");
    if (banner) {
      banner.hidden = true;
      banner.textContent = "";
      banner.className = "banner";
    }
  }

  function roleGlyph(role) { return role === "host" ? "▣" : role === "client" ? "⌑" : "⌘"; }

  function deviceType(role) { return Object.hasOwn(DEVICE_NAMES, role) ? DEVICE_NAMES[role] : "其他设备"; }

  function renderInstallations() {
    var list = byId("installations-list");
    var empty = byId("installations-empty");
    var filter = document.querySelector('[name="device-filter"]:checked').value;
    var visible = installations.filter(function (item) { return filter === "all" || filter === item.role; });
    list.replaceChildren();
    list.setAttribute("aria-busy", "false");
    put("installations-count", visible.length + " 台设备");
    empty.hidden = visible.length !== 0;
    var filtered = filter !== "all";
    put("empty-title", filtered ? "没有 " + deviceType(filter) : "还没有已授权设备");
    put("empty-description", filtered ? "可以查看全部设备，或从对应应用发起一次新的登录。" : "在 Moonlight 或 Sunshine 中发起 Kanade 登录，然后在浏览器中核对代码并授权。");
    hide("device-reset-filter", !filtered);
    visible.forEach(function (item, index) {
      var card = make("article", "installation-card");
      card.setAttribute("data-order", String(Math.min(index, 4)));
      var icon = make("span", "installation-glyph", roleGlyph(item.role));
      icon.setAttribute("aria-hidden", "true");
      card.appendChild(icon);
      var detail = make("div", "installation-detail");
      var label = item.label || deviceType(item.role);
      detail.appendChild(make("strong", "installation-name", label));
      detail.appendChild(make("span", "installation-meta", deviceType(item.role)));
      card.appendChild(detail);
      var remove = make("button", "btn btn-secondary device-remove", "移除");
      remove.type = "button";
      remove.setAttribute("aria-label", "移除 " + label);
      remove.addEventListener("click", function () {
        selectedDevice = item;
        put("revoke-device", label + " · " + deviceType(item.role));
        clearBanner("revoke-error");
        hide("device-feedback", true);
        byId("revoke-dialog").showModal();
      });
      card.appendChild(remove);
      list.appendChild(card);
    });
  }

  async function revokeDevice() {
    var item = selectedDevice;
    var button = byId("revoke-confirm");
    var cancel = byId("revoke-cancel");
    if (!item || button.disabled) return;
    button.disabled = cancel.disabled = true;
    clearBanner("revoke-error");
    try {
      await request("/v1/account/web/installations/" + encodeURIComponent(item.id), { method: "DELETE", write: true, authenticated: true });
      installations = installations.filter(function (device) { return device.id !== item.id; });
      renderInstallations();
      byId("revoke-dialog").close();
      document.querySelector('[name="device-filter"]:checked').focus();
      showBanner("device-feedback", "已移除「" + (item.label || deviceType(item.role)) + "」。");
    } catch (err) {
      showBanner("revoke-error", err.message || "无法移除此设备，请重试。");
    } finally {
      button.disabled = cancel.disabled = false;
    }
  }

  function renderAccounts(accounts) {
    var body = byId("accounts-body");
    while (body.firstChild) body.removeChild(body.firstChild);
    if (!accounts.length) {
      var emptyRow = make("tr");
      var emptyCell = make("td", "table-loading", "还没有账户。");
      emptyCell.colSpan = 2;
      emptyRow.appendChild(emptyCell);
      body.appendChild(emptyRow);
      return;
    }
    accounts.forEach(function (account) {
      var row = make("tr");
      row.appendChild(make("td", null, account.login || "—"));
      row.appendChild(make("td", null, roleName(account.role)));
      body.appendChild(row);
    });
  }

  async function loadInstallations() {
    var data = await request("/v1/account/web/installations", { authenticated: true });
    if (!loggedIn) return;
    installations = (Array.isArray(data.installations) ? data.installations : []).filter(function (item) {
      return item.id && !(item.revoked_at || item.status === "revoked" || item.revoked === true);
    });
    document.querySelector(".device-filters").disabled = false;
    renderInstallations();
  }

  async function loadAccounts() {
    var data = await request("/v1/admin/accounts", { authenticated: true });
    if (!loggedIn) return;
    renderAccounts(Array.isArray(data.accounts) ? data.accounts : []);
  }

  function configureRole(session) {
    accountRole = session.role;
    put("account-login", session.login || "");
    hide("host-binding", false);
    put("account-role", roleName(session.role));
    put("account-avatar", (session.login || "K").trim().charAt(0).toLocaleUpperCase() || "K");
    var admin = session.role === "admin" || session.role === "owner";
    var owner = session.role === "owner";
    hide("account-management", !admin);
    hide("rail-admin-link", !admin);
    hide("new-account-admin-option", !owner);
    if (byId("new-account-admin-option")) byId("new-account-admin-option").disabled = !owner;
    hide("owner-admin-note", owner);
    put("account-session-status", session.login + " · " + roleName(session.role));
    hide("http-account-note", window.location.protocol !== "http:");
    byId("account-logout").disabled = false;
    if (admin && byId("accounts-body")) loadAccounts().catch(function (err) {
      if (loggedIn) showBanner("account-banner", err.message || "账户列表暂时无法读取。");
    });
  }

  async function bootAccount() {
    try {
      var session = await request("/v1/account/web/session", { authenticated: true });
      csrfToken = session.csrf_token;
      loggedIn = true;
      configureRole(session);
      if (byId("host-code-form")) {
        try { await loadHostCodes(); }
        catch (err) { showBanner("account-banner", err.message); }
      }
      if (byId("installations-list")) {
        try { await loadInstallations(); }
        catch (err) {
          byId("installations-list").setAttribute("aria-busy", "false");
          put("installations-count", "读取失败");
          showBanner("account-banner", err.message || "设备列表暂时无法读取，请刷新页面重试。");
        }
      }
    } catch (err) {
      if (err.message !== "session expired") {
        clearAccountData();
        showBanner("account-banner", err.message || "无法读取账户信息，请刷新页面重试。");
      }
    }
  }

  async function submitLogin(event) {
    event.preventDefault();
    clearBanner("account-login-banner");
    var button = event.target.querySelector("button[type=submit]");
    var loginInput = byId("account-login-name");
    var passwordInput = byId("account-login-pass");
    var payload = { login: loginInput.value, password: passwordInput.value };
    var idleLabel = button.textContent;
    button.disabled = true;
    button.textContent = "正在登录…";
    try {
      var loginRequest = request("/v1/account/web/login", { method: "POST", json: payload });
      payload.password = "";
      passwordInput.value = "";
      await loginRequest;
      window.location.replace(loginDestination());
    } catch (err) {
      passwordInput.value = "";
      passwordInput.focus();
      showBanner("account-login-banner", err.message || "登录失败，请稍后重试。");
    } finally {
      button.disabled = false;
      button.textContent = idleLabel;
    }
  }

  async function createAccount(event) {
    event.preventDefault();
    if (!loggedIn || (accountRole !== "admin" && accountRole !== "owner")) return;
    clearBanner("account-banner");
    var loginInput = byId("new-account-login");
    var passwordInput = byId("new-account-password");
    var submit = byId("account-create-submit");
    var payload = {
      login: loginInput.value,
      password: passwordInput.value,
      role: byId("new-account-role").value
    };
    if (payload.role === "admin" && accountRole !== "owner") {
      showBanner("account-banner", "只有 Owner 可以创建管理员。");
      return;
    }
    submit.disabled = true;
    submit.textContent = "正在创建…";
    try {
      var createRequest = request("/v1/admin/accounts", { method: "POST", json: payload, write: true, authenticated: true });
      payload.password = "";
      passwordInput.value = "";
      await createRequest;
      loginInput.value = "";
      byId("new-account-role").value = "user";
      await loadAccounts();
      showBanner("account-banner", "账户已创建。");
      byId("account-banner").className = "banner account-success";
    } catch (err) {
      payload.password = "";
      passwordInput.value = "";
      showBanner("account-banner", err.message || "创建账户失败。");
    } finally {
      passwordInput.value = "";
      submit.disabled = false;
      while (submit.firstChild) submit.removeChild(submit.firstChild);
      submit.appendChild(document.createTextNode("创建账户 "));
      submit.appendChild(make("span", null, "＋"));
    }
  }

  async function logout() {
    if (!loggedIn) return;
    var button = byId("account-logout");
    button.disabled = true;
    try {
      await request("/v1/account/web/logout", { method: "POST", write: true, authenticated: true });
      clearAccountData();
      window.location.replace("/");
    } catch (err) {
      button.disabled = false;
      showBanner("account-banner", err.message || "退出失败，请刷新页面后重试。");
    }
  }

  function resetBinding() {
    bindingDraft = null;
    window.clearTimeout(bindingTimer);
    byId("binding-code").value = "";
    ["binding-account", "binding-review-label", "binding-review-key", "binding-fingerprint", "binding-message"].forEach(function (id) { byId(id).textContent = ""; });
    byId("binding-expiry").textContent = "";
    byId("binding-expiry").removeAttribute("datetime");
    byId("binding-review").hidden = true;
    byId("binding-result").hidden = true;
    byId("binding-form").hidden = false;
  }

  async function reviewBinding(event) {
    event.preventDefault();
    if (!loggedIn) return;
    resetBinding();
    var key = byId("binding-key").value.trim();
    var label = byId("binding-label").value.trim();
    var bytes;
    try {
      if (!/^[A-Za-z0-9+/]{43}=?$/.test(key)) throw new Error();
      bytes = atob(key);
      if (bytes.length !== 32) throw new Error();
    } catch (err) {
      byId("binding-message").textContent = "请输入从 Sunshine 复制的完整 Ed25519 公钥。";
      return;
    }
    if (!label) {
      byId("binding-message").textContent = "请输入主机名称。";
      return;
    }
    var draft = { public_key: btoa(bytes), label: label };
    bindingDraft = draft;
    byId("binding-account").textContent = byId("account-login").textContent;
    byId("binding-review-label").textContent = label;
    byId("binding-review-key").textContent = draft.public_key;
    byId("binding-fingerprint").textContent = "无法计算时，请核对上方完整公钥。";
    byId("binding-form").hidden = true;
    byId("binding-review").hidden = false;
    byId("binding-review-title").focus();
    try {
      if (!window.crypto || !window.crypto.subtle) return;
      var hash = await window.crypto.subtle.digest("SHA-256", Uint8Array.from(bytes, function (char) { return char.charCodeAt(0); }));
      if (bindingDraft === draft) byId("binding-fingerprint").textContent = Array.from(new Uint8Array(hash), function (byte) { return byte.toString(16).padStart(2, "0"); }).join("").toUpperCase().match(/.{8}/g).join(" ");
    } catch (_) { /* The complete key remains visible for comparison. */ }
  }

  async function confirmBinding() {
    if (!loggedIn || !bindingDraft) return;
    var draft = bindingDraft;
    var button = byId("binding-confirm");
    if (button.disabled) return;
    button.disabled = byId("binding-back").disabled = true;
    byId("binding-message").textContent = "正在生成代码…";
    try {
      var data = await request("/v1/account/web/host-bindings", { method: "POST", json: draft, write: true, authenticated: true });
      if (!loggedIn || bindingDraft !== draft) return;
      var expiry = new Date(typeof data.expires_at === "number" ? data.expires_at * 1000 : data.expires_at);
      if (typeof data.code !== "string" || !data.code || !(expiry.getTime() > Date.now())) throw new Error();
      resetBinding();
      byId("binding-form").reset();
      byId("binding-code").value = data.code;
      byId("binding-expiry").dateTime = expiry.toISOString();
      byId("binding-expiry").textContent = expiry.toLocaleString();
      byId("binding-result").hidden = false;
      byId("binding-code").focus();
      bindingTimer = window.setTimeout(function () {
        resetBinding();
        byId("binding-message").textContent = "绑定代码已过期，请重新生成。";
      }, expiry.getTime() - Date.now());
    } catch (_) {
      if (loggedIn) byId("binding-message").textContent = "未能生成绑定代码，请稍后重试。";
    } finally {
      button.disabled = byId("binding-back").disabled = false;
    }
  }

  async function copyBinding() {
    var field = byId("binding-code");
    if (!field.value) return;
    field.focus();
    field.select();
    try {
      await navigator.clipboard.writeText(field.value);
      if (field.value) byId("binding-message").textContent = "代码已复制。";
    } catch (_) {
      if (field.value) byId("binding-message").textContent = "代码已选中，请用键盘或设备菜单复制。";
    }
  }

  async function bootConsent() {
    var code = authorizationCode();
    var status = byId("consent-status");
    if (!code) {
      status.textContent = "此链接缺少有效的授权代码。请从应用重新打开授权页面。";
      return;
    }
    var path = "/v1/account/web/device-grants/" + encodeURIComponent(code);
    var approve = byId("consent-approve");
    var deny = byId("consent-deny");
    var match = byId("consent-match");
    function finish(message) {
      status.textContent = message;
      hide("consent-review", true);
      match.checked = false;
      status.tabIndex = -1;
      status.focus();
    }
    try {
      var session = await request("/v1/account/web/session", { authenticated: true });
      csrfToken = session.csrf_token;
      var grant = await request(path, { authenticated: true });
      if (grant.status !== "pending") {
        finish(grant.status === "denied" ? CODE_MESSAGES.grant_denied : CODE_MESSAGES.grant_already_decided);
        return;
      }
      if (!Object.hasOwn(DEVICE_NAMES, grant.role)) throw new Error("无法识别设备类型，请回到应用重新发起登录。");
      put("consent-account", session.login);
      put("consent-role", deviceType(grant.role));
      put("consent-device", grant.label || "未命名设备");
      put("consent-code", code);
      hide("consent-review", false);
      status.textContent = "请核对以下登录请求。";
    } catch (err) {
      finish(err.message || "无法读取授权请求，请稍后重试。");
      return;
    }
    match.addEventListener("change", function () { approve.disabled = !match.checked; });
    async function decide(decision) {
      if (deny.disabled || (decision === "approve" && !match.checked)) return;
      approve.disabled = deny.disabled = match.disabled = true;
      try {
        await request(path, { method: "POST", json: { decision: decision }, write: true, authenticated: true });
        window.history.replaceState(null, "", "/authorize");
        finish(decision === "approve" ? "已允许登录。请返回应用完成登录。" : "已拒绝登录。你可以关闭此页面。");
      } catch (err) {
        status.textContent = err.message || "无法提交授权决定，请重试。";
      } finally {
        deny.disabled = match.disabled = false;
        approve.disabled = !match.checked;
      }
    }
    approve.addEventListener("click", function () { decide("approve"); });
    deny.addEventListener("click", function () { decide("deny"); });
  }

  function clearHostCode() {
    byId("host-code-input").value = "";
    put("host-code-output", "");
    hide("host-code-result", true);
  }

  async function loadHostCodes() {
    var data = await request("/v1/admin/hosts", { authenticated: true });
    var target = byId("host-code-target");
    target.replaceChildren();
    var placeholder = make("option", null, "请选择主机");
    placeholder.value = "";
    target.appendChild(placeholder);
    data.hosts.forEach(function (host) {
      var option = make("option", null, host.display_name + " · " + host.owner_login + " · " + host.id);
      option.value = host.id;
      target.appendChild(option);
    });
    hide("host-code-empty", data.hosts.length !== 0);
    hide("host-code-form", data.hosts.length === 0);
  }

  async function rotateHostCode(event) {
    event.preventDefault();
    var form = event.currentTarget;
    var button = form.querySelector("button[type=submit]");
    var target = byId("host-code-target");
    var input = byId("host-code-input");
    if (!loggedIn || button.disabled || !target.value) return;
    if (!window.confirm("确认更换所选主机的配对码？旧配对码将立即失效。")) return;
    var payload = input.value ? { device_code: input.value } : {};
    clearHostCode();
    clearBanner("account-banner");
    button.disabled = target.disabled = input.disabled = true;
    try {
      var result = await request("/v1/admin/hosts/" + encodeURIComponent(target.value) + "/code:rotate",
        { method: "POST", json: payload, write: true, authenticated: true });
      if (loggedIn) {
        put("host-code-output", result.device_code);
        hide("host-code-result", false);
      }
    } catch (err) {
      showBanner("account-banner", err.message);
    } finally {
      button.disabled = target.disabled = input.disabled = false;
    }
  }

  function boot() {
    if (byId("host-code-form")) {
      byId("host-code-form").addEventListener("submit", rotateHostCode);
      byId("host-code-target").addEventListener("change", clearHostCode);
      window.addEventListener("pagehide", clearHostCode);
    }
    var loginForm = byId("account-login-form");
    if (loginForm) {
      if (location.pathname === "/authorize") {
        put("account-login-title", "登录后授权设备");
        put("account-login-intro-copy", "浏览器登录不会直接授权。登录后，你需要核对应用显示的代码并确认。");
      }
      if (window.location.protocol === "http:") {
        byId("http-origin").textContent = window.location.origin;
        byId("http-notice").hidden = false;
      }
      loginForm.addEventListener("submit", submitLogin);
      loginForm.querySelector("button[type=submit]").disabled = false;
      byId("account-login-name").focus();
    }
    var logoutButton = byId("account-logout");
    if (logoutButton) {
      if (byId("host-binding")) {
        byId("binding-form").addEventListener("submit", reviewBinding);
        byId("binding-confirm").addEventListener("click", confirmBinding);
        byId("binding-copy").addEventListener("click", copyBinding);
        byId("binding-back").addEventListener("click", function () { resetBinding(); byId("binding-key").focus(); });
        window.onpagehide = resetBinding;
      }
      logoutButton.addEventListener("click", logout);
      if (byId("account-create-form")) byId("account-create-form").addEventListener("submit", createAccount);
      bootAccount();
    }
    if (byId("consent-status")) bootConsent();
    if (byId("revoke-dialog")) {
      var filters = document.querySelector(".device-filters");
      filters.addEventListener("change", renderInstallations);
      byId("device-reset-filter").addEventListener("click", function () {
        var all = filters.querySelector('[value="all"]');
        all.checked = true;
        renderInstallations();
        all.focus();
      });
      byId("revoke-confirm").addEventListener("click", revokeDevice);
      byId("revoke-dialog").addEventListener("cancel", function (event) {
        if (byId("revoke-confirm").disabled) event.preventDefault();
      });
      byId("revoke-dialog").addEventListener("close", function () { selectedDevice = null; });
    }
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", boot);
  else boot();
})();
