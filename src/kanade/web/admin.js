/* Kanade ICE admin console.
 * The CSRF token lives only in this closure's memory -- it is never written
 * to localStorage/sessionStorage/cookies and never rendered into the page.
 * All dynamic data reaches the DOM via textContent / createElement only.
 *
 * Server contract (kanade.api.ice_admin / kanade.api.admin_web_auth):
 *   GET  /v1/admin/ice-services/default -> service object (direct, not wrapped)
 *   PATCH /v1/admin/ice-services/default -> service object
 *   GET  /v1/admin/ice-servers -> {"ice_servers": [...]}
 *   POST /v1/admin/ice-servers -> {"ice_server": {...}}   (X-CSRF-Token)
 *   PATCH/DELETE /v1/admin/ice-servers/{id}               (X-CSRF-Token)
 * Status vocabulary: disabled | stun_only | credential_missing | no_turn_node
 *                    | issue_failed | issued | ready
 */
(function () {
  "use strict";

  var csrfToken = null;
  var savedService = null;
  var editingNode = null;

  function byId(id) {
    return document.getElementById(id);
  }

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  // ---------------------------------------------------------------- banner

  function showBanner(message) {
    var banner = byId("banner");
    banner.textContent = message;
    banner.hidden = false;
    banner.scrollIntoView({ block: "nearest" });
  }

  function clearBanner() {
    var banner = byId("banner");
    banner.hidden = true;
    banner.textContent = "";
  }

  // ------------------------------------------------------------------- api

  /* Known refusal codes -> operator-facing Chinese.  Anything unmapped
   * falls back to the server's message field. */
  var CODE_MESSAGES = {
    credential_not_configured: "启用 Relay 前，请先在服务端密钥库部署该引用名与版本对应的 Cloudflare TURN key。",
    turn_not_configured: "启用 coturn 前，请配置并启用至少一个已部署共享密钥的 TURN 节点。",
    last_stun_node: "STUN 开启时不能移除或停用最后一个有效 STUN 节点；请先加替代节点，或在策略中关闭 STUN。",
    ice_service_not_found: "服务策略不存在。",
    ice_server_not_found: "节点不存在，可能已被删除，请刷新。",
    invalid_ice_server: "节点数据无效：URL 必须符合该行的类型（stun/stuns 或 turn/turns）。",
    secret_ref_invalid: "引用名格式无效：仅允许大写字母、数字和下划线（1–48 位）。",
    admin_required: "需要管理员角色。",
    web_session_invalid: "管理会话已失效，请重新登录。",
    authentication_required: "需要管理会话或管理员设备令牌。",
    csrf_token_invalid: "安全校验失败，请刷新页面后重试。",
    origin_mismatch: "请求来源校验失败。",
    insecure_origin: "服务器拒绝了当前连接，请核对访问地址。",
    too_many_attempts: "尝试次数过多，请稍后再试。",
    user_disabled: "账号已被停用。",
    invalid_credentials: "账号或密码不正确。"
  };

  function describeError(statusCode, body, fallback) {
    var detail = body && body.detail;
    if (detail && typeof detail === "object") {
      if (detail.code && CODE_MESSAGES[detail.code]) {
        return CODE_MESSAGES[detail.code];
      }
      if (detail.message) return detail.message;
    }
    if (typeof detail === "string" && detail) {
      return detail;
    }
    return fallback + "（HTTP " + statusCode + "）";
  }

  /* Minimal fetch wrapper: same-origin, JSON envelope, CSRF on writes.
   * A 401 anywhere means the web session is gone -> back to /. */
  async function api(path, options) {
    options = options || {};
    var method = options.method || "GET";
    var headers = { Accept: "application/json" };
    var body;

    if (options.json !== undefined) {
      headers["Content-Type"] = "application/json";
      body = JSON.stringify(options.json);
    }
    if (options.write) {
      headers["X-CSRF-Token"] = csrfToken || "";
    }

    var resp = await fetch(path, {
      method: method,
      headers: headers,
      body: body,
      mode: "same-origin", redirect: "error", credentials: "same-origin"
    });

    if (resp.status === 401) {
      window.location.replace("/");
      throw new Error("session expired");
    }

    if (resp.status === 204) {
      if (!resp.ok) {
        throw new Error("请求失败（HTTP " + resp.status + "）");
      }
      return null;
    }

    var data = null;
    try {
      data = await resp.json();
    } catch (ignore) {
      data = null;
    }
    if (!resp.ok) {
      throw new Error(describeError(resp.status, data, "请求失败"));
    }
    return data;
  }

  // ------------------------------------------------------------ formatting

  function fmtTime(epochSeconds) {
    if (!epochSeconds) return "—";
    var d = new Date(epochSeconds * 1000);
    if (isNaN(d.getTime())) return "—";
    return d.toLocaleString("zh-CN", { hour12: false });
  }

  var ISSUE_LABELS = {
    never_issued: "尚未签发",
    issued: "成功",
    issue_failed: "失败"
  };

  /* Control-plane status -> [badge class, Chinese label].  These describe
   * configuration state only; "issued" is NOT "public streaming works". */
  var STATUS_PRESENTATION = {
    disabled: ["badge-bad", "无可用节点（STUN 与 Relay 均已关闭）"],
    stun_only: ["badge-info", "Relay 已关闭（仅下发 STUN）"],
    credential_missing: ["badge-warn", "Relay 引用缺失或未部署"],
    no_turn_node: ["badge-warn", "无启用的 TURN 节点（coturn）"],
    issue_failed: ["badge-bad", "最近签发失败"],
    issued: ["badge-ok", "最近签发成功"],
    ready: ["badge-muted", "引用已配置、尚未签发"]
  };

  function setStatusBadge(badge, status) {
    var presentation = STATUS_PRESENTATION[status] || ["badge-muted", status || "未知"];
    badge.className = "badge " + presentation[0];
    badge.textContent = presentation[1];
  }

  // --------------------------------------------------------- service policy

  function renderService(svc) {
    savedService = svc;
    byId("svc-provider").value = svc.provider === "coturn" ? "coturn" : "cloudflare";
    byId("svc-stun").checked = !!svc.stun_enabled;
    byId("svc-relay").checked = !!svc.relay_enabled;
    byId("svc-ref").value = svc.credential_ref || "";
    byId("svc-keyver").value = svc.key_version || "";
    byId("svc-revision").textContent = "配置修订号：" + svc.revision;
    syncServiceFields();

    setStatusBadge(byId("svc-status"), svc.status);
    byId("svc-last-issue").textContent = ISSUE_LABELS[svc.last_issue_status] || svc.last_issue_status || "—";
    byId("svc-last-issue-at").textContent = fmtTime(svc.last_issue_at);

    var fallback = svc.stun && svc.stun.fallback_url;
    byId("svc-stun-fallback").textContent = fallback || "—";

    /* Relay switch and provider readiness are shown independently: the
     * switch is the admin's intent, provider_ready is the control-plane
     * fact, and both stay visible even while Relay is off. */
    var relay = svc.relay || {};
    var readyText = relay.provider_ready ? "是" : "否";
    byId("svc-relay-state").textContent = (relay.enabled ? "已开启" : "已关闭") +
      " · 提供者配置齐全：" + readyText;
  }

  async function loadService() {
    var svc = await api("/v1/admin/ice-services/default");
    if (!savedService || Object.keys(collectService()).length === 0) renderService(svc);
    byId("svc-save").disabled = false;
  }

  function changed(before, after) {
    return Object.fromEntries(Object.entries(after).filter(function (entry) {
      return JSON.stringify(entry[1]) !== JSON.stringify(before[entry[0]] ?? null);
    }));
  }

  function syncServiceFields() {
    var cloudflare = byId("svc-provider").value === "cloudflare";
    var details = byId("svc-cloudflare");
    details.hidden = !cloudflare;
    byId("svc-ref").disabled = byId("svc-keyver").disabled = !cloudflare;
    if (cloudflare && byId("svc-relay").checked && !byId("svc-ref").value) details.open = true;
  }

  function collectService() {
    var keyVersion = byId("svc-keyver").value.trim();
    var payload = {
      provider: byId("svc-provider").value,
      stun_enabled: byId("svc-stun").checked,
      relay_enabled: byId("svc-relay").checked
    };
    if (payload.provider === "cloudflare") {
      payload.credential_ref = byId("svc-ref").value.trim() || null;
      payload.key_version = keyVersion ? Number(keyVersion) : null;
    }
    return changed(savedService, payload);
  }

  // ----------------------------------------------------------------- nodes

  function renderNodes(servers) {
    var body = byId("nodes-body");
    var tableWrap = byId("nodes-table-wrap");
    var empty = byId("nodes-empty");

    while (body.firstChild) body.removeChild(body.firstChild);

    if (!servers.length) {
      tableWrap.hidden = true;
      empty.hidden = false;
      return;
    }
    empty.hidden = true;
    tableWrap.hidden = false;

    servers.forEach(function (server) {
      var tr = el("tr");
      tr.dataset.id = server.id;

      var kind = el("td");
      kind.appendChild(el("span", "pill pill-" + server.kind, server.kind.toUpperCase()));
      tr.appendChild(kind);

      tr.appendChild(el("td", "url-cell", (server.urls || []).join(", ")));
      tr.appendChild(el("td", null, server.region || "—"));
      tr.appendChild(el("td", "num", String(server.priority)));
      tr.appendChild(el("td", null, server.enabled ? "启用" : "停用"));

      var ref = server.secret_ref || "—";
      if (server.secret_ref && server.secret_configured === false) {
        ref = server.secret_ref + "（未配置）";
      }
      tr.appendChild(el("td", null, ref));

      var actions = el("td");
      var rowButtons = el("div", "row-actions");

      var editBtn = el("button", "btn btn-secondary btn-small", "编辑");
      editBtn.type = "button";
      editBtn.addEventListener("click", function () {
        startEditNode(server);
      });

      var delBtn = el("button", "btn btn-danger", "删除");
      delBtn.type = "button";
      delBtn.addEventListener("click", function () {
        removeNode(server);
      });

      rowButtons.appendChild(editBtn);
      rowButtons.appendChild(delBtn);
      actions.appendChild(rowButtons);
      tr.appendChild(actions);

      body.appendChild(tr);
    });
  }

  async function loadNodes() {
    var data = await api("/v1/admin/ice-servers");
    renderNodes(data.ice_servers || []);
  }

  function showNodeForm(title) {
    byId("node-form-legend").textContent = title;
    byId("node-form").hidden = false;
    syncNodeFields();
  }

  function hideNodeForm() {
    byId("node-form").hidden = true;
    byId("node-id").value = "";
  }

  function startNewNode() {
    editingNode = null;
    byId("node-kind").disabled = false;
    byId("node-form").reset();
    byId("node-id").value = "";
    byId("node-priority").value = "100";
    byId("node-enabled").checked = true;
    showNodeForm("新增节点");
    byId("node-kind").focus();
  }

  function startEditNode(server) {
    editingNode = server;
    byId("node-kind").disabled = true;
    byId("node-id").value = server.id;
    byId("node-kind").value = server.kind;
    byId("node-urls").value = (server.urls || []).join("\n");
    byId("node-region").value = server.region || "";
    byId("node-priority").value = String(server.priority);
    byId("node-enabled").checked = !!server.enabled;
    byId("node-realm").value = server.realm || "";
    byId("node-secretref").value = server.secret_ref || "";
    byId("node-keyver").value = server.key_version || "";
    showNodeForm("编辑节点");
    byId("node-urls").focus();
  }

  function syncNodeFields() {
    var turn = byId("node-kind").value === "turn";
    byId("node-turn-fields").hidden = !turn;
    ["node-realm", "node-secretref", "node-keyver"].forEach(function (id) { byId(id).disabled = !turn; });
    byId("node-urls").placeholder = turn ? "turn:turn.example.com:3478" : "stun:stun.example.com:3478";
  }

  function collectNode() {
    var urls = byId("node-urls").value
      .split("\n")
      .map(function (u) { return u.trim(); })
      .filter(function (u) { return u.length > 0; });
    var priority = parseInt(byId("node-priority").value, 10);
    var keyVersion = byId("node-keyver").value.trim();
    var payload = {
      kind: byId("node-kind").value,
      urls: urls,
      region: byId("node-region").value.trim() || null,
      priority: isNaN(priority) ? 100 : priority,
      enabled: byId("node-enabled").checked
    };
    if (payload.kind === "turn") {
      payload.realm = byId("node-realm").value.trim() || null;
      payload.secret_ref = byId("node-secretref").value.trim() || null;
      payload.key_version = keyVersion ? Number(keyVersion) : null;
    }
    return payload;
  }

  async function submitNode(event) {
    event.preventDefault();
    clearBanner();

    var id = byId("node-id").value;
    var payload = collectNode();
    if (!payload.urls.length) {
      showBanner("请至少填写一个 URL。");
      byId("node-urls").setAttribute("aria-invalid", "true");
      byId("node-urls").focus();
      return;
    }
    byId("node-urls").removeAttribute("aria-invalid");

    try {
      if (id) {
        var updates = changed(editingNode, payload);
        if (!Object.keys(updates).length) { hideNodeForm(); return; }
        await api("/v1/admin/ice-servers/" + encodeURIComponent(id), {
          method: "PATCH",
          json: updates,
          write: true
        });
      } else {
        await api("/v1/admin/ice-servers", {
          method: "POST",
          json: payload,
          write: true
        });
      }
      hideNodeForm();
      await Promise.all([loadNodes(), loadService()]);
    } catch (err) {
      showBanner(err.message || "保存节点失败。");
    }
  }

  async function removeNode(server) {
    clearBanner();
    var label = (server.kind || "").toUpperCase() + " " + (server.urls || []).join(", ");
    var ok = window.confirm("确定删除节点「" + label + "」吗？\n已发出的凭证仍会在自身有效期内到期，此操作只停止新签发。");
    if (!ok) return;
    try {
      await api("/v1/admin/ice-servers/" + encodeURIComponent(server.id), {
        method: "DELETE",
        write: true
      });
      await Promise.all([loadNodes(), loadService()]);
    } catch (err) {
      showBanner(err.message || "删除节点失败。");
    }
  }

  // ------------------------------------------------------------ save / out

  async function submitService(event) {
    event.preventDefault();
    clearBanner();
    var submitBtn = event.target.querySelector("button[type=submit]");
    if (!savedService || submitBtn.disabled) return;
    var updates = collectService();
    if (!Object.keys(updates).length) return;
    submitBtn.disabled = true;
    try {
      var svc = await api("/v1/admin/ice-services/default", {
        method: "PATCH",
        json: updates,
        write: true
      });
      renderService(svc);
    } catch (err) {
      showBanner(err.message || "保存策略失败。");
    } finally {
      submitBtn.disabled = false;
    }
  }

  async function logout() {
    try {
      await api("/v1/account/web/logout", { method: "POST", write: true });
    } catch (err) {
      showBanner("未确认退出。请刷新页面并重试。");
      return;
    }
    window.location.replace("/");
  }

  // ------------------------------------------------------------------ boot

  async function boot() {
    var session;
    try { session = await api("/v1/account/web/session"); }
    catch (err) { if (err.message !== "session expired") showBanner(err.message); return; }
    csrfToken = session.csrf_token;

    byId("who").textContent = session.login;

    byId("svc-form").addEventListener("submit", submitService);
    byId("svc-provider").addEventListener("change", syncServiceFields);
    byId("svc-relay").addEventListener("change", syncServiceFields);
    byId("node-kind").addEventListener("change", syncNodeFields);
    byId("node-form").addEventListener("submit", submitNode);
    byId("node-new").addEventListener("click", startNewNode);
    byId("node-cancel").addEventListener("click", hideNodeForm);
    byId("logout").addEventListener("click", logout);

    try {
      await Promise.all([loadService(), loadNodes()]);
      byId("node-new").disabled = false;
    } catch (err) {
      showBanner(err.message || "载入配置失败，请刷新重试。");
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", boot);
  } else {
    boot();
  }
})();
