/* Kanade admin login page.  No tokens are persisted anywhere: a successful
 * login only sets the server-side-revocable __Host- HttpOnly cookie, then
 * navigates to the console which obtains the CSRF token into memory. */
(function () {
  "use strict";

  var CODE_MESSAGES = {
    invalid_credentials: "账号或密码不正确。",
    admin_required: "该账号没有管理权限。",
    too_many_attempts: "尝试次数过多，请稍后再试。",
    user_disabled: "账号已被停用。",
    insecure_origin: "请通过 Kanade 的 HTTPS 入口登录。",
    origin_mismatch: "请求来源校验失败，请从 Kanade 首页进入。"
  };

  function byId(id) {
    return document.getElementById(id);
  }

  function showBanner(message) {
    var banner = byId("login-banner");
    banner.textContent = message;
    banner.hidden = false;
  }

  async function submitLogin(event) {
    event.preventDefault();

    var banner = byId("login-banner");
    banner.hidden = true;
    banner.textContent = "";

    var submitBtn = event.target.querySelector("button[type=submit]");
    submitBtn.disabled = true;
    submitBtn.textContent = "登录中…";

    var payload = {
      login: byId("login-name").value,
      password: byId("login-pass").value
    };

    try {
      var resp = await fetch("/v1/admin/web/login", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json"
        },
        body: JSON.stringify(payload),
        credentials: "same-origin"
      });
      if (resp.status === 204) {
        window.location.assign("/admin/ice");
        return;
      }
      var data = null;
      try {
        data = await resp.json();
      } catch (ignore) {
        data = null;
      }
      var message = "登录失败，请稍后重试。";
      var detail = data && data.detail;
      if (detail && typeof detail === "object") {
        if (detail.code && CODE_MESSAGES[detail.code]) {
          message = CODE_MESSAGES[detail.code];
        } else if (detail.message) {
          message = detail.message;
        }
      }
      showBanner(message);
      byId("login-pass").value = "";
      byId("login-pass").focus();
    } catch (err) {
      showBanner("网络错误，请稍后重试。");
    } finally {
      submitBtn.disabled = false;
      submitBtn.textContent = "登录";
    }
  }

  function boot() {
    byId("login-form").addEventListener("submit", submitLogin);
    byId("login-name").focus();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", boot);
  } else {
    boot();
  }
})();
