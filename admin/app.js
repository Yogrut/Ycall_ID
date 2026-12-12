"use strict";
import {
  newPasswordRule,
  requireNewPassword,
  passwordStrengthHint,
} from "./password-policy.mjs";
const $ = (selector) => document.querySelector(selector);
document
  .querySelectorAll('input[autocomplete="new-password"]')
  .forEach((input) => {
    if (input.name === "confirm") return;
    const hint = document.createElement("small");
    hint.className = "muted";
    const update = () => {
      hint.hidden = !input.required && !input.value;
      hint.textContent = `${newPasswordRule}。${passwordStrengthHint(input.value)}`;
    };
    input.addEventListener("input", update);
    input.form.addEventListener("reset", () => {
      hint.hidden = !input.required;
      hint.textContent = `${newPasswordRule}。${passwordStrengthHint("")}`;
    });
    input.parentElement.append(hint);
    update();
  });
function totpAction() {
  const setup = !$("#totp-setup").hidden;
  $("#totp-start").hidden = !!session?.totp_enabled || setup;
  $("#totp-disable").hidden = !session?.totp_enabled;
  $("#totp-submit").setAttribute(
    "form",
    session?.totp_enabled
      ? "totp-disable"
      : setup
        ? "totp-confirm"
        : "totp-start",
  );
  $("#totp-submit").textContent = session?.totp_enabled
    ? "确认关闭"
    : setup
      ? "确认启用"
      : "开始绑定";
}
document.querySelectorAll("[data-setting]").forEach((button) =>
  button.addEventListener("click", () => {
    if (busy) return;
    clearSecrets();
    notice("");
    if (button.dataset.setting === "username")
      $("#username-form").elements.username.value = session.user.username;
    const drawer = $("#" + button.dataset.setting + "-drawer");
    drawer.showModal();
    Array.from(drawer.querySelectorAll("input:not([readonly])"))
      .find((field) => field.getClientRects().length)
      ?.focus();
  }),
);
let session = null,
  busy = false,
  epoch = 0,
  users = [],
  next = null,
  target = null,
  protectionKey = null,
  query = "";
function notice(message, error = false) {
  $("#notice").textContent = message;
  $("#notice").hidden = !message;
  $("#notice").dataset.error = String(error);
  document.querySelectorAll("[data-drawer-notice]").forEach((element) => {
    element.textContent = message;
    element.hidden = !message;
  });
}
function resetLoginStep() {
  $("#login-code-field").hidden = true;
  const code = $("#login-form").elements.code;
  code.value = "";
  code.required = false;
  code.disabled = true;
}
function clearSecrets() {
  resetLoginStep();
  document
    .querySelectorAll('input[type="password"],input[name="code"]')
    .forEach((field) => {
      field.value = "";
      field.dispatchEvent(new Event("input"));
    });
  $("#totp-secret").textContent = "";
  $("#totp-qr").removeAttribute("src");
  $("#totp-setup").hidden = true;
  if (session) totpAction();
}
function loggedOut() {
  session = null;
  epoch++;
  clearSecrets();
  document.querySelectorAll("dialog[open]").forEach((dialog) => dialog.close());
  $("#workspace").hidden = true;
  $("#session-actions").hidden = true;
  $("#login-page").hidden = false;
  users = [];
  next = null;
  target = null;
  query = "";
  $("#search-form").reset();
  $("#users").replaceChildren();
  $("#admin-username").textContent = "";
}
function signedIn(value) {
  session = value;
  $("#login-page").hidden = true;
  $("#workspace").hidden = false;
  $("#session-actions").hidden = false;
  $("#admin-username").textContent = value.user.username;
  renderProtection();
  renderRegistration();
  $("#totp-state").textContent = value.totp_enabled ? "已启用" : "未启用";
  $("#totp-start").hidden = value.totp_enabled;
  $("#totp-disable").hidden = !value.totp_enabled;
  clearSecrets();
  document.querySelectorAll("dialog[open]").forEach((dialog) => dialog.close());
}
function renderRegistration() {
  $("#registration-state").textContent = session.registration
    ? "已开启"
    : "已关闭";
  $("#registration-toggle").textContent = session.registration
    ? "关闭注册"
    : "开启注册";
}
function renderProtection() {
  $("#protection-failures").textContent =
    `${session.login_protection.failures} 次`;
  $("#protection-minutes").textContent = session.login_protection.minutes
    ? `${session.login_protection.minutes} 分钟`
    : "手动解锁";
}
async function api(path, method = "GET", body) {
  const current = epoch;
  let response;
  try {
    response = await fetch("/admin/api" + path, {
      method,
      credentials: "same-origin",
      signal: AbortSignal.timeout(20000),
      headers: {
        ...(body === undefined ? {} : { "Content-Type": "application/json" }),
        ...(session ? { "X-CSRF-Token": session.csrf } : {}),
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw Error(
      method === "GET"
        ? "账号服务暂时不可用，请手动重试"
        : "操作结果未确认，请刷新核对，勿重复提交",
    );
  }
  if (current !== epoch) throw Error("管理界面已更新");
  const value =
    response.status === 204 ? null : await response.json().catch(() => null);
  if (response.status === 401 && path !== "/login") loggedOut();
  if (!response.ok)
    throw Object.assign(
      Error(value?.error || `请求未完成（HTTP ${response.status}）`),
      {
        status: response.status,
      },
    );
  if (response.status !== 204 && value === null)
    throw Error(
      method === "GET"
        ? "账号服务响应无效"
        : "操作结果未确认，请刷新核对，勿重复提交",
    );
  return value;
}
async function run(action) {
  if (busy) return;
  busy = true;
  document
    .querySelectorAll("button")
    .forEach((button) => (button.disabled = true));
  notice("");
  try {
    await action();
  } catch (error) {
    notice(error.message || "操作失败", true);
  } finally {
    busy = false;
    document
      .querySelectorAll("button")
      .forEach((button) => (button.disabled = false));
  }
}
function tab(name) {
  document
    .querySelectorAll("[data-tab]")
    .forEach((button) =>
      button.setAttribute("aria-pressed", String(button.dataset.tab === name)),
    );
  for (const page of ["users", "security", "protection"])
    $("#" + page + "-page").hidden = name !== page;
  clearSecrets();
}
function renderUsers() {
  const rows = users.map((user) => {
    const row = document.createElement("tr");
    const name = document.createElement("td");
    name.textContent = user.username;
    const state = document.createElement("td"),
      badge = document.createElement("span");
    badge.className = "status";
    badge.dataset.state = user.banned
      ? "disabled"
      : user.locked
        ? "locked"
        : "enabled";
    badge.textContent = user.banned
      ? "已停用"
      : user.locked
        ? "已锁定"
        : "已启用";
    state.append(badge);
    row.append(name, state);
    const action = document.createElement("td");

    const button = document.createElement("button");
    button.type = "button";
    button.className = "link";
    button.textContent = "编辑";
    button.addEventListener("click", () => {
      target = user;
      clearSecrets();
      notice("");
      $("#edit-form").reset();
      $("#edit-form").elements.username.value = user.username;
      $("#edit-form").elements.enabled.checked = !user.banned;
      $("#edit-dialog").showModal();
      $("#edit-form").elements.username.focus();
    });
    const remove = document.createElement("button");
    remove.type = "button";
    remove.className = "link danger-text";
    remove.textContent = "删除";
    remove.addEventListener("click", () => {
      target = user;
      notice("");
      $("#delete-name").textContent = user.username;
      $("#delete-dialog").showModal();
    });
    const actions = document.createElement("div");
    actions.className = "row-actions";
    actions.append(button, remove);
    action.append(actions);
    row.append(action);
    return row;
  });
  $("#users").replaceChildren(...rows);
  $("#empty").hidden = users.length !== 0;
  $("#more").hidden = !next;
}
async function load(append = false) {
  const q = append ? query : $("#search-form").elements.q.value.trim();
  const page = await api(
    `/users?q=${encodeURIComponent(q)}&after=${encodeURIComponent(append ? next || "" : "")}`,
  );
  query = q;
  users = append ? [...users, ...page.users] : page.users;
  next = page.next;
  renderUsers();
}
for (const name of ["username", "password"]) {
  $("#login-form").elements[name].addEventListener("input", resetLoginStep);
}
$("#login-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const body = {
    username: form.elements.username.value,
    password: form.elements.password.value,
    ...(form.elements.code.disabled ? {} : { code: form.elements.code.value }),
  };
  void run(async () => {
    try {
      signedIn(await api("/login", "POST", body));
      tab("users");
      await load();
    } catch (error) {
      if (error.status !== 409) throw error;
      // The existing endpoint verifies the password before requesting the second factor.
      $("#login-code-field").hidden = false;
      form.elements.code.disabled = false;
      form.elements.code.required = true;
      form.elements.code.focus();
    } finally {
      form.elements.code.value = "";
      if ($("#login-code-field").hidden) form.elements.password.value = "";
    }
  });
});
$("#logout").addEventListener(
  "click",
  () =>
    void run(async () => {
      await api("/logout", "POST", {});
      loggedOut();
    }),
);
$("#search-form").addEventListener("submit", (event) => {
  event.preventDefault();
  void run(() => load());
});
$("#refresh").addEventListener("click", () => void run(() => load()));
$("#registration-toggle").addEventListener(
  "click",
  () =>
    void run(async () => {
      const value = await api("/registration", "POST", {
        enabled: !session.registration,
      });
      session.registration = value.registration;
      renderRegistration();
      notice(session.registration ? "注册已开启" : "注册已关闭");
    }),
);
$("#more").addEventListener("click", () => void run(() => load(true)));
document
  .querySelectorAll("[data-tab]")
  .forEach((button) =>
    button.addEventListener("click", () => tab(button.dataset.tab)),
  );
$("#new-user").addEventListener("click", () => {
  clearSecrets();
  notice("");
  $("#create-form").reset();
  $("#create-dialog").showModal();
  $("#create-form").elements.username.focus();
});
document.querySelectorAll("[data-close]").forEach((button) =>
  button.addEventListener("click", () => {
    if (!busy) {
      $("#" + button.dataset.close).close();
      clearSecrets();
    }
  }),
);
document.querySelectorAll("dialog").forEach((dialog) =>
  dialog.addEventListener("cancel", (event) => {
    if (busy) event.preventDefault();
    else clearSecrets();
  }),
);
$("#create-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  void run(async () => {
    try {
      requireNewPassword(form.elements.password.value);
      if (form.elements.password.value !== form.elements.confirm.value)
        throw Error("两次密码不一致");
      await api("/users", "POST", {
        username: form.elements.username.value,
        password: form.elements.password.value,
      });
      $("#create-dialog").close();
      await load();
      notice("用户已创建");
    } finally {
      clearSecrets();
    }
  });
});
$("#edit-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  void run(async () => {
    try {
      if (!target) throw Error("请重新选择用户");
      const password = form.elements.password.value;
      if (password) requireNewPassword(password);
      await api("/users/" + encodeURIComponent(target.id), "POST", {
        username: form.elements.username.value,
        password: password || null,
        enabled: form.elements.enabled.checked,
      });
      $("#edit-dialog").close();
      target = null;
      await load();
      notice("已保存");
    } finally {
      clearSecrets();
    }
  });
});
$("#delete-form").addEventListener("submit", (event) => {
  event.preventDefault();
  void run(async () => {
    if (!target) throw Error("请重新选择用户");
    await api("/users/" + encodeURIComponent(target.id), "DELETE");
    $("#delete-dialog").close();
    target = null;
    await load();
    notice("已删除");
  });
});
$("#username-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  void run(async () => {
    try {
      await api("/account", "POST", {
        username: form.elements.username.value,
      });
      loggedOut();
      notice("用户名已修改，请重新登录");
    } finally {
      clearSecrets();
    }
  });
});
document.querySelectorAll("[data-protection]").forEach((button) =>
  button.addEventListener(
    "click",
    () =>
      void run(async () => {
        const latest = await api("/session");
        session.login_protection = latest.login_protection;
        renderProtection();
        protectionKey = button.dataset.protection;
        const minutes = protectionKey === "minutes",
          label = minutes ? "管理员封禁时间（分钟）" : "管理员错误次数";
        $("#protection-title").textContent = label;
        $("#protection-label").textContent = label;
        const input = $("#protection-input");
        input.min = minutes ? "0" : "1";
        input.max = minutes ? "10080" : "100";
        input.value = String(session.login_protection[protectionKey]);
        $("#protection-hint").hidden = !minutes;
        $("#protection-drawer").showModal();
        input.focus();
      }),
  ),
);
$("#protection-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const value = Number($("#protection-input").value);
  void run(async () => {
    if (
      !["failures", "minutes"].includes(protectionKey) ||
      !Number.isInteger(value)
    )
      throw Error("请输入有效数值");
    const latest = await api("/session");
    session.login_protection = await api("/login-protection", "POST", {
      ...latest.login_protection,
      [protectionKey]: value,
    });
    renderProtection();
    $("#protection-drawer").close();
    notice("已保存");
  });
});
$("#password-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  void run(async () => {
    try {
      requireNewPassword(form.elements.new_password.value);
      await api("/account", "POST", {
        password: form.elements.new_password.value,
      });
      loggedOut();
      notice("密码已更改，请重新登录");
    } finally {
      clearSecrets();
    }
  });
});
$("#totp-start").addEventListener("submit", (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  void run(async () => {
    try {
      const setup = await api("/account/totp/start", "POST", {
        password: form.elements.password.value,
      });
      if (!/^data:image\/svg\+xml;base64,/.test(setup.qr))
        throw Error("验证器二维码无效");
      $("#totp-qr").src = setup.qr;
      $("#totp-secret").textContent = setup.secret;
      $("#totp-setup").hidden = false;
      $("#totp-start").hidden = true;
      totpAction();
      $("#totp-confirm").elements.code.focus();
    } finally {
      form.elements.password.value = "";
    }
  });
});
$("#totp-confirm").addEventListener("submit", (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  void run(async () => {
    try {
      signedIn(
        await api("/account/totp/confirm", "POST", {
          code: form.elements.code.value,
        }),
      );
      notice("两步验证已开启，其他会话已撤销");
    } finally {
      form.elements.code.value = "";
    }
  });
});
$("#totp-disable").addEventListener("submit", (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  void run(async () => {
    try {
      signedIn(
        await api("/account/totp/disable", "POST", {
          password: form.elements.password.value,
          code: form.elements.code.value,
        }),
      );
      notice("两步验证已关闭，其他会话已撤销");
    } finally {
      clearSecrets();
    }
  });
});
void run(async () => {
  try {
    signedIn(await api("/session"));
    await load();
  } catch (error) {
    loggedOut();
    if (!error.message.includes("失效") && !error.message.includes("请登录"))
      throw error;
  }
});
