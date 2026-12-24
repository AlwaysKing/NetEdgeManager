package authgate

var verificationPageHTML = []byte(`<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>访问认证</title>
  <style>
    *{box-sizing:border-box}
    [hidden]{display:none!important}
    html,body{max-width:100%;overflow-x:hidden}
    body{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px;color:#172033;background:radial-gradient(circle at 20% 20%,rgba(59,130,246,.16),transparent 34%),linear-gradient(145deg,#0f172a 0%,#172033 58%,#111827 100%);font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;-webkit-font-smoothing:antialiased}
    main{display:flex;flex-direction:column;width:min(380px,100%);min-width:0;padding:40px 32px 28px;border:1px solid rgba(226,232,240,.85);border-radius:18px;background:#fff;box-shadow:0 28px 80px rgba(2,6,23,.34)}
    main.tall{min-height:360px}
    h1{margin:0;font-size:28px;font-weight:700;line-height:1.2;text-align:center;letter-spacing:-.03em;color:#2563eb;background:linear-gradient(135deg,#2563eb,#60a5fa);-webkit-background-clip:text;-webkit-text-fill-color:transparent;background-clip:text}
    .login-subtitle{margin:6px 0 0;color:#64748b;font-size:14px;text-align:center}
    .login-error{margin:0;padding:10px 14px;border:1px solid #fecdd3;border-radius:10px;color:#be123c;background:#fff1f2;font-size:13px;line-height:1.5}
    .login-error.ok{color:#047857;border-color:#a7f3d0;background:#ecfdf5}
    .login-content{display:flex;flex:1;flex-direction:column;gap:16px;min-width:0;padding-top:30px}
    main.tall .login-content{justify-content:center;padding-top:18px}
    form{display:grid;gap:12px;min-width:0}
    input{width:100%;min-width:0;height:42px;padding:0 14px;border:1px solid transparent;border-radius:10px;outline:none;color:#172033;background:#eff3f8;font:inherit;font-size:14px;transition:border-color .16s ease,box-shadow .16s ease}
    input::placeholder{color:#94a3b8}
    input:focus{border-color:#60a5fa;box-shadow:0 0 0 3px rgba(96,165,250,.15)}
    button{display:inline-flex;align-items:center;justify-content:center;height:42px;padding:0 18px;border:1px solid transparent;border-radius:10px;cursor:pointer;font:inherit;font-size:14px;font-weight:500;transition:background-color .16s ease,border-color .16s ease,color .16s ease,transform .12s ease,box-shadow .16s ease}
    button:disabled{cursor:wait;opacity:.55}
    .btn-primary{width:100%;margin-top:8px;color:#fff;background:linear-gradient(135deg,#2563eb,#3b82f6);box-shadow:0 5px 14px rgba(37,99,235,.25)}
    .btn-primary:hover:not(:disabled){background:linear-gradient(135deg,#1d4ed8,#2563eb);box-shadow:0 7px 18px rgba(37,99,235,.3);transform:translateY(-1px)}
    .btn-soft{width:auto;height:42px;padding:0 13px;color:#475569;border-color:transparent;background:#eff3f8;font-size:13px;white-space:nowrap}
    .btn-soft:hover:not(:disabled){color:#172033;background:#e2e8f0}
    .otp-row{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:8px;align-items:center}
    .login-tabs{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));margin:0;border-bottom:1px solid #e2e8f0}
    .tab{height:42px;padding:0 10px;border:0;border-bottom:2px solid transparent;border-radius:0;color:#64748b;background:transparent;font-size:14px}
    .tab:hover:not(:disabled){color:#2563eb}
    .tab.active{color:#2563eb;border-bottom-color:#2563eb;font-weight:600}
    .tab:first-child{border-right:1px solid #eef2f7}
    .success-state{display:grid;flex:1;gap:10px;place-content:center;padding:10px 0 28px;text-align:center}
    .success-mark{display:grid;width:56px;height:56px;margin:0 auto;place-items:center;border:2px solid rgba(52,211,153,.3);border-radius:50%;color:#047857;background:rgba(52,211,153,.1);font-size:26px;font-weight:700}
    .success-state h2{margin:0;color:#047857;font-size:18px}
    .success-state p{margin:0;color:#64748b;font-size:13px}
    .card-footer{margin-top:auto;padding-top:16px}
    .btn-back{width:100%;height:38px;color:#64748b;border:1px solid #dbe3ee;background:transparent;font-size:13px}
    .btn-back:hover{border-color:#cbd5e1;color:#172033;background:#f8fafc}
    @media (max-width:480px){body{padding:16px}main{width:100%;padding:34px 24px 24px}}
  </style>
</head>
<body>
  <main>
    <h1>访问认证</h1>
    <p id="login-subtitle" class="login-subtitle" hidden></p>
    <p id="message" class="login-error" role="alert" hidden></p>
    <div class="login-content">
      <form id="username-form">
        <input id="username" type="text" maxlength="64" autocomplete="username" placeholder="请输入用户名" aria-label="用户名" autofocus required>
        <button id="username-submit" class="btn-primary" type="submit">下一步</button>
      </form>

      <div id="login-tabs" class="login-tabs" hidden>
        <button id="choose-password" class="tab" type="button">密码登录</button>
        <button id="choose-bark" class="tab" type="button">Bark 推送</button>
      </div>

      <form id="password-form" hidden>
        <input id="password" type="password" maxlength="256" autocomplete="current-password" placeholder="请输入密码" aria-label="密码" required>
        <button id="password-submit" class="btn-primary" type="submit">认证</button>
      </form>

      <form id="bark-form" hidden>
        <div class="otp-row">
          <input id="code" type="text" inputmode="numeric" maxlength="4" autocomplete="one-time-code" pattern="[0-9]{4}" placeholder="请输入 4 位验证码" aria-label="验证码" required>
          <button id="send-code" class="btn-soft" type="button">发送验证码</button>
        </div>
        <button id="bark-submit" class="btn-primary" type="submit">认证</button>
      </form>

      <div id="success-state" class="success-state" hidden>
        <div class="success-mark" aria-hidden="true">✓</div>
        <h2>验证通过</h2>
        <p>认证测试完成，可以关闭此页面。</p>
      </div>
    </div>
    <div id="card-footer" class="card-footer" hidden>
      <button id="back-button" class="btn-back" type="button">返回上一步</button>
    </div>
  </main>
  <script>
    const usernameForm = document.querySelector("#username-form");
    const usernameInput = document.querySelector("#username");
    const usernameSubmit = document.querySelector("#username-submit");
    const loginSubtitle = document.querySelector("#login-subtitle");
    const loginTabs = document.querySelector("#login-tabs");
    const choosePasswordButton = document.querySelector("#choose-password");
    const chooseBarkButton = document.querySelector("#choose-bark");
    const passwordForm = document.querySelector("#password-form");
    const passwordInput = document.querySelector("#password");
    const passwordSubmit = document.querySelector("#password-submit");
    const barkForm = document.querySelector("#bark-form");
    const codeInput = document.querySelector("#code");
    const sendCodeButton = document.querySelector("#send-code");
    const barkSubmit = document.querySelector("#bark-submit");
    const successState = document.querySelector("#success-state");
    const cardFooter = document.querySelector("#card-footer");
    const backButton = document.querySelector("#back-button");
    const message = document.querySelector("#message");
    const card = document.querySelector("main");
    let currentUsername = "";
    let availableMethods = [];
    let currentStep = "username";
    let cooldownTimer = null;

    function setMessage(text, ok = true) {
      message.textContent = text;
      message.hidden = !text;
      message.classList.toggle("ok", ok && Boolean(text));
    }
    function placeMessage(step) {
      const target = step === "username"
        ? [usernameForm, usernameSubmit]
        : step === "password"
          ? [passwordForm, passwordSubmit]
          : step === "bark"
            ? [barkForm, barkSubmit]
            : null;
      if (target) {
        target[0].insertBefore(message, target[1]);
      }
    }
    function showStep(step) {
      currentStep = step;
      placeMessage(step);
      usernameForm.hidden = step !== "username";
      passwordForm.hidden = step !== "password";
      barkForm.hidden = step !== "bark";
      successState.hidden = step !== "success";
      loginTabs.hidden = step === "username" || step === "success" || availableMethods.length <= 1;
      choosePasswordButton.classList.toggle("active", step === "password");
      chooseBarkButton.classList.toggle("active", step === "bark");
      const showBack = step !== "username" && step !== "success";
      card.classList.toggle("tall", step !== "username");
      cardFooter.hidden = !showBack;
      if (showBack) {
        backButton.textContent = "返回用户名";
      }
      if (step === "username") {
        usernameInput.focus();
      } else if (step === "password") {
        passwordInput.focus();
      } else if (step === "bark") {
        codeInput.focus();
      }
    }
    function finishVerification(result) {
      if (result.test) {
        setMessage("");
        showStep("success");
        return;
      }
      window.location.replace(result.redirect_url);
    }
    async function post(payload) {
      const response = await fetch(window.location.pathname + window.location.search, {
        method: "POST",
        headers: {"Content-Type": "application/json"},
        body: JSON.stringify(payload)
      });
      const result = await response.json();
      if (!response.ok) {
        const error = new Error(result.error || "验证失败");
        error.status = response.status;
        error.result = result;
        throw error;
      }
      return result;
    }
    function resetToUsername() {
      currentUsername = "";
      availableMethods = [];
      loginSubtitle.textContent = "";
      loginSubtitle.hidden = true;
      passwordInput.value = "";
      codeInput.value = "";
      sendCodeButton.disabled = false;
      sendCodeButton.textContent = "发送验证码";
      if (cooldownTimer) {
        clearInterval(cooldownTimer);
        cooldownTimer = null;
      }
      setMessage("");
      showStep("username");
      usernameInput.select();
    }
    function startCooldown(seconds) {
      if (cooldownTimer) clearInterval(cooldownTimer);
      let remaining = Math.max(1, Number(seconds) || 30);
      sendCodeButton.disabled = true;
      sendCodeButton.textContent = remaining + "s";
      cooldownTimer = setInterval(() => {
        remaining -= 1;
        if (remaining <= 0) {
          clearInterval(cooldownTimer);
          cooldownTimer = null;
          sendCodeButton.disabled = false;
          sendCodeButton.textContent = "发送验证码";
          return;
        }
        sendCodeButton.textContent = remaining + "s";
      }, 1000);
    }
    function chooseMethod(method) {
      if (method === "password" && availableMethods.includes("password")) {
        setMessage("");
        showStep("password");
        return;
      }
      if (method === "bark" && availableMethods.includes("bark")) {
        setMessage("");
        showStep("bark");
        return;
      }
      setMessage("该用户未启用此认证方式", false);
    }
    function goBack() {
      resetToUsername();
    }

    usernameForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      const username = usernameInput.value.trim();
      if (!username) return;
      usernameSubmit.disabled = true;
      setMessage("");
      try {
        const result = await post({action: "lookup", username});
        currentUsername = result.username || username;
        availableMethods = Array.isArray(result.methods) ? result.methods : [];
        loginSubtitle.textContent = currentUsername;
        loginSubtitle.hidden = false;
        if (availableMethods.length === 0) {
          setMessage("该用户尚未配置认证方式", false);
        } else {
          chooseMethod(
            availableMethods.includes("password") ? "password" : availableMethods[0]
          );
        }
      } catch (error) {
        setMessage(error.message, false);
        usernameInput.select();
      } finally {
        usernameSubmit.disabled = false;
      }
    });

    passwordForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      if (!passwordInput.value) return;
      passwordSubmit.disabled = true;
      setMessage("");
      try {
        const result = await post({
          action: "password",
          username: currentUsername,
          password: passwordInput.value
        });
        finishVerification(result);
      } catch (error) {
        setMessage(error.message, false);
        passwordSubmit.disabled = false;
        passwordInput.select();
      }
    });

    sendCodeButton.addEventListener("click", async () => {
      sendCodeButton.disabled = true;
      setMessage("");
      try {
        const result = await post({action: "send_code", username: currentUsername});
        setMessage("验证码已发送到 Bark", true);
        startCooldown(result.resend_after || 30);
      } catch (error) {
        if (error.status === 429 && error.result && error.result.retry_after) {
          setMessage(error.message, false);
          startCooldown(error.result.retry_after);
        } else {
          setMessage(error.message, false);
          sendCodeButton.disabled = false;
        }
      }
    });

    barkForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      if (!/^\d{4}$/.test(codeInput.value)) {
        setMessage("请输入 4 位数字验证码", false);
        codeInput.focus();
        return;
      }
      barkSubmit.disabled = true;
      setMessage("");
      try {
        const result = await post({
          action: "verify_code",
          username: currentUsername,
          code: codeInput.value
        });
        finishVerification(result);
      } catch (error) {
        setMessage(error.message, false);
        barkSubmit.disabled = false;
        codeInput.select();
      }
    });

    choosePasswordButton.addEventListener("click", () => chooseMethod("password"));
    chooseBarkButton.addEventListener("click", () => chooseMethod("bark"));
    backButton.addEventListener("click", goBack);
    codeInput.addEventListener("input", () => {
      codeInput.value = codeInput.value.replace(/\D/g, "").slice(0, 4);
    });
    showStep("username");
  </script>
</body>
</html>`)
