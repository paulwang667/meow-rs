  (function () {
    var timer, output = $("collab-code"), issue = $("issue-collab");
    resetDirectory = function () { clearTimeout(timer); output.textContent = ""; };
    issue.onclick = async function () {
      var current = state.session;
      resetDirectory();
      issue.disabled = true;
      try {
        var response = await accountApi(accountPath("collab-directory"), {method:"POST",body:{action:"ticket"}});
        if (state.session !== current) return;
        output.textContent = response.ticket;
        timer = setTimeout(resetDirectory, 120000);
      } catch (_) {
        if (state.session === current) output.textContent = "无法生成，请确认已登录并接受当前协议。";
      } finally { issue.disabled = false; }
    };
  })();
