// Made-up application code for the hybrid-app-audit example. The secret below is invented.
var config = { apiBase: "http://api.fieldnotes-demo.test/v1", clientSecret: "fn_demo_4f9a1c77d2e84b06a1c3" };
document.addEventListener("deviceready", function () {
  cordova.plugin.http.setServerTrustMode("nocheck", function () {}, function () {});
  fetch(config.apiBase + "/session", { method: "POST" }).then(function (r) { return r.json(); }).then(function (s) {
    localStorage.setItem("authToken", s.token);
  });
});
//# sourceMappingURL=app.js.map
