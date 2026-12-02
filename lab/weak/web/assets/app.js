// Deliberately weak lab app for hybrid-app-audit. Every value here is invented.
var settings = {
  api: "http://api.parceldesk-lab.test/v2",
  client_secret: "pd_lab_9c41e07b3fa2486d8e5510ac",
  jwt: "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJsYWItdXNlciIsInJvbGUiOiJhZG1pbiJ9.bGFiLXNpZ25hdHVyZS1ub3QtcmVhbA"
};
function signIn(user, pass) {
  return fetch(settings.api + "/login", { method: "POST", body: JSON.stringify({ user: user, pass: pass }) })
    .then(function (r) { return r.json(); })
    .then(function (s) { localStorage.setItem("session_token", s.token); return s; });
}
document.getElementById("out").innerHTML = decodeURIComponent(location.hash.slice(1));
//# sourceMappingURL=app.js.map
