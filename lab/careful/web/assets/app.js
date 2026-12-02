// Careful lab app for hybrid-app-audit: the same app with the settings a release should have.
var settings = { api: "https://api.parceldesk-lab.test/v2" };
function signIn(user, pass) {
  return fetch(settings.api + "/login", { method: "POST", body: JSON.stringify({ user: user, pass: pass }) })
    .then(function (r) { return r.json(); });
}
document.getElementById("out").textContent = "ready";
