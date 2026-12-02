// Deliberately weak lab app for hybrid-app-audit. Every value here is invented.
document.addEventListener("deviceready", function () {
  cordova.plugin.http.setServerTrustMode("nocheck", function () {}, function () {});
  var apiPassword = "Lab-Pa55word-2f81c6d0";
  sessionStorage.setItem("jwt", apiPassword);
}, false);
