(function () {
  var btn = document.querySelector("[data-explain]");
  if (!btn) return;
  var out = document.querySelector("#explain-out");
  btn.addEventListener("click", function () {
    btn.disabled = true;
    if (out) out.textContent = "Writing from the scan…";
    fetch("/api/explain", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ host: btn.getAttribute("data-explain"), source: btn.getAttribute("data-source") || "" })
    }).then(function (res) {
      return res.json();
    }).then(function (data) {
      if (out) out.textContent = (data && (data.text || data.note)) || "Explain is unavailable right now.";
    }).catch(function () {
      if (out) out.textContent = "Explain is unavailable right now.";
    }).then(function () {
      btn.disabled = false;
    });
  });
})();
