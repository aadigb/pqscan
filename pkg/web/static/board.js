(function () {
  var input = document.getElementById("q");
  var chips = document.querySelectorAll(".chip");
  var rows = document.querySelectorAll("#board tbody tr");
  if (!rows.length) return;
  var cat = "all";
  function apply() {
    var q = input ? input.value.trim().toLowerCase() : "";
    for (var i = 0; i < rows.length; i++) {
      var row = rows[i];
      var okCat = cat === "all" || row.getAttribute("data-cat") === cat;
      var hay = (row.getAttribute("data-q") || "").toLowerCase();
      var okQ = !q || hay.indexOf(q) !== -1;
      row.hidden = !(okCat && okQ);
    }
  }
  for (var c = 0; c < chips.length; c++) {
    chips[c].addEventListener("click", function () {
      cat = this.getAttribute("data-cat") || "all";
      for (var i = 0; i < chips.length; i++) {
        var on = chips[i] === this;
        chips[i].classList.toggle("on", on);
        chips[i].setAttribute("aria-pressed", on ? "true" : "false");
      }
      apply();
    });
  }
  if (input) input.addEventListener("input", apply);
})();
