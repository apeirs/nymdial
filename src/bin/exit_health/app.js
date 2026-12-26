// Sorting, filters, and the check for old data. Works on the rows that are in the page; fetches nothing.
(function () {
  "use strict";
  var $ = function (id) { return document.getElementById(id); };
  var MAX_HOURS = 48;

  function checkAge() {
    var hours = (Date.now() - Date.parse($("when").dateTime)) / 36e5;
    if (!isFinite(hours)) return;
    var ago = hours < 1 ? "less than an hour ago" : hours < 2 ? "an hour ago"
      : hours < 72 ? Math.floor(hours) + " hours ago" : Math.floor(hours / 24) + " days ago";
    $("age").textContent = hours < -1 ? " (by your clock, in the future)" : " (" + ago + ")";
    var old = hours > MAX_HOURS;
    $("stale").hidden = !old;
    if (old) {
      $("stale").textContent = "This data is out of date: it was measured " + ago +
        ". The daily run has stopped or keeps failing. Don't rely on it; nymdial ignores a list older than " + MAX_HOURS + " hours.";
    }
  }
  checkAge();
  setInterval(checkAge, 6e5);

  var body = $("exits").tBodies[0];
  var rows = Array.prototype.slice.call(body.rows);
  var heads = Array.prototype.slice.call(document.querySelectorAll("#exits th")).slice(0, -1);
  var sort = $("sort"), column = 2, up = true;

  heads.forEach(function (th, i) {
    sort.add(new Option(th.textContent.toLowerCase(), i, i === column, i === column));
    th.firstChild.addEventListener("click", function () {
      up = i === column ? !up : true;
      column = i;
      sort.value = i;
      order();
    });
  });

  function key(row, i) {
    var v = row.cells[i].getAttribute("data-sort"), n = Number(v);
    return v !== "" && isFinite(n) ? n : v;
  }
  function compare(a, b) {
    return typeof a === typeof b ? (a < b ? -1 : a > b ? 1 : 0) : typeof a === "number" ? -1 : 1;
  }
  function order() {
    rows.sort(function (a, b) {
      return (up ? 1 : -1) * compare(key(a, column), key(b, column)) || compare(key(a, 0), key(b, 0));
    });
    rows.forEach(function (r) { body.appendChild(r); });
    heads.forEach(function (th, i) {
      if (i === column) th.setAttribute("aria-sort", up ? "ascending" : "descending");
      else th.removeAttribute("aria-sort");
    });
  }
  function filter() {
    var words = $("find").value.toLowerCase().trim(), state = $("state").value, earlier = $("earlier").checked, n = 0;
    rows.forEach(function (r) {
      var id = r.cells[0], country = r.cells[1].textContent.toLowerCase();
      var hit = !words || id.getAttribute("data-sort").indexOf(words) === 0 || country === words ||
        (words.length > 2 && id.lastElementChild.title.toLowerCase().indexOf(words) >= 0);
      r.hidden = !(hit && (!state || r.getAttribute("data-state") === state) &&
        (earlier || r.getAttribute("data-pass") === "now"));
      if (!r.hidden) n++;
    });
    $("shown").textContent = n + (n === 1 ? " exit" : " exits") + " shown";
  }

  ["find", "state", "earlier"].forEach(function (id) { $(id).addEventListener("input", filter); });
  sort.addEventListener("input", function () { column = Number(sort.value); up = true; order(); });
  $("controls").addEventListener("submit", function (e) { e.preventDefault(); });
  if (!rows.some(function (r) { return r.getAttribute("data-pass") === "earlier"; })) {
    $("earlier").parentNode.hidden = true;
  }
  $("controls").hidden = false;
  order();
  filter();
})();
