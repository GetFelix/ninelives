// Keyboard help for the steps on /architecture/. The steps are links and CSS, and work without this.
(function () {
  var links = document.querySelectorAll(".arch > a.wire");
  var cards = document.querySelectorAll(".arch-steps > li");
  function step() {
    var m = /^#step-(\d)$/.exec(location.hash);
    return m ? Number(m[1]) : 0;
  }
  // The card is far from its arrow in the page's order, so focus goes to the card.
  function focusCard() {
    var card = cards[step() - 1];
    if (card) (card.querySelector(".next") || card.querySelector(".shut")).focus({ preventScroll: true });
  }
  // Closing keeps the place on the page instead of jumping to the link's target.
  function close() {
    var y = window.scrollY, link = links[step() - 1];
    location.hash = "request";
    window.scrollTo({ top: y, behavior: "instant" });
    if (link) link.focus({ preventScroll: true });
  }
  window.addEventListener("hashchange", focusCard);
  document.querySelectorAll(".arch-steps .shut").forEach(function (a) {
    a.addEventListener("click", function (e) { e.preventDefault(); close(); });
  });
  document.addEventListener("keydown", function (e) {
    var n = step();
    if (!n || e.altKey || e.ctrlKey || e.metaKey || e.shiftKey) return;
    if (e.key === "Escape") close();
    else if (e.key === "ArrowRight" && n < links.length) location.hash = "step-" + (n + 1);
    else if (e.key === "ArrowLeft" && n > 1) location.hash = "step-" + (n - 1);
  });
})();
