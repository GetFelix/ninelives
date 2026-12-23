// The film on the home page. The markup is a plain link to YouTube around our own still, and
// stays that without JS. Here a click swaps the link for the player, so nothing is requested
// from YouTube before it. The video comes from the link's address, so that is the one place it
// is set. Shared by getfelix.dev and ninelives.getfelix.dev; see film.css.
(function () {
  "use strict";
  var address = /^https:\/\/(?:(?:www|m)\.)?(?:youtube\.com\/watch\?(?:[^#]*&)?v=|youtu\.be\/)([\w-]{11})(?![\w-])/;

  document.querySelectorAll(".film-link").forEach(function (link) {
    var href = link.getAttribute("href") || "";
    if (!href) link.parentNode.hidden = true;
    var video = address.exec(href);
    if (!video) return;

    link.setAttribute("role", "button");
    link.addEventListener("keydown", function (e) {
      if (e.key !== " ") return;
      e.preventDefault();
      link.click();
    });
    link.addEventListener("click", function (e) {
      // Leave "open in a new tab" to the browser.
      if (e.ctrlKey || e.metaKey || e.shiftKey || e.altKey) return;
      e.preventDefault();
      var player = document.createElement("iframe");
      player.className = "film-player";
      player.title = link.getAttribute("data-title");
      player.allow = "autoplay; encrypted-media; fullscreen; picture-in-picture";
      player.allowFullscreen = true;
      // YouTube refuses to play when it can't see which site embeds it.
      player.referrerPolicy = "strict-origin-when-cross-origin";
      player.src = "https://www.youtube-nocookie.com/embed/" + video[1] + "?autoplay=1&playsinline=1&rel=0";
      link.replaceWith(player);
      player.focus();
    });
  });
})();
