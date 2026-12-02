/* Salasanasuoja (selainpuolen kevytsuoja).
   HUOM: tämä estää satunnaiset kävijät, mutta ei ole tietoturvaratkaisu.
   Luotettava suojaus tehdään palvelimella (esim. .htaccess / hosting-palvelun salasana).
   Salasanan vaihto: laske uuden salasanan SHA-256-tiiviste ja korvaa PASS_HASH. */
(function () {
  var PASS_HASH = "edc5d044ab8583668d8eaeb21cbc93212875db5c4ce7438ed5103c6d05a60ac7";
  var KEY = "am-auth";

  function sha256(ascii) {
    function rr(v, a) { return (v >>> a) | (v << (32 - a)); }
    var mp = Math.pow, max = mp(2, 32), res = "", words = [], bl = ascii.length * 8, i, j;
    var hash = [], k = [], pc = 0, isC = {};
    for (var c = 2; pc < 64; c++) { if (!isC[c]) { for (i = 0; i < 313; i += c) isC[i] = c; hash[pc] = (mp(c, .5) * max) | 0; k[pc++] = (mp(c, 1 / 3) * max) | 0; } }
    hash = hash.slice(0, 8);
    ascii += "\x80"; while (ascii.length % 64 - 56) ascii += "\x00";
    for (i = 0; i < ascii.length; i++) { j = ascii.charCodeAt(i); words[i >> 2] |= j << ((3 - i) % 4) * 8; }
    words[words.length] = ((bl / max) | 0); words[words.length] = bl;
    for (j = 0; j < words.length;) {
      var w = words.slice(j, j += 16), oh = hash; hash = hash.slice(0, 8);
      for (i = 0; i < 64; i++) {
        var w15 = w[i - 15], w2 = w[i - 2], a = hash[0], e = hash[4];
        var t1 = hash[7] + (rr(e, 6) ^ rr(e, 11) ^ rr(e, 25)) + ((e & hash[5]) ^ ((~e) & hash[6])) + k[i] +
          (w[i] = (i < 16) ? w[i] : (w[i - 16] + (rr(w15, 7) ^ rr(w15, 18) ^ (w15 >>> 3)) + w[i - 7] + (rr(w2, 17) ^ rr(w2, 19) ^ (w2 >>> 10))) | 0);
        var t2 = (rr(a, 2) ^ rr(a, 13) ^ rr(a, 22)) + ((a & hash[1]) ^ (a & hash[2]) ^ (hash[1] & hash[2]));
        hash = [(t1 + t2) | 0].concat(hash); hash[4] = (hash[4] + t1) | 0;
      }
      for (i = 0; i < 8; i++) hash[i] = (hash[i] + oh[i]) | 0;
    }
    for (i = 0; i < 8; i++) for (j = 3; j + 1; j--) { var b = (hash[i] >> (j * 8)) & 255; res += (b < 16 ? "0" : "") + b.toString(16); }
    return res;
  }
  function utf8(s) { return unescape(encodeURIComponent(s)); }
  function ok() { try { return sessionStorage.getItem(KEY) === PASS_HASH; } catch (e) { return window.__amAuth === PASS_HASH; } }
  function unlock() { document.body.classList.remove("locked"); var g = document.getElementById("gate"); if (g) g.hidden = true; document.dispatchEvent(new Event("am-unlocked")); }

  window.amIsUnlocked = ok;
  document.addEventListener("DOMContentLoaded", function () {
    if (ok()) { unlock(); return; }
    var g = document.getElementById("gate"), f = g.querySelector("form"), inp = g.querySelector("input"), err = g.querySelector(".err");
    g.hidden = false; inp.focus();
    f.addEventListener("submit", function (ev) {
      ev.preventDefault();
      var h = sha256(utf8(inp.value));
      if (h === PASS_HASH) { try { sessionStorage.setItem(KEY, h); } catch (e) { window.__amAuth = h; } unlock(); }
      else { err.textContent = "Väärä salasana – yritä uudelleen."; inp.select(); }
    });
  });
})();
