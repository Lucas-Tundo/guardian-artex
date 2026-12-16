/* Animated guardIAn. States: idle, alert, defending, finding, victory, worried. */
(function () {
  function GuardianMascot(host) {
    this.host = host;
    this.mode = "idle";
    this.reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    this.shots = [];
    this.sparks = [];
    this.spawnIn = 400;
    this.last = 0;
    host.innerHTML =
      '<div class="g-mascot" data-state="idle" aria-hidden="true">' +
      '<div class="g-ground"></div>' +
      '<div class="g-stage"><div class="g-bob"><div class="g-tilt">' +
      '<img class="g-body" alt="" src="/assets/mascot/body.png">' +
      '<img class="g-shield" alt="" src="/assets/mascot/shield.png">' +
      '<i class="g-lid l"></i><i class="g-lid r"></i>' +
      '<i class="g-brow l"></i><i class="g-brow r"></i>' +
      '<div class="g-glow"></div>' +
      '<div class="g-bang">!</div>' +
      "</div></div>" +
      '<div class="g-shots"></div></div></div>';
    this.root = host.querySelector(".g-mascot");
    this.layer = host.querySelector(".g-shots");
    this.shield = host.querySelector(".g-shield");
    var self = this;
    if (!this.reduced) {
      requestAnimationFrame(function (t) { self.frame(t); });
    }
  }

  GuardianMascot.prototype.setState = function (name) {
    var known = { idle: 1, alert: 1, defending: 1, finding: 1, victory: 1, worried: 1 };
    if (!known[name]) name = "idle";
    if (name === "finding") {
      this.root.dataset.state = "defending";
      void this.root.offsetWidth;
    }
    this.mode = name;
    this.root.dataset.state = name;
  };

  GuardianMascot.prototype.frame = function (t) {
    var self = this;
    var dt = this.last ? Math.min(34, t - this.last) : 16;
    this.last = t;
    var live = this.mode === "defending" || this.mode === "finding";
    if (!live) {
      this.clear();
    } else {
      this.spawnIn -= dt;
      if (this.spawnIn <= 0 && this.shots.length < 5) {
        this.addShot();
        this.spawnIn = 480 + Math.random() * 280;
      }
      for (var i = this.shots.length - 1; i >= 0; i--) {
        var s = this.shots[i];
        s.x += s.v * dt;
        s.life -= dt;
        if (!s.hit && s.x < 74) {
          s.hit = true;
          s.v = Math.abs(s.v) * 0.85;
          this.recoil();
          this.spark(s);
        }
        if (s.x > 120 || s.life < 0) {
          s.el.remove();
          this.shots.splice(i, 1);
          continue;
        }
        s.el.style.left = s.x + "%";
        s.el.style.top = s.y + "%";
        s.el.style.transform = "rotate(" + s.rot + "deg)";
      }
      for (var j = this.sparks.length - 1; j >= 0; j--) {
        var k = this.sparks[j];
        k.life -= dt;
        k.x += k.vx * dt;
        k.y += k.vy * dt;
        k.el.style.transform = "translate3d(" + k.x + "px," + k.y + "px,0)";
        k.el.style.opacity = String(Math.max(0, k.life / 280));
        if (k.life <= 0) {
          k.el.remove();
          this.sparks.splice(j, 1);
        }
      }
    }
    requestAnimationFrame(function (n) { self.frame(n); });
  };

  GuardianMascot.prototype.addShot = function () {
    var el = document.createElement("i");
    el.className = "g-shot";
    this.layer.appendChild(el);
    var size = 18 + Math.random() * 14;
    el.style.width = size + "px";
    el.style.height = size + "px";
    this.shots.push({
      el: el,
      x: 102 + Math.random() * 8,
      y: 38 + Math.random() * 22,
      v: -(0.055 + Math.random() * 0.03),
      rot: Math.random() * 30 - 15,
      hit: false,
      life: 1800
    });
  };

  GuardianMascot.prototype.recoil = function () {
    var root = this.root;
    root.classList.remove("is-recoil");
    void root.offsetWidth;
    root.classList.add("is-recoil");
  };

  GuardianMascot.prototype.spark = function (shot) {
    var box = this.root.getBoundingClientRect();
    for (var n = 0; n < 4; n++) {
      var el = document.createElement("i");
      el.className = "g-spark";
      if (n % 2) el.style.background = "#f4efe6";
      el.style.left = "68%";
      el.style.top = "52%";
      this.layer.appendChild(el);
      var ang = -Math.PI / 2 + (n - 1.5) * 0.7;
      this.sparks.push({
        el: el,
        x: 0,
        y: shot.y,
        vx: Math.cos(ang) * 0.12 * (box.width / 4),
        vy: Math.sin(ang) * 0.12 * 40,
        life: 280
      });
    }
  };

  GuardianMascot.prototype.clear = function () {
    this.shots.forEach(function (s) { s.el.remove(); });
    this.sparks.forEach(function (s) { s.el.remove(); });
    this.shots = [];
    this.sparks = [];
  };

  window.GuardianMascot = GuardianMascot;
})();
