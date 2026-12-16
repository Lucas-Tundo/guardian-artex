(function () {
  var state = { me: null, csrf: "", mascot: null, poll: 0, wizard: null, pin: "" };

  function csrf() {
    if (state.csrf) return state.csrf;
    var m = document.cookie.match(/(?:^|; )guardian_csrf=([^;]+)/);
    return m ? decodeURIComponent(m[1]) : "";
  }

  function api(path, opts) {
    opts = opts || {};
    var headers = { Accept: "application/json" };
    if (opts.json) {
      headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(opts.json);
    }
    var method = opts.method || "GET";
    if (method !== "GET") headers["X-CSRF-Token"] = csrf();
    if (opts.headers) {
      Object.keys(opts.headers).forEach(function (k) { headers[k] = opts.headers[k]; });
    }
    return fetch(path, { method: method, headers: headers, body: opts.body, credentials: "same-origin" })
      .then(function (res) {
        return res.json().catch(function () { return {}; }).then(function (data) {
          if (!res.ok) throw new Error(data.erro || "Algo deu errado. Tente de novo.");
          return data;
        });
      });
  }

  function go(path) {
    history.pushState({}, "", path);
    draw();
  }

  function logo() {
    return '<a class="logo" href="/app">guard<span>IA</span>n</a>';
  }

  function mount(html) {
    var app = document.getElementById("app");
    app.innerHTML = html;
    var slot = app.querySelector("[data-mascot]");
    if (slot) {
      state.mascot = new window.GuardianMascot(slot);
      state.mascot.setState(slot.getAttribute("data-mascot") || "idle");
    } else {
      state.mascot = null;
    }
    app.querySelectorAll("[data-go]").forEach(function (el) {
      el.addEventListener("click", function (ev) {
        ev.preventDefault();
        go(el.getAttribute("data-go"));
      });
    });
    ping();
  }

  function ping() {
    try {
      parent.postMessage({ source: "guardian", height: document.documentElement.scrollHeight }, "*");
    } catch (e) { /* standalone */ }
  }

  function setMascot(name) {
    if (state.mascot) state.mascot.setState(name);
  }

  function draw() {
    clearInterval(state.poll);
    var path = location.pathname;
    if (path === "/demo") return renderDemo();
    if (!state.me) return renderLogin();
    if (path === "/app/nova") return renderNova();
    var m = path.match(/^\/app\/v\/([a-f0-9]+)$/);
    if (m) return renderCheck(m[1]);
    return renderHome();
  }

  function renderLogin() {
    mount(
      '<div class="wrap">' +
      '<header class="top">' + logo() + "</header>" +
      '<section class="hero">' +
      '<div><h1>Vamos olhar o seu site com calma.</h1>' +
      '<p class="lead">Entre com o e-mail da sua compra. A gente manda um código, sem senha.</p>' +
      '<form class="card stack" id="login">' +
      '<label>E-mail<input name="email" type="email" autocomplete="email" required placeholder="voce@email.com"></label>' +
      '<p id="msg" class="muted"></p>' +
      '<button class="btn" type="submit">Receber código</button>' +
      "</form></div>" +
      '<div class="mascot-col" data-mascot="idle"></div>' +
      "</section>" +
      '<p class="foot">guardIAn · NALU Consultoria. Só quem comprou entra aqui.</p></div>'
    );
    var form = document.getElementById("login");
    var step = "email";
    form.addEventListener("submit", function (ev) {
      ev.preventDefault();
      var email = form.email.value.trim();
      var msg = document.getElementById("msg");
      msg.className = "muted";
      if (step === "email") {
        if (email) setMascot("alert");
        api("/api/auth/codigo", { method: "POST", json: { email: email } }).then(function (data) {
          step = "code";
          var box = document.createElement("label");
          box.innerHTML = 'Código de 6 dígitos<input name="codigo" inputmode="numeric" autocomplete="one-time-code" maxlength="6" placeholder="000000">';
          form.insertBefore(box, msg);
          form.querySelector("button").textContent = "Entrar";
          msg.textContent = data.mensagem;
          box.querySelector("input").focus();
        }).catch(function (err) { msg.className = "err"; msg.textContent = err.message; });
        return;
      }
      api("/api/auth/entrar", { method: "POST", json: { email: email, codigo: form.codigo.value.trim() } })
        .then(function (data) {
          state.csrf = data.csrf;
          return api("/api/eu");
        })
        .then(function (me) { state.me = me; state.csrf = me.csrf; go("/app"); })
        .catch(function (err) { msg.className = "err"; msg.textContent = err.message; });
    });
    form.email.addEventListener("input", function () {
      setMascot(form.email.value.trim() ? "alert" : "idle");
    });
  }

  function shell(inner) {
    return '<div class="wrap"><header class="top">' + logo() +
      '<button class="ghost" id="sair" type="button">Sair</button></header>' + inner + "</div>";
  }

  function renderHome() {
    var cota = state.me.cota || { disponiveis: 0, janela_dias: 30 };
    mount(shell(
      '<section class="hero"><div>' +
      "<h1>Olá" + (state.me.nome ? ", " + escapeHtml(state.me.nome.split(" ")[0]) : "") + ".</h1>" +
      '<p class="lead">Uma verificação cuidadosa do seu site, ou uma leitura do seu código.</p>' +
      '<p class="pill">' + (cota.disponiveis === 1 ? "1 verificação disponível" : cota.disponiveis + " verificações disponíveis") + " · a cada " + cota.janela_dias + " dias</p>" +
      '<p><a class="btn" data-go="/app/nova" href="/app/nova">Nova verificação</a></p>' +
      "</div><div data-mascot=\"idle\"></div></section>" +
      "<h2>Suas verificações</h2><div class='list' id='hist'><p class='muted'>Carregando…</p></div>" +
      '<p class="foot">A nota não é um certificado. Ela mostra o que foi visto naquele momento.</p>'
    ));
    document.getElementById("sair").onclick = logout;
    api("/api/verificacoes").then(function (data) {
      var box = document.getElementById("hist");
      var items = data.verificacoes || [];
      if (!items.length) {
        box.innerHTML = "<p class='muted'>Nenhuma ainda. Quando você fizer a primeira, ela aparece aqui.</p>";
        return;
      }
      box.innerHTML = items.map(function (c) {
        var title = c.endereco || (c.tipo === "codigo" ? "Código enviado" : "Verificação");
        var note = c.nota != null ? "<b>" + c.nota + "</b>" : "";
        return '<a class="item" href="/app/v/' + c.id + '" data-go="/app/v/' + c.id + '"><span>' + escapeHtml(title) +
          "<br><span class='muted'>" + rotuloStatus(c.status) + "</span></span>" + note + "</a>";
      }).join("");
      box.querySelectorAll("[data-go]").forEach(function (el) {
        el.addEventListener("click", function (ev) { ev.preventDefault(); go(el.getAttribute("data-go")); });
      });
    }).catch(function (err) {
      document.getElementById("hist").innerHTML = "<p class='err'>" + escapeHtml(err.message) + "</p>";
    });
  }

  function renderNova() {
    state.wizard = state.wizard || { step: "escolha", tipo: "site" };
    var w = state.wizard;
    var mascot = w.url ? "alert" : "idle";
    mount(shell(
      '<section class="hero"><div class="stack" id="wiz"></div><div data-mascot="' + mascot + '"></div></section>'
    ));
    document.getElementById("sair").onclick = logout;
    paintWizard();
  }

  function paintWizard() {
    var w = state.wizard;
    var box = document.getElementById("wiz");
    if (!box) return;
    if (w.step === "escolha") {
      box.innerHTML = "<h1>O que vamos olhar?</h1>" +
        '<div class="choices">' +
        '<button class="choice" data-tipo="site" type="button"><strong>Meu site</strong><span>Um endereço seu, com prova de que ele é seu.</span></button>' +
        '<button class="choice" data-tipo="codigo" type="button"><strong>Meu código</strong><span>Um trecho ou um zip. A gente lê, sem entrar em site nenhum.</span></button>' +
        "</div>";
      box.querySelectorAll("[data-tipo]").forEach(function (btn) {
        btn.onclick = function () { w.tipo = btn.getAttribute("data-tipo"); w.step = "dados"; paintWizard(); };
      });
      return;
    }
    if (w.step === "dados") {
      if (w.tipo === "site") {
        box.innerHTML = "<h1>Qual é o endereço?</h1><p class='lead'>Só o seu site. A verificação não sai dele.</p>" +
          '<form class="card stack" id="f"><label>Endereço do site<input name="url" placeholder="https://www.sualoja.com.br" required></label>' +
          '<button class="btn" type="submit">Continuar</button></form>';
        var f = document.getElementById("f");
        f.url.addEventListener("input", function () { setMascot(f.url.value.trim() ? "alert" : "idle"); });
        f.onsubmit = function (ev) {
          ev.preventDefault();
          api("/api/verificacoes", { method: "POST", json: { url: f.url.value.trim() } }).then(function (c) {
            w.check = c; w.step = "termo"; paintWizard();
          }).catch(showErr);
        };
      } else {
        box.innerHTML = "<h1>Cole o código</h1><p class='lead'>Pode ser um trecho ou um zip com os arquivos. Nada é executado.</p>" +
          '<form class="card stack" id="f"><label>Código<textarea name="codigo" placeholder="cole aqui"></textarea></label>' +
          '<label>Ou um zip<input name="arquivo" type="file" accept=".zip,application/zip"></label>' +
          '<button class="btn" type="submit">Continuar</button></form>';
        document.getElementById("f").onsubmit = function (ev) {
          ev.preventDefault();
          var form = ev.target;
          var file = form.arquivo.files[0];
          var req;
          if (file) {
            var body = new FormData();
            body.append("arquivo", file);
            req = api("/api/verificacoes", { method: "POST", body: body });
          } else {
            req = api("/api/verificacoes", { method: "POST", json: { codigo: form.codigo.value } });
          }
          req.then(function (c) { w.check = c; w.step = "termo"; paintWizard(); }).catch(showErr);
        };
      }
      return;
    }
    if (w.step === "termo") {
      api("/api/termo?tipo=" + (w.tipo === "codigo" ? "codigo" : "site")).then(function (t) {
        var extra = w.tipo === "site"
          ? '<label>CPF ou CNPJ<input name="documento" required placeholder="000.000.000-00"></label><label>Nome da empresa ou do site<input name="empresa" placeholder="opcional"></label>'
          : "";
        box.innerHTML = "<h1>Antes de começar</h1>" +
          '<form class="card stack" id="f"><div class="term">' + escapeHtml(t.texto) + "</div>" +
          '<label>Seu nome<input name="nome" required placeholder="Nome e sobrenome"></label>' + extra +
          '<label class="checkline"><input type="checkbox" name="aceito"> Li e aceito</label>' +
          '<button class="btn" type="submit">Continuar</button></form>';
        document.getElementById("f").onsubmit = function (ev) {
          ev.preventDefault();
          var form = ev.target;
          if (!form.aceito.checked) return showErr(new Error("É preciso aceitar o termo para continuar."));
          api("/api/verificacoes/" + w.check.id + "/termo", {
            method: "POST",
            json: {
              nome: form.nome.value.trim(),
              documento: form.documento ? form.documento.value.trim() : "",
              empresa: form.empresa ? form.empresa.value.trim() : "",
              aceito: true
            }
          }).then(function (c) {
            w.check = c;
            w.step = w.tipo === "site" ? "prova" : "pronto";
            paintWizard();
          }).catch(showErr);
        };
      }).catch(showErr);
      return;
    }
    if (w.step === "prova") {
      var ins = w.check.instrucoes || {};
      box.innerHTML = "<h1>Prove que o site é seu</h1>" +
        '<p class="lead">Sem essa prova a verificação não começa. Escolha um dos dois caminhos.</p>' +
        '<div class="card stack"><p><strong>1. Registro DNS</strong><br><span class="muted">' + escapeHtml(ins.dns || "") + "</span></p>" +
        '<div class="codebox" id="tok">' + escapeHtml(w.check.codigo_verificacao || "") + "</div>" +
        '<button class="btn secondary" type="button" id="copiar">Copiar código</button>' +
        "<p><strong>2. Ou um arquivo</strong><br><span class='muted'>" + escapeHtml(ins.arquivo || "") + "</span></p>" +
        '<button class="btn" type="button" id="provar">Já coloquei, pode conferir</button>' +
        '<p id="msg"></p></div>';
      document.getElementById("copiar").onclick = function () {
        var t = w.check.codigo_verificacao || "";
        if (navigator.clipboard) navigator.clipboard.writeText(t);
      };
      document.getElementById("provar").onclick = function () {
        setMascot("alert");
        api("/api/verificacoes/" + w.check.id + "/provar", { method: "POST", json: {} }).then(function (c) {
          w.check = c; w.step = "pronto"; paintWizard();
        }).catch(function (err) {
          var msg = document.getElementById("msg");
          msg.className = "err";
          msg.textContent = err.message;
        });
      };
      return;
    }
    box.innerHTML = "<h1>Tudo certo para começar</h1>" +
      '<p class="lead">A verificação usa uma das suas cotas. Ela não muda dados e não tenta derrubar nada.</p>' +
      '<button class="btn" id="go" type="button">Começar verificação</button><p id="msg"></p>';
    document.getElementById("go").onclick = function () {
      setMascot("defending");
      api("/api/verificacoes/" + w.check.id + "/comecar", { method: "POST", json: {} }).then(function () {
        var id = w.check.id;
        state.wizard = null;
        go("/app/v/" + id);
      }).catch(function (err) {
        var msg = document.getElementById("msg");
        msg.className = "err";
        msg.textContent = err.message;
        setMascot("worried");
      });
    };
  }

  function renderCheck(id) {
    mount(shell('<section class="hero"><div id="painel"><p class="muted">Olhando o andamento…</p></div><div data-mascot="idle"></div></section>'));
    document.getElementById("sair").onclick = logout;
    function tick() {
      api("/api/verificacoes/" + id).then(function (c) {
        paintCheck(c);
        if (c.status === "rodando") {
          state.poll = setTimeout(tick, 1500);
        }
      }).catch(function (err) {
        document.getElementById("painel").innerHTML = "<p class='err'>" + escapeHtml(err.message) + "</p>";
      });
    }
    tick();
  }

  function paintCheck(c) {
    var painel = document.getElementById("painel");
    if (!painel) return;
    var prev = painel.getAttribute("data-vistos");
    var vistos = String(c.achados_vistos || 0);
    if (c.status === "rodando" && prev != null && Number(vistos) > Number(prev)) {
      setMascot("finding");
      setTimeout(function () { if (state.mascot && c.status === "rodando") setMascot("defending"); }, 1600);
    } else if (c.mascote) {
      setMascot(c.mascote);
    }
    painel.setAttribute("data-vistos", vistos);
    var html = "";
    if (c.linha_do_tempo) {
      html += '<div class="line">' + c.linha_do_tempo.map(function (s, i) {
        return (i ? '<div class="rail"></div>' : "") +
          '<div class="step ' + s.estado + '"><i></i><b>' + escapeHtml(s.rotulo) + "</b></div>";
      }).join("") + "</div>";
    }
    if (c.erro) html += "<p class='err'>" + escapeHtml(c.erro) + "</p>";
    if (c.resultado) html += resultadoHTML(c);
    else if (c.status === "rodando") html += "<h1>Estou cuidando disso.</h1><p class='lead'>Pode deixar esta página aberta. Eu aviso quando o relatório ficar pronto.</p>";
    else html += "<h1>" + escapeHtml(rotuloStatus(c.status)) + "</h1>";
    painel.innerHTML = html;
    ping();
  }

  function resultadoHTML(c) {
    var r = c.resultado;
    var achados = (r.achados || []).map(function (a) {
      return '<article class="find"><span class="tag ' + a.gravidade + '">' + escapeHtml(a.rotulo) + "</span><h3>" +
        escapeHtml(a.titulo) + "</h3><p>" + escapeHtml(a.impacto) + "</p>" +
        ((a.onde || []).map(function (o) { return "<p class='muted'>" + escapeHtml(o) + "</p>"; }).join("")) +
        (a.prompt ? "<details><summary>Pedir para uma IA corrigir</summary><textarea class='prompt' readonly>" + escapeHtml(a.prompt) + "</textarea></details>" : "") +
        "</article>";
    }).join("");
    var hips = (r.hipoteses || []).map(function (a) {
      return "<article class='find'><h3>" + escapeHtml(a.titulo) + "</h3><p class='muted'>Ainda não confirmamos. Não entra na nota.</p><p>" + escapeHtml(a.impacto) + "</p></article>";
    }).join("");
    return '<div class="score"><div class="num">' + r.nota + "</div><div><strong>" + escapeHtml(r.faixa) + "</strong><p class='muted'>" + escapeHtml(r.observacao) + "</p></div></div>" +
      "<h2>Em poucas linhas</h2>" + (r.resumo || []).map(function (s) { return "<p>" + escapeHtml(s) + "</p>"; }).join("") +
      "<h2>O que encontramos</h2>" + (achados || "<p>Nada confirmado neste olhar.</p>") +
      (hips ? "<h2>Ainda não confirmamos</h2>" + hips : "") +
      "<h2>O que fazer agora</h2><ol class='plan'>" + (r.plano || []).map(function (p) { return "<li>" + escapeHtml(p) + "</li>"; }).join("") + "</ol>" +
      '<p class="row"><a class="btn" href="/api/verificacoes/' + c.id + '/relatorio.html">Baixar página</a>' +
      '<a class="btn secondary" href="/api/verificacoes/' + c.id + '/relatorio.pdf">Baixar PDF</a></p>';
  }

  function renderDemo() {
    var states = ["idle", "alert", "defending", "finding", "victory", "worried"];
    var labels = { idle: "Em espera", alert: "Olhando o endereço", defending: "Defendendo", finding: "Achou um ponto", victory: "Tudo certo", worried: "Ponto grave" };
    mount('<div class="wrap" style="text-align:center;padding-top:18px"><a class="logo" href="/demo">guard<span>IA</span>n</a>' +
      '<p class="muted" id="cap">Em espera</p><div data-mascot="idle"></div><div class="demo-bar" id="bar"></div>' +
      '<p class="foot">Demonstração da animação. Nenhum site é testado aqui.</p></div>');
    var bar = document.getElementById("bar");
    var i = 0;
    var timer = 0;
    function show(name) {
      setMascot(name);
      document.getElementById("cap").textContent = labels[name];
      bar.querySelectorAll("button").forEach(function (b) {
        b.setAttribute("aria-pressed", b.getAttribute("data-s") === name ? "true" : "false");
      });
    }
    function arm() {
      clearInterval(timer);
      if (state.pin) return;
      timer = setInterval(function () {
        i = (i + 1) % states.length;
        show(states[i]);
      }, 3200);
    }
    bar.innerHTML = states.map(function (s) {
      return '<button class="ghost" type="button" data-s="' + s + '">' + labels[s] + "</button>";
    }).join("");
    bar.querySelectorAll("button").forEach(function (b) {
      b.onclick = function () {
        state.pin = b.getAttribute("data-s");
        show(state.pin);
        clearInterval(timer);
      };
    });
    show("idle");
    arm();
  }

  function logout() {
    api("/api/auth/sair", { method: "POST", json: {} }).catch(function () {}).then(function () {
      state.me = null;
      state.csrf = "";
      go("/entrar");
    });
  }

  function showErr(err) {
    var box = document.getElementById("wiz") || document.getElementById("painel");
    if (!box) return;
    var p = document.createElement("p");
    p.className = "err";
    p.textContent = err.message;
    box.appendChild(p);
  }

  function rotuloStatus(s) {
    return { rascunho: "Rascunho", aguardando_prova: "Falta provar o domínio", pronto: "Pronta para começar", rodando: "Em andamento", concluido: "Concluída", falhou: "Interrompida" }[s] || s;
  }

  function escapeHtml(s) {
    return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  }

  window.addEventListener("popstate", draw);
  api("/api/csrf").then(function (data) {
    state.csrf = data.csrf;
    return api("/api/eu").then(function (me) {
      state.me = me;
      state.csrf = me.csrf;
    }).catch(function () { state.me = null; });
  }).catch(function () {}).then(draw);
})();
