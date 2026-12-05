(function () {
  var status = document.getElementById("deep-status");
  var body = document.getElementById("deep-body");
  if (!status || !body) return;
  var host = status.getAttribute("data-host");
  if (!host) return;

  function el(tag, cls, text) {
    var node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text) node.textContent = text;
    return node;
  }
  function p(text) {
    return el("p", "", text);
  }
  function h(text) {
    return el("h2", "", text);
  }
  function kicker(text) {
    return el("p", "kicker", text);
  }
  function link(href, text) {
    var a = document.createElement("a");
    a.href = href;
    a.rel = "noopener noreferrer";
    a.target = "_blank";
    a.textContent = text;
    return a;
  }

  fetch("/api/deep?domain=" + encodeURIComponent(host))
    .then(function (res) { return res.json(); })
    .then(function (data) {
      body.textContent = "";
      if (!data || data.error) {
        status.textContent = (data && data.error) || "The deeper checks did not finish. The key-exchange result above still stands.";
        return;
      }
      status.textContent = "Checked " + (data.checked_at || "") + ". Overall grade " + data.letter + " (" + data.score + " of 100). " + (data.grade_note || "");

      body.appendChild(kicker("Key exchange"));
      body.appendChild(h("Harvest now, decrypt later"));
      body.appendChild(p(data.key_exchange || ""));

      body.appendChild(kicker("Certificate chain"));
      body.appendChild(h("Impersonation / forgery"));
      if (data.chain_note) body.appendChild(p(data.chain_note));
      if (data.chain && data.chain.length) {
        var list = el("ul", "fails");
        data.chain.forEach(function (c) {
          var li = document.createElement("li");
          var strong = document.createElement("strong");
          strong.textContent = c.role || "certificate";
          li.appendChild(strong);
          var span = document.createElement("span");
          span.textContent = " " + [c.public_key, c.signature, c.not_after ? "expires " + c.not_after : ""].filter(Boolean).join(" · ");
          li.appendChild(span);
          list.appendChild(li);
        });
        body.appendChild(list);
      } else {
        body.appendChild(p("No certificate was recorded."));
      }

      body.appendChild(kicker("Protocol and cipher"));
      body.appendChild(h("What the connection will speak"));
      body.appendChild(p("TLS 1.0 " + (data.tls10 || "unknown") + ". TLS 1.1 " + (data.tls11 || "unknown") + ". TLS 1.2 " + (data.tls12 || "unknown") + ". TLS 1.3 " + (data.tls13 || "unknown") + "."));
      if (data.cipher) body.appendChild(p(data.cipher));
      if (data.cipher_note) body.appendChild(p(data.cipher_note));

      body.appendChild(kicker("Other public names"));
      body.appendChild(h("The wider surface"));
      if (data.ct_note) body.appendChild(p(data.ct_note));
      if (data.related_note) body.appendChild(p(data.related_note));
      if (data.related && data.related.length) {
        var names = el("ul", "fails");
        data.related.forEach(function (r) {
          var li = document.createElement("li");
          var strong = document.createElement("strong");
          strong.textContent = r.host;
          li.appendChild(strong);
          var span = document.createElement("span");
          var bit = r.status === "ok" ? (r.quantum_safe ? "hybrid " + (r.group || "") : "no " + (r.group || "")) : "unreachable";
          span.textContent = " " + bit;
          li.appendChild(span);
          names.appendChild(li);
        });
        body.appendChild(names);
      }

      body.appendChild(kicker("Mail"));
      body.appendChild(h("STARTTLS"));
      if (data.mx_note) body.appendChild(p(data.mx_note));
      if (data.mx && data.mx.length) {
        var mx = el("ul", "fails");
        data.mx.forEach(function (m) {
          var li = document.createElement("li");
          var strong = document.createElement("strong");
          strong.textContent = m.host;
          li.appendChild(strong);
          var span = document.createElement("span");
          span.textContent = m.status === "ok"
            ? " " + (m.hybrid ? "hybrid " : "classical ") + (m.group || "") + (m.key ? " · " + m.key : "")
            : " " + (m.error || "did not finish");
          li.appendChild(span);
          mx.appendChild(li);
        });
        body.appendChild(mx);
      }

      body.appendChild(kicker("DNSSEC"));
      body.appendChild(h("How the name is signed"));
      body.appendChild(p(data.dnssec && data.dnssec.note ? data.dnssec.note : "No DNSSEC result."));

      if (data.public_note) {
        body.appendChild(kicker("What this cannot see"));
        body.appendChild(p(data.public_note));
      }
    })
    .catch(function () {
      status.textContent = "The deeper checks did not finish. The key-exchange result above still stands.";
    });
})();
