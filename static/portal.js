/* VPN portal page behaviour. Progressive: every form also works without this file;
   the server checks everything again. */
(function () {
  "use strict";

  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));
  const PROTO_LABEL = { all: "mọi giao thức", tcp: "TCP", udp: "UDP", "tcp+udp": "TCP+UDP" };
  const BREADTH_LABEL = { narrow: "Hẹp", wide: "Rộng", full: "Rất rộng", none: "Chưa chọn" };
  const IPV4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}(\/([0-9]|[12]\d|3[0-2]))?$/;
  // like the server: items separated by commas and/or spaces, "8000-8100" or "8000 - 8100"
  const PORTS = /^\s*\d{1,5}(\s*-\s*\d{1,5})?([\s,]+\d{1,5}(\s*-\s*\d{1,5})?)*[\s,]*$/;

  function formatDuration(h) {
    if (h % 8760 === 0) return `${h / 8760} năm`;
    if (h % 24 === 0) return `${h / 24} ngày`;
    return `${h} giờ`;
  }
  function pad(n) { return String(n).padStart(2, "0"); }
  function formatDate(d) {
    return `${pad(d.getDate())}/${pad(d.getMonth() + 1)}/${d.getFullYear()} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
  }
  function el(tag, attrs = {}, children = []) {
    const e = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (k === "class") e.className = v; else e.setAttribute(k, v);
    }
    for (const c of [].concat(children)) e.append(c);
    return e;
  }
  function iconNode(name, cls) {
    const ns = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(ns, "svg");
    svg.setAttribute("class", "icon " + (cls || ""));
    svg.setAttribute("aria-hidden", "true");
    const use = document.createElementNS(ns, "use");
    use.setAttribute("href", "#i-" + name);
    svg.append(use);
    return svg;
  }

  /* ---------------------------------------------------------------- server status */
  const pill = $("[data-status]");
  if (pill) {
    fetch("/status", { headers: { Accept: "application/json" } })
      .then((r) => r.json())
      .then((d) => {
        const dot = $(".dot", pill);
        const up = d.status === "running";
        dot.className = "dot " + (up ? "on pulse" : "off");
        const text = up ? "Máy chủ VPN đang chạy" : "Chưa rõ trạng thái máy chủ";
        $("[data-status-text]", pill).textContent = text;
        pill.title = text;
        pill.setAttribute("aria-label", text);
        pill.hidden = false;
      })
      .catch(() => {});
  }

  /* ---------------------------------------------------------------- confirmations */
  $$("form[data-confirm]").forEach((f) =>
    f.addEventListener("submit", (e) => { if (!confirm(f.dataset.confirm)) e.preventDefault(); }));

  /* ---------------------------------------------------------------- copy */
  // links rendered as paths become full addresses here, from the address the page was opened at
  $$("[data-abs]").forEach((el) => { el.textContent = location.origin + el.dataset.abs; });
  $$("[data-copy-abs]").forEach((btn) => { btn.dataset.copy = location.origin + btn.dataset.copy; });
  $$("[data-copy]").forEach((btn) => btn.addEventListener("click", async () => {
    const label = $("[data-copy-label]", btn);
    try {
      await navigator.clipboard.writeText(btn.dataset.copy);
      if (label) label.textContent = "Đã chép";
    } catch (_) {
      const secret = $(".secret", btn.parentElement) || $("[data-secret]");
      if (secret) { const r = document.createRange(); r.selectNodeContents(secret); const s = getSelection(); s.removeAllRanges(); s.addRange(r); }
      if (label) label.textContent = "Bấm Ctrl+C";
    }
    setTimeout(() => { if (label) label.textContent = "Chép"; }, 2400);
  }));
  $$("[data-download]").forEach((a) => a.addEventListener("click", () => {
    setTimeout(() => { a.classList.remove("primary"); a.lastChild.textContent = "Đã tải: file không còn trên máy chủ"; a.setAttribute("aria-disabled", "true"); }, 600);
  }));

  /* ---------------------------------------------------------------- bulk actions */
  const bulk = $("[data-bulk]");
  if (bulk) {
    const picks = () => $$("[data-pick]");
    const chosen = () => picks().filter((c) => c.checked).map((c) => c.value);
    const action = $("[data-bulk-action]", bulk);
    const renewBox = $("[data-bulk-renew]", bulk);
    const count = $("[data-bulk-count]", bulk);
    const hint = count.textContent;
    const all = $("[data-pick-all]");
    const sync = () => {
      const n = chosen().length;
      count.textContent = n ? `Đã chọn ${n} profile` : hint;
      bulk.classList.toggle("active", n > 0);
      renewBox.hidden = action.value !== "renew";
      if (all) {
        const visible = picks().filter((c) => !c.closest("tr").hidden);
        all.checked = visible.length > 0 && visible.every((c) => c.checked);
      }
    };
    picks().forEach((c) => c.addEventListener("change", sync));
    action.addEventListener("change", sync);
    if (all) all.addEventListener("change", () => {
      // only the rows the filter shows
      picks().forEach((c) => { if (!c.closest("tr").hidden) c.checked = all.checked; });
      sync();
    });
    bulk.addEventListener("submit", (e) => {
      const names = chosen();
      if (!names.length) { e.preventDefault(); count.textContent = "Chưa chọn profile nào."; return; }
      const list = names.slice(0, 12).join(", ") + (names.length > 12 ? `, … (${names.length})` : "");
      const what = action.value === "revoke" ? "Thu hồi" : "Gia hạn";
      const tail = action.value === "revoke" ? " Không hoàn tác được." : "";
      if (!confirm(`${what} ${names.length} profile: ${list}?${tail}`)) e.preventDefault();
    });
    bulk.sync = sync;
    sync();
  }

  /* ---------------------------------------------------------------- admin table */
  const table = $("[data-table]");
  if (table) {
    const search = $("[data-filter]");
    const scopes = $$("[data-scope]");
    let scope = "all";
    const apply = () => {
      const q = (search.value || "").trim().toLowerCase();
      let shown = 0;
      $$("[data-row-item]", table).forEach((tr) => {
        const okScope = scope === "all" || (scope === "online" ? tr.dataset.online === "1"
          : scope === "idle" ? tr.dataset.idle === "1" : tr.dataset.breadth === scope);
        const ok = okScope && (!q || tr.dataset.text.includes(q));
        tr.hidden = !ok;
        if (ok) shown++;
      });
      const none = $("[data-no-match]");
      if (none) none.hidden = shown > 0;
      if (bulk && bulk.sync) bulk.sync();
    };
    search.addEventListener("input", apply);
    scopes.forEach((b) => b.addEventListener("click", () => {
      scope = b.dataset.scope;
      scopes.forEach((x) => x.setAttribute("aria-pressed", String(x === b)));
      apply();
    }));
  }

  /* ---------------------------------------------------------------- builder */
  const form = $("[data-builder]");
  const policyNode = $("#policy-data");
  if (!form || !policyNode) return;
  const policy = JSON.parse(policyNode.textContent);
  const editMode = form.dataset.mode === "edit";
  const list = $("[data-targets]", form);
  const tpl = $("#row-template");
  const addBtn = $("[data-add]", form);
  const internet = $("[data-internet]", form);
  const everything = $("[data-everything]", form);
  const presetField = $("[data-preset-field]", form);
  const amount = $("[data-amount]", form);
  const units = $$("[data-unit]", form);
  const quick = $$("[data-quick] [data-hours]", form);
  let applyingPreset = false;

  function rows() { return $$("[data-row]", list); }

  function wireRow(row) {
    const proto = $("[name=t_proto]", row);
    const ports = $("[name=t_ports]", row);
    const addr = $("[name=t_addr]", row);
    // readonly, not disabled: a disabled field is not submitted, and the rows' fields are
    // paired by position on the server
    const syncPorts = () => {
      const all = proto.value === "all";
      ports.readOnly = all;
      ports.setAttribute("aria-disabled", String(all));
      if (all) ports.value = "";
    };
    proto.addEventListener("change", syncPorts);
    addr.addEventListener("blur", () => {
      const v = addr.value.trim();
      addr.classList.toggle("invalid", !!v && !IPV4.test(v));
    });
    ports.addEventListener("blur", () => {
      const v = ports.value.trim();
      ports.classList.toggle("invalid", !!v && !PORTS.test(v));
    });
    $("[data-remove]", row).addEventListener("click", () => {
      if (rows().length > 1) row.remove();
      else $$("input", row).forEach((i) => { i.value = ""; i.classList.remove("invalid"); });
      touched();
    });
  }

  function addRow(values) {
    if (rows().length >= policy.maxTargets) return null;
    const row = tpl.content.firstElementChild.cloneNode(true);
    if (values) {
      $("[name=t_addr]", row).value = values.address || "";
      $("[name=t_proto]", row).value = values.proto || "tcp";
      $("[name=t_ports]", row).value = values.ports || "";
      $("[name=t_name]", row).value = values.name || "";
      $("[name=t_ports]", row).readOnly = (values.proto || "tcp") === "all";
    }
    list.append(row);
    wireRow(row);
    return row;
  }

  function readTargets() {
    return rows().map((row) => ({
      address: $("[name=t_addr]", row).value.trim(),
      proto: $("[name=t_proto]", row).value,
      ports: $("[name=t_ports]", row).value.trim(),
      name: $("[name=t_name]", row).value.trim().toLowerCase(),
    })).filter((t) => t.address || t.ports || t.name);
  }

  function breadthOf(targets) {
    if (everything && everything.checked) return "full";
    if (internet && internet.checked) return "full";
    const valid = targets.filter((t) => IPV4.test(t.address) && inScope(t.address));
    if (!valid.length) return "none";
    const portCount = (p) => p.replace(/\s*-\s*/g, "-").split(/[,\s]+/).filter(Boolean).reduce((n, item) => {
      const [a, b] = item.split("-").map((x) => parseInt(x, 10));
      return n + (Number.isFinite(b) ? b - a + 1 : 1);
    }, 0);
    if (valid.some((t) => (t.address.includes("/") && !t.address.endsWith("/32")) || t.proto === "all" || !t.ports)) return "wide";
    // ports are added up per address across lines, as on the server
    const perHost = {};
    valid.forEach((t) => {
      const host = t.address.replace(/\/32$/, "");
      perHost[host] = (perHost[host] || 0) + portCount(t.ports) * (t.proto === "tcp+udp" ? 2 : 1);
    });
    const wide = Object.values(perHost).some((n) => n > 100);
    return wide ? "wide" : "narrow";
  }

  function ipToInt(ip) { return ip.split(".").reduce((n, o) => n * 256 + parseInt(o, 10), 0); }
  function range(cidr) {
    const [ip, bits] = cidr.split("/");
    const size = 2 ** (32 - (bits === undefined ? 32 : parseInt(bits, 10)));
    const start = Math.floor(ipToInt(ip) / size) * size;
    return [start, start + size - 1];
  }
  function inScope(addr) {
    const [a, b] = range(addr);
    return policy.networks.some((n) => { const [s, e] = range(n); return a >= s && b <= e; });
  }

  function describe(t) {
    const addr = t.address.endsWith("/32") ? t.address.slice(0, -3) : t.address;
    const bits = [addr];
    if (t.proto === "all") bits.push("mọi cổng");
    else bits.push(t.ports ? `${PROTO_LABEL[t.proto]} ${t.ports.replace(/\s+/g, "").replace(/,/g, ", ")}` : `${PROTO_LABEL[t.proto]} mọi cổng`);
    // an address with an official name is answered by it for everyone (as on the server)
    const official = t.name ? null : Object.keys(policy.names || {}).sort().find((n) => policy.names[n] === addr);
    if (t.name || official) bits.push(t.name || official);
    return bits.join(" · ");
  }

  function hours() {
    const n = parseInt(amount ? amount.value : "0", 10) || 0;
    const unit = (units.find((u) => u.checked) || {}).value || "d";
    return unit === "h" ? n : n * 24;
  }

  function setHours(h) {
    if (!amount) return;
    const useDays = h % 24 === 0;
    amount.value = useDays ? h / 24 : h;
    units.forEach((u) => { u.checked = u.value === (useDays ? "d" : "h"); });
  }

  function render() {
    const targets = readTargets();
    const b = breadthOf(targets);
    const gauge = $("[data-gauge]");
    if (gauge) gauge.dataset.breadth = b;
    const label = $("[data-breadth-label]");
    if (label) label.textContent = everything && everything.checked ? "Toàn quyền" : BREADTH_LABEL[b];
    const maxH = b === "none" ? policy.maxHours.narrow : policy.maxHours[b];
    const limit = $("[data-breadth-limit]");
    if (limit) limit.textContent = b === "none" ? "" : `dùng tối đa ${formatDuration(maxH)}`;

    const reach = $("[data-reach]");
    if (reach) {
      reach.replaceChildren();
      const items = [];
      if (everything && everything.checked) items.push(["circle-check", "Mọi địa chỉ, mọi cổng; Internet đi qua VPN", ""]);
      else {
        targets.filter((t) => IPV4.test(t.address)).forEach((t) => items.push(inScope(t.address)
          ? ["circle-check", describe(t), ""]
          : ["triangle-alert", `${describe(t)}: ngoài phạm vi được mở, sẽ bị từ chối`, "outside"]));
        if (internet && internet.checked) items.push(["globe", "Internet đi qua VPN", "inet"]);
      }
      if (!items.length) items.push(["info", "Chưa có địa chỉ nào.", "blocked"]);
      else if (!(everything && everything.checked)) items.push(["ban", "Mọi nơi khác: bị chặn", "blocked"]);
      items.forEach(([ic, text, cls]) => reach.append(el("li", cls ? { class: cls } : {}, [iconNode(ic, "sm"), el("span", {}, [text])])));
    }

    const inet = $("[data-inet]");
    if (inet) inet.textContent = (internet && internet.checked) || (everything && everything.checked) ? "Qua VPN" : "Đường riêng của máy";
    if (list) list.hidden = !!(everything && everything.checked);
    if (addBtn) addBtn.hidden = !!(everything && everything.checked) || rows().length >= policy.maxTargets;

    if (!amount) return;
    const h = hours();
    quick.forEach((c) => {
      const ch = parseInt(c.dataset.hours, 10);
      c.disabled = ch > maxH;
      c.setAttribute("aria-pressed", String(ch === h));
    });
    const note = $("[data-limit-note]");
    const over = h > maxH;
    const tooShort = h < policy.minHours;
    note.classList.toggle("over", over || tooShort);
    $("span", note).textContent = tooShort ? `Thời hạn ít nhất ${policy.minHours} giờ.`
      : over ? `Phạm vi ${BREADTH_LABEL[b].toLowerCase()} dùng được tối đa ${formatDuration(maxH)}: giảm thời hạn hoặc thu hẹp quyền.`
      : `Phạm vi ${b === "none" ? "hẹp" : BREADTH_LABEL[b].toLowerCase()} dùng được tối đa ${formatDuration(maxH)}.`;
    const exp = $("[data-expiry]");
    if (exp) exp.textContent = h > 0 ? formatDate(new Date(Date.now() + h * 3600 * 1000)) : "–";
  }

  function touched() {
    if (!applyingPreset && presetField && presetField.value) {
      presetField.value = "";
      $$("[data-preset]", form).forEach((b) => b.setAttribute("aria-pressed", "false"));
    }
    render();
  }

  function applyPreset(p) {
    applyingPreset = true;
    rows().forEach((r) => r.remove());
    (p.targets.length ? p.targets : [{}]).forEach((t) => addRow(t));
    if (internet) internet.checked = !!p.internet;
    if (everything) everything.checked = !!p.everything;
    if (!editMode) setHours(p.hours);
    presetField.value = p.id;
    $$("[data-preset]", form).forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.preset === p.id)));
    render();
    applyingPreset = false;
    const first = $("[name=t_addr]", list);
    if (first && !p.everything && !first.value) first.focus();
  }

  rows().forEach(wireRow);
  if (addBtn) addBtn.addEventListener("click", () => { const r = addRow(); if (r) $("[name=t_addr]", r).focus(); touched(); });
  $$("[data-preset]", form).forEach((b) => b.addEventListener("click", () => {
    const p = policy.presets.find((x) => x.id === b.dataset.preset);
    if (p) applyPreset(p);
  }));
  quick.forEach((c) => c.addEventListener("click", () => { setHours(parseInt(c.dataset.hours, 10)); render(); }));
  const accessField = (t) => t.closest("[data-row]") || t.matches("[data-internet], [data-everything]");
  form.addEventListener("input", (e) => (accessField(e.target) ? touched() : render()));
  form.addEventListener("change", (e) => (accessField(e.target) ? touched() : render()));
  render();
})();
