# SPDX-License-Identifier: AGPL-3.0-only
"""Read-only merged projection of desktop preferences and acknowledged policy state."""
import functools
from .filters import Filters
from .preferences import learned_plan


@functools.lru_cache(maxsize=1)
def imported(text):
    return sorted(Filters(custom=text).direct_apps)


def entries(panel):
    s, c, t = panel.status, panel.config, panel.t
    def row(key, title, mode, source, active=False, result=None, learned=False, readonly=False):
        return dict(key=key, title=title, mode=mode, source=source, active=active,
                    result=result or t("Saved", "Kayıtlı"), learned=learned, readonly=readonly)

    results = {e['target']:e for e in s.get('items', [])}
    observations = {"tunnel": t("IP via tunnel", "IP tünelde"),
                    "direct": t("IP direct", "IP doğrudan"),
                    "both": t("IP on both paths", "IP iki yolda"),
                    "reset": t("Direct TCP reset", "Doğrudan TCP sıfırlandı")}
    manual = {e['target']:e['mode'] for e in c['rules']}
    for name in sorted(set(manual) | set(c['cached']) | set(results)):
        record = results.get(name, {})
        source = record.get('source')
        mode = manual.get(name, "tunnel" if source == "scope" else "auto")
        kind = (t("Subdomain", "Alt alan") if source == "scope" else
                t("Learned", "Öğrenilen") if name not in manual else t("Site", "Site"))
        verdict = record.get('result')
        result = (t("Partial", "Kısmi") if record.get("partial") else
                  panel.name(verdict) if verdict else None)
        observed = observations.get(record.get("observed"))
        if observed and result:
            result = observed + " · " + result
        yield row(("site", name), name, mode, kind, verdict == "tunnel", result, name not in manual)

    states = {(i["path"], i["match"], i["mode"]):i for i in s.get('applications', []) if 'path' in i}
    names = {"matched":t("Matched","Eşleşti"), "shared":t("Shared group","Ortak grup"),
             "unavailable":t("Unavailable","Kullanılamıyor"), "waiting":t("Waiting","Bekliyor"),
             "conflict":t("Conflict","Çakışma")}
    for path in c["apps"]:
        choice = c['app_choices'].get(path, {})
        match, mode = choice.get("match", "path"), choice.get("mode", "tunnel")
        entry = states.get((path, match, mode), {})
        kind = t("App · name", "Uyg. · ad") if match == "name" else t("App · path", "Uyg. · yol")
        yield row(("app", path), path, mode, kind, bool(entry.get('count')), names.get(entry.get('state')))
    direct_names = imported(c["custom"])
    for path, action in learned_plan(c, direct_names):
        entry = states.get((path, "path", "tunnel"), {}) if action == "tunnel" else {}
        result = {"direct": t("Excluded", "İstisna"), "manual": t("Manual rule", "Elle eklenen kural"),
                  "limit": t("Rule limit", "Kural sınırı")}.get(action, names.get(entry.get("state")))
        if action == "tunnel" and (not c['app_mode'] or c['game']):
            entry, result = {}, t("Routing off", "Yönlendirme kapalı")
        yield row(("learned_app", path), path, "direct" if action == "direct" else "tunnel",
                  t("Learned · path", "Öğrenilen · yol"), bool(entry.get("count")), result, learned=True)
    for name in direct_names:
        state = states.get(("/" + name, "name", "direct"), {})
        yield row(("list", name), name, "direct", t("Filter list", "Filtre listesi"),
                  bool(state.get('count')), names.get(state.get('state')), readonly=True)


def grouped(rows, t):
    """Pair base + www for display only. Keep each action bound to one identity."""
    sites = {r["title"]: r for r in rows if r["key"][0] == "site"}
    pairs = {base: (r, sites["www." + base]) for base, r in sites.items()
             if "." in base and not base.startswith("www.") and "www." + base in sites}
    for r in rows:
        name = r["title"]
        if r["key"][0] != "site":
            yield r
        elif name in pairs:
            pair = pairs[name]
            other = pair[1]
            active = any(i["active"] for i in pair)
            yield dict(r, title=name + " (+ www)", pair=pair, active=active,
                       source=r["source"] if r["source"] == other["source"] else t("Two sources", "İki kaynak"),
                       mode=r["mode"] if r["mode"] == other["mode"] else "mixed",
                       result=r["result"] if r["result"] == other["result"] else t("Mixed", "Farklı"))
        elif not (name.startswith("www.") and name[4:] in pairs):
            yield r


def action_target(panel):
    from PyQt5.QtWidgets import QInputDialog
    current = selected(panel)
    if not current or "pair" not in current:
        return current
    names = [r["title"] for r in current["pair"]]
    name, accepted = QInputDialog.getItem(
        panel, panel.t("Choose a site", "Siteyi seçin"),
        panel.t("Apply only to", "Yalnızca bu adres için uygula"), names, 0, False)
    if not accepted or name not in names or panel.status["state"] not in ("offline", "ready"):
        return None
    # A status refresh during the dialog may replace the underlying row.
    now = selected(panel)
    if not now or now.get("pair") != current["pair"]:
        return None
    return current["pair"][names.index(name)]


def refresh(panel):
    t, table = panel.t, panel.learned_view
    previous = selected(panel)
    query = panel.learned_search.text().strip().casefold()
    page = panel.route_filter.currentIndex()
    raw = list(entries(panel))
    all_rows = list(grouped(raw, t))
    active = sum(row["active"] for row in all_rows)
    matching = [r for r in raw if query in r['title'].casefold() and (
        page == 0 or page == 1 and r['active'] or page == 2 and r['mode'] == "direct"
        or page == 3 and r['learned'])]
    rows = list(grouped(matching, t))
    panel.route_rows = rows
    panel.showing = [r['title'] for r in rows]
    table.setRowCount(len(rows))
    table.empty.setText(t("No matching routes.", "Eşleşen yol yok.") if page or query else
                        t("Your sites, apps and learned routes will appear here.",
                          "Siteleriniz, uygulamalarınız ve öğrenilen yollar burada görünür."))
    table.empty.setVisible(not rows)
    keep = None
    for index, item in enumerate(rows):
        for column, value in enumerate((item['title'], item['source'], panel.name(item['mode']), item['result'])):
            panel.put(table, index, column, value)
        if item["key"][0] == "site":
            detail = "\n".join(r["title"] + " · " + r["result"] for r in item.get("pair", [item]))
            table.item(index, 3).setToolTip(detail + "\n" + t(
                "IP observations cover 30 seconds of TCP/UDP port 443. Shared addresses cannot prove site access.",
                "IP gözlemi son 30 saniyedeki TCP/UDP 443 trafiğini kapsar. Ortak IP site erişimini kanıtlamaz."))
        if previous and previous['key'] == item['key']:
            keep = index
    if keep is None:
        table.clearSelection()
    else:
        table.selectRow(keep)
    dns = panel.status.get('dns', {})
    panel.dns_state.setText(t("Active", "Etkin") + f" {active}/{len(all_rows)}" +
                            ("  ·  " + t("Blocked", "Engellenen") + f" {dns.get('blocked',0)}" if dns else ""))
    panel.dns_state.setToolTip(t("DNS requests", "DNS sorguları") + f" {dns.get('seen', 0)}"
                               if dns else t("DNS observer off", "DNS izleme kapalı"))
    panel.enable_learned()


def selected(panel):
    idx = panel.learned_view.currentRow()
    if panel.learned_view.selectedItems() and 0 <= idx < len(panel.route_rows):
        return panel.route_rows[idx]
    return None


def shortcuts(panel):
    from PyQt5 import QtCore as C, QtGui as G, QtWidgets as W
    search = panel.learned_search
    search.setClearButtonEnabled(True)

    def focus():
        panel.tabs.setCurrentIndex(3)
        search.setFocus()
        search.selectAll()

    def first():
        if panel.route_rows:
            panel.learned_view.setCurrentCell(0, 0)
            panel.learned_view.selectRow(0)
            panel.learned_view.setFocus()

    panel.find_route = W.QShortcut(G.QKeySequence.Find, panel, activated=focus)
    panel.clear_route = W.QShortcut(G.QKeySequence('Esc'), search, activated=search.clear,
                                   context=C.Qt.WidgetShortcut)
    search.returnPressed.connect(first)


def detail(panel, item):
    widget = panel.route_detail
    if not item:
        widget.clear()
        widget.setToolTip('')
        widget.hide()
        return
    rows = item.get('pair', [item])
    info = ['  ·  '.join([r['title'], r['source'], panel.name(r['mode']), r['result']])
            for r in rows]
    widget.setToolTip('\n'.join(info).replace('&', '&amp;').replace('<', '&lt;'))
    width = max(280, panel.learned_view.viewport().width() - 8)
    from PyQt5.QtCore import Qt
    widget.setText('\n'.join(widget.fontMetrics().elidedText(line, Qt.ElideMiddle, width) for line in info))
    widget.show()
