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
    manual = {e['target']:e['mode'] for e in c['rules']}
    for name in sorted(set(manual) | set(c['cached']) | set(results)):
        record = results.get(name, {})
        source = record.get('source')
        mode = manual.get(name, "tunnel" if source == "scope" else "auto")
        kind = (t("Subdomain", "Alt alan") if source == "scope" else
                t("Learned", "Öğrenilen") if name not in manual else t("Site", "Site"))
        verdict = record.get('result')
        yield row(("site", name), name, mode, kind, verdict == "tunnel",
                  panel.name(verdict) if verdict else None, name not in manual)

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


def refresh(panel):
    t, table = panel.t, panel.learned_view
    previous = selected(panel)
    query = panel.learned_search.text().strip().casefold()
    page = panel.route_filter.currentIndex()
    rows = [r for r in entries(panel) if query in r['title'].casefold() and (
        page == 0 or page == 1 and r['active'] or page == 2 and r['mode'] == "direct"
        or page == 3 and r['learned'])]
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
        if previous and previous['key'] == item['key']:
            keep = index
    if keep is None:
        table.clearSelection()
    else:
        table.selectRow(keep)
    dns = panel.status.get('dns', {})
    panel.dns_state.setText(t("Blocked", "Engellenen") + f"  {dns.get('blocked',0)} / {dns.get('seen',0)}"
                            if dns else t("DNS observer off", "DNS izleme kapalı"))
    panel.enable_learned()


def selected(panel):
    idx = panel.learned_view.currentRow()
    if panel.learned_view.selectedItems() and 0 <= idx < len(panel.route_rows):
        return panel.route_rows[idx]
    return None
