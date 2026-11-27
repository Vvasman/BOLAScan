"""BloodHound-style attack-path graph.

Emits a self-contained interactive HTML (cytoscape.js) showing identities,
endpoints and the access-control edges between them. Attacker role -> endpoint
(colored by verdict) -> affected victim role. Click a node to isolate its paths.
Reads the latest run's findings from the store; nothing is sent anywhere.
"""
from __future__ import annotations

import json
from typing import Any

from ..store import Store

VERDICT_COLOR = {"confirmed": "#e5484d", "needs_validation": "#f5a623"}
LEVEL_COLOR = [(100, "#e5484d"), (10, "#4c6ef5"), (0, "#8b8f98")]


def _role_color(level: int) -> str:
    for threshold, color in LEVEL_COLOR:
        if level >= threshold:
            return color
    return "#8b8f98"


def build_graph(min_score: float = 0.3, target: str = None) -> dict:
    store = Store.latest(target=target)
    target = store.get_meta("target") or ""
    roles = {r["name"]: r for r in store.roles()}
    rows = store.db.execute(
        "SELECT * FROM findings WHERE verdict!='rejected' AND score>=? ORDER BY score DESC",
        (min_score,)).fetchall()

    nodes: dict[str, dict] = {}
    edges: list[dict] = []

    def add_role(name: str):
        if name in nodes:
            return
        r = roles.get(name)
        lvl = r["level"] if r else 0
        nodes[name] = {"data": {"id": name, "label": name,
                                "kind": "role", "level": lvl,
                                "color": _role_color(lvl)}}

    for f in rows:
        detail = json.loads(f["detail"] or "{}")
        ep_sig = detail.get("intended_control", "").replace("authorization on ", "") or f["title"]
        ep_id = "ep::" + ep_sig
        attacker, victim = f["attacker"], f["victim"]
        add_role(attacker)
        add_role(victim)
        if ep_id not in nodes:
            nodes[ep_id] = {"data": {"id": ep_id, "label": ep_sig,
                                     "kind": "endpoint", "color": "#2b2f36"}}
        edges.append({"data": {
            "id": f"{f['fingerprint']}-a", "source": attacker, "target": ep_id,
            "verdict": f["verdict"], "label": detail.get("variant", ""),
            "cwe": f["cwe"], "color": VERDICT_COLOR.get(f["verdict"], "#888"),
            "fingerprint": f["fingerprint"],
            "observed": detail.get("observed_result", ""),
        }})
        edges.append({"data": {
            "id": f"{f['fingerprint']}-v", "source": ep_id, "target": victim,
            "verdict": f["verdict"], "label": "exposes",
            "color": VERDICT_COLOR.get(f["verdict"], "#888"),
            "fingerprint": f["fingerprint"],
        }})

    return {"target": target, "elements": list(nodes.values()) + edges,
            "counts": {"roles": sum(1 for n in nodes.values() if n["data"]["kind"] == "role"),
                       "endpoints": sum(1 for n in nodes.values() if n["data"]["kind"] == "endpoint"),
                       "edges": len(edges) // 2}}


HTML = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>BOLAScan — Attack Paths</title>
<script src="https://cdnjs.cloudflare.com/ajax/libs/cytoscape/3.30.2/cytoscape.min.js"></script>
<style>
  :root { --bg:#0f1115; --panel:#171a21; --fg:#e6e8eb; --muted:#9aa0aa; }
  * { box-sizing:border-box; }
  body { margin:0; background:var(--bg); color:var(--fg);
         font:14px/1.5 -apple-system,Segoe UI,Roboto,sans-serif; }
  header { padding:12px 16px; background:var(--panel); border-bottom:1px solid #262a33;
           display:flex; gap:16px; align-items:baseline; flex-wrap:wrap; }
  header h1 { font-size:16px; margin:0; }
  header .muted { color:var(--muted); }
  #cy { width:100vw; height:calc(100vh - 110px); }
  .legend { display:flex; gap:14px; padding:8px 16px; background:var(--panel);
            border-bottom:1px solid #262a33; flex-wrap:wrap; font-size:12px; }
  .legend span { display:inline-flex; align-items:center; gap:6px; }
  .dot { width:12px; height:12px; border-radius:50%; display:inline-block; }
  .line { width:18px; height:3px; display:inline-block; border-radius:2px; }
  #info { position:fixed; right:12px; bottom:12px; max-width:380px; background:var(--panel);
          border:1px solid #2b303a; border-radius:8px; padding:12px; font-size:12px;
          display:none; box-shadow:0 6px 24px rgba(0,0,0,.4); }
  #info code { color:#8ab4f8; }
</style></head>
<body>
<header>
  <h1>BOLAScan · Attack Paths</h1>
  <span class="muted" id="meta"></span>
</header>
<div class="legend">
  <span><i class="dot" style="background:#e5484d"></i> admin / high-priv</span>
  <span><i class="dot" style="background:#4c6ef5"></i> user</span>
  <span><i class="dot" style="background:#8b8f98"></i> anon</span>
  <span><i class="dot" style="background:#2b2f36;border:1px solid #555"></i> endpoint</span>
  <span><i class="line" style="background:#e5484d"></i> confirmed</span>
  <span><i class="line" style="background:#f5a623"></i> needs-validation</span>
</div>
<div id="cy"></div>
<div id="info"></div>
<script>
const DATA = __DATA__;
document.getElementById('meta').textContent =
  DATA.target + ' — ' + DATA.counts.roles + ' identities, ' +
  DATA.counts.endpoints + ' endpoints, ' + DATA.counts.edges + ' access paths';
const cy = cytoscape({
  container: document.getElementById('cy'),
  elements: DATA.elements,
  style: [
    { selector: 'node[kind="role"]', style: {
        'background-color':'data(color)', 'label':'data(label)', 'color':'#fff',
        'text-valign':'center','text-halign':'center','font-weight':'bold',
        'width':46,'height':46,'font-size':12 } },
    { selector: 'node[kind="endpoint"]', style: {
        'background-color':'data(color)','shape':'round-rectangle','label':'data(label)',
        'color':'#cfd3da','font-size':10,'text-wrap':'wrap','text-max-width':150,
        'width':170,'height':34,'border-width':1,'border-color':'#3a3f4a',
        'text-valign':'center' } },
    { selector: 'edge', style: {
        'width':2,'line-color':'data(color)','target-arrow-color':'data(color)',
        'target-arrow-shape':'triangle','curve-style':'bezier','label':'data(label)',
        'font-size':9,'color':'#9aa0aa','text-rotation':'autorotate' } },
    { selector: '.faded', style: { 'opacity':0.12 } },
    { selector: '.hi', style: { 'opacity':1, 'width':4 } },
  ],
  layout: { name:'breadthfirst', directed:true, spacingFactor:1.3, padding:30 },
});
cy.on('tap','node', e => {
  const n = e.target;
  const hood = n.closedNeighborhood().union(n.connectedEdges().connectedNodes());
  cy.elements().addClass('faded');
  hood.removeClass('faded').addClass('hi');
  const info = document.getElementById('info'); info.style.display='block';
  info.innerHTML = '<b>'+n.data('label')+'</b><br>'+
    n.connectedEdges().map(ed=>ed.data('observed')?('<code>'+ed.data('cwe')+'</code> '+ed.data('observed')):'')
     .filter(Boolean).join('<br>');
});
cy.on('tap', e => { if(e.target===cy){ cy.elements().removeClass('faded hi');
  document.getElementById('info').style.display='none'; } });
</script>
</body></html>"""


def render_graph_html(min_score: float = 0.3, target: str = None) -> str:
    data = build_graph(min_score, target)
    return HTML.replace("__DATA__", json.dumps(data))
