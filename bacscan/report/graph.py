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


def _verdict_rank(v: str) -> int:
    return {"confirmed": 2, "needs_validation": 1}.get(v, 0)


def build_graph(min_score: float = 0.3, target: str = None) -> dict:
    store = Store.latest(target=target)
    target = store.get_meta("target") or ""
    roles = {r["name"]: r for r in store.roles()}
    rows = store.db.execute(
        "SELECT * FROM findings WHERE verdict!='rejected' AND score>=? ORDER BY score DESC",
        (min_score,)).fetchall()

    nodes: dict[str, dict] = {}
    # one logical segment per ORDERED pair; later folded into one (optionally
    # bidirectional) edge per UNORDERED pair so back-and-forth lines collapse.
    segs: dict[tuple[str, str], dict] = {}

    def add_role(name: str):
        if name in nodes:
            return
        r = roles.get(name)
        lvl = r["level"] if r else 0
        nodes[name] = {"data": {"id": name, "label": name,
                                "kind": "role", "level": lvl,
                                "color": _role_color(lvl)}}

    def add_seg(src: str, dst: str, *, verdict: str, family: str = "",
                cwe: str = "", observed: str = "", fp: str = ""):
        s = segs.get((src, dst))
        if s is None:
            s = segs[(src, dst)] = {"families": set(), "verdict": "",
                                    "cwes": set(), "observed": [], "fps": []}
        if family:
            s["families"].add(family)
        if _verdict_rank(verdict) > _verdict_rank(s["verdict"]):
            s["verdict"] = verdict
        if cwe:
            s["cwes"].add(cwe)
        if observed:
            s["observed"].append(observed)
        if fp:
            s["fps"].append(fp)

    for f in rows:
        detail = json.loads(f["detail"] or "{}")
        ep_sig = detail.get("intended_control", "").replace("authorization on ", "") or f["title"]
        ep_id = "ep::" + ep_sig
        attacker, victim = f["attacker"], f["victim"]
        add_role(attacker)
        if ep_id not in nodes:
            nodes[ep_id] = {"data": {"id": ep_id, "label": ep_sig,
                                     "kind": "endpoint", "color": "#2b2f36"}}
        fam = detail.get("variant", "")
        obs = detail.get("observed_result", "")
        # attacker --(attack family)--> endpoint --> victim : one path through the endpoint
        add_seg(attacker, ep_id, verdict=f["verdict"], family=fam,
                cwe=f["cwe"], observed=obs, fp=f["fingerprint"])
        # some findings (e.g. permissive CORS) have no concrete victim role — the
        # placeholder "-" would draw a meaningless node, so stop at the endpoint.
        if victim and victim not in ("-", "*"):
            add_role(victim)
            add_seg(ep_id, victim, verdict=f["verdict"], cwe=f["cwe"], fp=f["fingerprint"])

    # fold ordered segments into one edge per unordered pair (bidirectional when
    # both directions were seen — a single component, not two parallel lines)
    edges: list[dict] = []
    done: set[frozenset] = set()
    eid = 0
    for (src, dst), s in segs.items():
        key = frozenset((src, dst))
        if key in done:
            continue
        done.add(key)
        rev = segs.get((dst, src))
        bidir = rev is not None and src != dst
        fams = set(s["families"]) | (set(rev["families"]) if rev else set())
        cwes = set(s["cwes"]) | (set(rev["cwes"]) if rev else set())
        observed = s["observed"] + (rev["observed"] if rev else [])
        fps = s["fps"] + (rev["fps"] if rev else [])
        verdict = s["verdict"]
        if rev and _verdict_rank(rev["verdict"]) > _verdict_rank(verdict):
            verdict = rev["verdict"]
        eid += 1
        edges.append({"data": {
            "id": f"e{eid}", "source": src, "target": dst,
            "verdict": verdict, "label": ", ".join(sorted(fams)),
            "cwe": ", ".join(sorted(cwes)),
            "color": VERDICT_COLOR.get(verdict, "#888"),
            "bidir": 1 if bidir else 0,
            "observed": " · ".join(dict.fromkeys(observed)),
            "fingerprint": fps[0] if fps else "",
        }})

    return {"target": target, "elements": list(nodes.values()) + edges,
            "counts": {"roles": sum(1 for n in nodes.values() if n["data"]["kind"] == "role"),
                       "endpoints": sum(1 for n in nodes.values() if n["data"]["kind"] == "endpoint"),
                       "edges": len(rows)}}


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
  .bar { display:flex; gap:10px; padding:8px 16px; background:var(--panel);
         border-bottom:1px solid #262a33; flex-wrap:wrap; font-size:12px; align-items:center; }
  .bar .sp { flex:1; }
  .legend { display:inline-flex; align-items:center; gap:6px; margin-right:10px; }
  .dot { width:12px; height:12px; border-radius:50%; display:inline-block; }
  .line { width:18px; height:3px; display:inline-block; border-radius:2px; }
  button { background:#21262d; color:#e6e8eb; border:1px solid #30363d; border-radius:6px;
           padding:5px 11px; font-size:12px; cursor:pointer; }
  button:hover { background:#2b313a; border-color:#3d444d; }
  button.on { background:#2f3845; border-color:#4c6ef5; }
  label.tog { display:inline-flex; gap:6px; align-items:center; cursor:pointer; color:var(--muted); }
  #cy { width:100vw; height:calc(100vh - 150px); cursor:grab; }
  #cy:active { cursor:grabbing; }
  #hint { position:fixed; left:12px; bottom:12px; color:#6b7280; font-size:11px; pointer-events:none; }
  #info { position:fixed; right:12px; bottom:12px; max-width:420px; background:var(--panel);
          border:1px solid #2b303a; border-radius:8px; padding:12px; font-size:12px;
          display:none; box-shadow:0 6px 24px rgba(0,0,0,.4); max-height:60vh; overflow:auto; }
  #info code { color:#8ab4f8; }
  #info .ttl { font-size:13px; font-weight:700; margin-bottom:6px; }
  #info .ev { margin:6px 0; padding-left:8px; border-left:2px solid #30363d; color:#c0c6d0; }
</style></head>
<body>
<header>
  <h1>BOLAScan · Attack Paths</h1>
  <span class="muted" id="meta"></span>
</header>
<div class="bar">
  <span class="legend"><i class="dot" style="background:#e5484d"></i> admin / high-priv</span>
  <span class="legend"><i class="dot" style="background:#4c6ef5"></i> user</span>
  <span class="legend"><i class="dot" style="background:#8b8f98"></i> anon</span>
  <span class="legend"><i class="dot" style="background:#2b2f36;border:1px solid #555"></i> endpoint</span>
  <span class="legend"><i class="line" style="background:#e5484d"></i> confirmed</span>
  <span class="legend"><i class="line" style="background:#f5a623"></i> needs-validation</span>
  <span class="sp"></span>
  <button id="bForce">Spread out</button>
  <button id="bRows" class="on">Rows</button>
  <button id="bFit">Fit</button>
  <label class="tog"><input type="checkbox" id="cLabels"> always show labels</label>
  <label class="tog"><input type="checkbox" id="cConf"> confirmed only</label>
</div>
<div id="cy"></div>
<div id="hint">drag nodes to rearrange · scroll to zoom · click a node to isolate its paths · hover an edge for its attack</div>
<div id="info"></div>
<script>
const DATA = __DATA__;
document.getElementById('meta').textContent =
  DATA.target + ' — ' + DATA.counts.roles + ' identities, ' +
  DATA.counts.endpoints + ' endpoints, ' + DATA.counts.edges + ' access paths';

const LAYOUTS = {
  force: { name:'cose', idealEdgeLength:220, nodeRepulsion:900000, nodeOverlap:40,
           gravity:0.15, componentSpacing:260, numIter:2500, padding:60,
           nodeDimensionsIncludeLabels:true, randomize:true, animate:false },
  rows:  { name:'breadthfirst', directed:false, spacingFactor:2.2, padding:50,
           avoidOverlap:true, nodeDimensionsIncludeLabels:true, circle:false },
};

const cy = cytoscape({
  container: document.getElementById('cy'),
  elements: DATA.elements,
  wheelSensitivity: 0.25,
  style: [
    { selector: 'node[kind="role"]', style: {
        'background-color':'data(color)', 'label':'data(label)', 'color':'#fff',
        'text-valign':'center','text-halign':'center','font-weight':'bold',
        'width':54,'height':54,'font-size':13,
        'text-outline-color':'#0b0d11','text-outline-width':2 } },
    { selector: 'node[kind="endpoint"]', style: {
        'background-color':'#20242c','shape':'round-rectangle','label':'data(label)',
        'color':'#dfe3ea','font-size':12,'text-wrap':'wrap','text-max-width':190,
        'width':210,'height':42,'border-width':1,'border-color':'#39404b',
        'text-valign':'center','padding':'6px' } },
    { selector: 'edge', style: {
        'width':2.5,'line-color':'data(color)','target-arrow-color':'data(color)',
        'target-arrow-shape':'triangle','curve-style':'bezier','arrow-scale':1.1,
        'font-size':11,'color':'#cfd4dd','text-rotation':'autorotate','label':'',
        'text-background-color':'#0f1115','text-background-opacity':0.9,
        'text-background-padding':3 } },
    { selector: 'edge[verdict="confirmed"]', style: { 'width':3.5 } },
    { selector: 'edge[bidir=1]', style: {
        'source-arrow-shape':'triangle','source-arrow-color':'data(color)' } },
    { selector: 'edge.lbl', style: { 'label':'data(label)' } },
    { selector: '.faded', style: { 'opacity':0.08 } },
    { selector: 'node.hi', style: { 'opacity':1 } },
    { selector: 'edge.hi', style: { 'opacity':1, 'width':5, 'label':'data(label)' } },
  ],
  layout: LAYOUTS.rows,
});

function runLayout(name, btn){
  document.querySelectorAll('.bar button.on').forEach(b=>b.classList.remove('on'));
  if(btn) btn.classList.add('on');
  cy.layout(LAYOUTS[name]).run();
}
document.getElementById('bForce').onclick = e => runLayout('force', e.target);
document.getElementById('bRows').onclick  = e => runLayout('rows',  e.target);
document.getElementById('bFit').onclick   = () => cy.animate({fit:{padding:50}}, {duration:250});
document.getElementById('cLabels').onchange = e =>
  cy.edges().toggleClass('lbl', e.target.checked);
document.getElementById('cConf').onchange = e => {
  const nv = cy.edges('[verdict="needs_validation"]');
  if(e.target.checked){ nv.hide(); } else { nv.show(); }
};

function focusNode(n, fit){
  const hood = n.closedNeighborhood().union(n.connectedEdges().connectedNodes());
  cy.elements().addClass('faded').removeClass('hi');
  hood.removeClass('faded').addClass('hi');
  const info = document.getElementById('info'); info.style.display='block';
  const evs = n.connectedEdges().map(ed => {
    const fam = ed.data('label')||'access'; const cwe = ed.data('cwe')||'';
    const obs = ed.data('observed')||'';
    return '<div class="ev"><b>'+fam+'</b> '+(cwe?'<code>'+cwe+'</code>':'')+
           (obs?'<br>'+obs:'')+'</div>';
  }).join('');
  info.innerHTML = '<div class="ttl">'+n.data('label')+'</div>'+(evs||'<i>no paths</i>');
  if(fit) cy.animate({fit:{eles:hood, padding:90}}, {duration:300});
}
cy.on('mouseover','edge', e => { if(!e.target.hasClass('faded')) e.target.addClass('lbl'); });
cy.on('mouseout','edge', e => {
  if(!document.getElementById('cLabels').checked && !e.target.hasClass('hi'))
    e.target.removeClass('lbl');
});
cy.on('tap','node', e => focusNode(e.target, false));
cy.on('tap', e => { if(e.target===cy){ cy.elements().removeClass('faded hi lbl');
  if(document.getElementById('cLabels').checked) cy.edges().addClass('lbl');
  document.getElementById('info').style.display='none'; } });
// deep link: #focus=<node id> isolates and zooms to that node's paths (used for docs/screenshots)
cy.ready(() => {
  const m = (location.hash||'').match(/focus=([^&]+)/);
  if(m){ const n = cy.getElementById(decodeURIComponent(m[1]));
         if(n && n.nonempty()) focusNode(n, true); }
});
</script>
</body></html>"""


def render_graph_html(min_score: float = 0.3, target: str = None) -> str:
    data = build_graph(min_score, target)
    return HTML.replace("__DATA__", json.dumps(data))
