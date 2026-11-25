"""DuckDB index of a UIGraph (docs/graph/report.md 6.7). Rows are keyed by apk and the string id,
never by the rustworkx integer index (indices are reused after removal: gotcha 1)."""
from __future__ import annotations


import duckdb

from .graph import UIGraph, app_roots

SCHEMA = """
CREATE TABLE IF NOT EXISTS methods (apk VARCHAR, id VARCHAR, cls VARCHAR, key BIGINT,
    origin VARCHAR, label VARCHAR, routes VARCHAR[], original VARCHAR, is_composable BOOLEAN,
    truth_origin VARCHAR);
CREATE TABLE IF NOT EXISTS widgets (apk VARCHAR, id VARCHAR, method VARCHAR, idx INTEGER,
    name VARCHAR, role VARCHAR, key BIGINT, callee VARCHAR, text VARCHAR[], handlers VARCHAR[],
    origin VARCHAR, original_callee VARCHAR);
CREATE TABLE IF NOT EXISTS edges (apk VARCHAR, src VARCHAR, dst VARCHAR, kind VARCHAR,
    seq INTEGER, args VARCHAR[]);
CREATE TABLE IF NOT EXISTS roots (apk VARCHAR, id VARCHAR);
CREATE OR REPLACE VIEW app_nodes AS
    SELECT apk, id, 'method' AS type, label AS name, cls, original FROM methods WHERE origin = 'app'
    UNION ALL
    SELECT apk, id, 'widget' AS type, name, NULL AS cls, original_callee FROM widgets
    WHERE origin = 'app';
"""


def to_duckdb(G: UIGraph, path: str) -> dict:
    g, apk = G.g, G.g.attrs["apk"]
    con = duckdb.connect(path)
    con.execute(SCHEMA)
    for t in ("methods", "widgets", "edges", "roots"):
        con.execute(f"DELETE FROM {t} WHERE apk = ?", [apk])     # re-run replaces this apk
    methods, widgets = [], []
    for i in g.node_indices():
        d = g[i]
        if d["type"] == "method":
            methods.append((apk, d["id"], d["cls"], d.get("key"), d["origin"], d.get("label"),
                            d.get("routes"), d.get("original"), d.get("is_composable"),
                            d.get("truth_origin")))
        else:
            widgets.append((apk, d["id"], d["method"], d["idx"], d["name"], d.get("role"),
                            d.get("key"), d.get("callee"), d.get("text"), d.get("handlers"),
                            d["origin"], d.get("original_callee")))
    edges = [(apk, g[u]["id"], g[v]["id"], e["kind"], e["seq"], e.get("args"))
             for u, v, e in g.weighted_edge_list()]
    roots = [(apk, g[r]["id"]) for r in app_roots(G)]
    con.executemany("INSERT INTO methods VALUES (?,?,?,?,?,?,?,?,?,?)", methods)
    con.executemany("INSERT INTO widgets VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", widgets)
    con.executemany("INSERT INTO edges VALUES (?,?,?,?,?,?)", edges)
    con.executemany("INSERT INTO roots VALUES (?,?)", roots)
    counts = {t: con.execute(f"SELECT count(*) FROM {t} WHERE apk = ?", [apk]).fetchone()[0]
              for t in ("methods", "widgets", "edges", "roots", "app_nodes")}
    con.close()
    return counts
