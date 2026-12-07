"""TPC-H benchmark: seqfilter vs DuckDB on filters from 11 TPC-H queries.

Data: lineitem joined with part, written as pipe-delimited text in two column orders
(the TPC-H order, and an order tuned with `seqfilter --advise`).

    pip install tpchgen-cli duckdb
    python tpch_bench.py            # scale factor 0.1 (142 MB); SF=1 for 1.4 GB
"""
import os
import subprocess
import sys

from common import timed

SF = os.environ.get("SF", "0.1")
DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", f"tpch_sf{SF}")
RUNS = int(os.environ.get("RUNS", "5"))

SPEC = ["l_orderkey", "l_partkey", "l_suppkey", "l_linenumber", "l_quantity", "l_extendedprice",
        "l_discount", "l_tax", "l_returnflag", "l_linestatus", "l_shipdate", "l_commitdate",
        "l_receiptdate", "l_shipinstruct", "l_shipmode", "l_comment", "p_name", "p_mfgr",
        "p_brand", "p_type", "p_size", "p_container", "p_retailprice", "p_comment"]
TUNED_FRONT = ["l_returnflag", "l_shipdate", "p_size", "l_receiptdate", "l_commitdate", "p_brand",
               "l_discount", "l_quantity", "p_type", "p_container", "l_shipmode", "l_shipinstruct"]
TUNED = TUNED_FRONT + [c for c in SPEC if c not in TUNED_FRONT]

Q19 = " OR ".join(
    f"(p_brand = 'Brand#{b}' AND p_container IN ({cont}) AND l_quantity BETWEEN {lo} AND {lo + 10} "
    f"AND p_size BETWEEN 1 AND {sz} AND l_shipmode IN ('AIR', 'AIR REG') "
    f"AND l_shipinstruct = 'DELIVER IN PERSON')"
    for b, cont, lo, sz in [
        ("12", "'SM CASE', 'SM BOX', 'SM PACK', 'SM PKG'", 1, 5),
        ("23", "'MED BAG', 'MED BOX', 'MED PKG', 'MED PACK'", 10, 10),
        ("34", "'LG CASE', 'LG BOX', 'LG PACK', 'LG PKG'", 20, 15)])
QUERIES = {
    "Q1": "l_shipdate <= DATE '1998-09-02'",
    "Q3": "l_shipdate > DATE '1995-03-15'",
    "Q4": "l_commitdate < l_receiptdate",
    "Q6": "l_shipdate >= DATE '1994-01-01' AND l_shipdate < DATE '1995-01-01' "
          "AND l_discount BETWEEN 0.05 AND 0.07 AND l_quantity < 24",
    "Q10": "l_returnflag = 'R'",
    "Q12": "l_shipmode IN ('MAIL', 'SHIP') AND l_commitdate < l_receiptdate AND "
           "l_shipdate < l_commitdate AND l_receiptdate >= DATE '1994-01-01' AND "
           "l_receiptdate < DATE '1995-01-01'",
    "Q14": "l_shipdate >= DATE '1995-09-01' AND l_shipdate < DATE '1995-10-01'",
    "Q2": "p_size = 15 AND p_type LIKE '%BRASS'",
    "Q16": "p_brand <> 'Brand#45' AND p_type NOT LIKE 'MEDIUM POLISHED%' "
           "AND p_size IN (49, 14, 23, 45, 19, 3, 36, 9)",
    "Q17": "p_brand = 'Brand#23' AND p_container = 'MED BOX'",
    "Q19": Q19,
}


def make_data():
    import duckdb
    os.makedirs(DATA, exist_ok=True)
    if not os.path.exists(os.path.join(DATA, "lineitem.tbl")):
        subprocess.run(["tpchgen-cli", "-s", SF, "--tables=lineitem,part", f"--output-dir={DATA}"],
                       check=True)
    con = duckdb.connect()
    con.execute(f"""CREATE TABLE w AS SELECT l.*, p.* EXCLUDE (p_partkey) FROM
        read_csv('{DATA}/lineitem.tbl', delim='|', header=false,
                 names=['{"','".join(SPEC[:16])}','x']) l
        JOIN read_csv('{DATA}/part.tbl', delim='|', header=false,
                 names=['p_partkey','{"','".join(SPEC[16:])}','y']) p ON l.l_partkey = p.p_partkey""")
    paths = {}
    for name, order in (("spec", SPEC), ("tuned", TUNED)):
        path = os.path.join(DATA, f"wide_{name}.txt")
        if not os.path.exists(path):
            con.execute(f"COPY (SELECT {', '.join(order)} FROM w) TO '{path}' "
                        "(DELIMITER '|', HEADER true, QUOTE '')")
        paths[name] = path
    return paths


def duckdb_count(path, where):
    import duckdb
    con = duckdb.connect()
    con.execute("SET threads = 1")
    sql = (f"SELECT count(*) FROM read_csv('{path}', delim='|', header=true, quote='', "
           f"escape='') WHERE {where}")
    con.execute(sql).fetchall()
    import time
    ts = []
    for _ in range(RUNS):
        t0 = time.perf_counter()
        n = con.execute(sql).fetchone()[0]
        ts.append(time.perf_counter() - t0)
    return sorted(ts)[len(ts) // 2], n


def main():
    paths = make_data()
    size = os.path.getsize(paths["spec"]) / 1e6
    print(f"TPC-H SF {SF}: {size:.0f} MB per file; MB/s, median of {RUNS} runs\n")
    print(f"{'query':6s}{'matches':>9s}{'seqfilter':>11s}{'tuned order':>13s}{'DuckDB 1t':>11s}")
    for q, where in QUERIES.items():
        row = []
        n_ref = None
        for name in ("spec", "tuned"):
            cmd = ["seqfilter", "-d", "pipe", "--no-header-out", where, paths[name]]
            subprocess.run(cmd, capture_output=True)                 # compile once
            t, n = timed(cmd, RUNS)
            n_ref = n if n_ref is None else n_ref
            assert n == n_ref, f"{q}: {name} gave {n} rows, expected {n_ref}"
            row.append(size / t)
        try:
            t, n = duckdb_count(paths["spec"], where)
            assert n == n_ref, f"{q}: DuckDB counted {n}, seqfilter {n_ref}"
            row.append(size / t)
        except ImportError:
            row.append(float("nan"))
        print(f"{q:6s}{n_ref:9d}{row[0]:11.0f}{row[1]:13.0f}{row[2]:11.0f}")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
