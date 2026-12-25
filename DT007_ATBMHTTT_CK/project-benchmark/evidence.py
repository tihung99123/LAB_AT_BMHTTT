"""Đối chiếu số liệu định lượng của bài báo và dữ liệu đóng gói."""
import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
DEMO = ROOT / "project-demo"
ASSETS = ROOT / "docs" / "assets"
DATA = HERE / "data"


def load(path):
    return json.loads(path.read_bytes())


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def compare(paper, ballot):
    ca, browsers = ballot["issuers"], ballot["consumers"]
    for group in (ca, browsers):
        require(all(type(group[k]) is int and group[k] >= 0 for k in ("yes", "no", "abstain", "total"))
                and group["yes"] + group["no"] + group["abstain"] == group["total"]
                and group["yes"] + group["no"] > 0, "Dữ liệu phiếu không hợp lệ")
    ref = paper["sc22"]
    yes_share = ca["yes"] / (ca["yes"] + ca["no"])
    quorum = ca["total"] + browsers["total"] >= ballot["quorum_min"]
    passed = quorum and yes_share >= 2 / 3 and browsers["yes"] > browsers["no"]
    sample, tbl = paper["common_crawl"], paper["table2"]
    returned = sample["returned"] * 100 / sample["urls"]
    total = sum(tbl[k] for k in ("both_support", "only_browsers", "only_cas", "neither"))
    return dict(issuer_pct=yes_share * 100,
                consumer_pct=100 * browsers["yes"] / (browsers["yes"] + browsers["no"]),
                quorum=quorum, passed=passed,
                vote_match=(round(yes_share * 100) == ref["issuer_pct"]
                            and ref["consumer_yes"] == browsers["yes"] == browsers["total"]
                            and passed == ref["passed"]),
                sample_pct=returned, sample_match=round(returned, 1) == sample["published_pct"],
                table_total=total, table_match=total == tbl["quorum"] and tbl["both_support"] == tbl["passed"],
                pass_pct=tbl["both_support"] * 100 / total)


def check_figures(fig):
    """Đối chiếu hai hình độc lập trong cùng PDF theo nhóm thương hiệu CA."""
    counts = fig["figure_5_page_7"]
    regions = fig["figure_11_page_13"]
    expected = {"+".join(a for j,a in enumerate(["Microsoft", "Apple", "Mozilla"]) if mask & (1 << j))
                for mask in range(1, 8)}
    require(set(regions)==expected and set(counts)=={"Microsoft","Apple","Mozilla"} and
            all(type(x) is int and x >= 0 for x in regions.values()), "Hình 11 không đủ bảy vùng hợp lệ")
    totals = {k:sum(x for region,x in regions.items() if k in region.split("+")) for k in counts}
    require(counts == totals, "Tổng của Hình 11 khác cột tương ứng Hình 5")
    union=sum(regions.values())
    common=regions["Microsoft+Apple+Mozilla"]
    require(union>0,"Hợp rỗng")
    return dict(stores=totals, union=union, common=common, common_share=100*common/union,
                desktop_top3=round(sum(fig["figure_3_page_6"].values()),1),
                mobile_top2=round(sum(fig["figure_4_page_7"].values()),1),
                growth_points={k:v[1]-v[0] for k,v in fig["page_12"].items()})

def paper_evidence():
    paper, ballot = load(DATA / "paper.json"), load(DATA / "sc22.json")
    require(digest(ROOT / "tyaf018.pdf") == paper["pdf_sha256"], "PDF khác bản đã trích số liệu.")
    figures = load(DATA / "paper_figures.json")
    return {"paper": paper, "ballot": ballot, "result": compare(paper, ballot),
            "figure_inputs": figures, "figure_results": check_figures(figures)}


def verified_snapshot():
    import jsonschema
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding
    from ctgov import core

    manifest = load(ASSETS / "ct-log-list-manifest.json")
    path = ASSETS / "log_list_v3_snapshot_20261206.json"
    schema = ASSETS / "log_list_schema.json"
    for file, spec in [(path, manifest), (schema, manifest["official_schema"])]:
        require(file.stat().st_size == spec["bytes"] and digest(file) == spec["sha256"],
                f"Kích thước hoặc SHA-256 sai ở {file.name}")
    raw = path.read_bytes()
    key = serialization.load_pem_public_key((ASSETS / "log_list_pubkey.pem").read_bytes())
    key.verify((ASSETS / "log_list.sig").read_bytes(), raw, padding.PKCS1v15(), hashes.SHA256())
    obj = json.loads(raw)
    jsonschema.validate(obj, load(schema))
    records = core.entries(obj)
    require(len({r["log_id"] for r in records}) == len(records), "Trùng log ID")
    require(obj["version"] == manifest["payload_version"], "Phiên bản CT không khớp")
    return obj, manifest
