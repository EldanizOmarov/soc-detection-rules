#!/usr/bin/env python3
"""Kibana interfeysinde el ile yaradilmis 'Hunt' qaydalarini tapir, ehtiyat nusxe alir ve (tesdiqle) silir.
Menbe yalniz GitHub-dakı elastic/native/*.json (rule_id 'soc-hunt-' ile baslayir) ve API ile tetbiq olunur.
Istifade:  python3 deploy/cleanup_ui_hunt_rules.py          (siyahi + sorgu)
           python3 deploy/cleanup_ui_hunt_rules.py --yes    (sorgusuz sil)"""
import json, os, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from deploy_elastic import kb  # noqa: E402


def main():
    yes = "--yes" in sys.argv
    code, res = kb("GET", "/api/detection_engine/rules/_find?per_page=500&page=1")
    if code != 200:
        sys.exit("XETA: qaydalar oxuna bilmedi (%s) %s" % (code, str(res)[:200]))
    cand = [r for r in res.get("data", []) if str(r.get("name", "")).lower().startswith("hunt")
            and not str(r.get("rule_id", "")).startswith("soc-hunt-")]
    managed = [r for r in res.get("data", []) if str(r.get("rule_id", "")).startswith("soc-hunt-")]
    print("API ile (GitHub) idare olunan Hunt qaydalari: %d" % len(managed))
    for r in managed:
        print("  OK   %-24s %s" % (r["rule_id"], r["name"]))
    if not cand:
        print("Interfeysde el ile yaradilmis Hunt qaydasi YOXDUR. Hec ne silinmir.")
        return 0
    print("\nInterfeysde yaradilmis (silinecek) Hunt qaydalari: %d" % len(cand))
    for r in cand:
        print("  SIL  %-38s %s" % (r["rule_id"], r["name"]))
    bak = os.path.expanduser("~/soc-backup-ui-hunt-rules-%s.json" % time.strftime("%Y%m%d-%H%M%S"))
    json.dump(cand, open(bak, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    print("Ehtiyat nusxe: " + bak)
    if not yes and input("Silek? [y/N] ").strip().lower() != "y":
        print("Silinmedi.")
        return 1
    bad = 0
    for r in cand:
        c, _ = kb("DELETE", "/api/detection_engine/rules?id=" + r["id"])
        print("  %s silindi: %s" % ("OK  " if c == 200 else "FAIL", r["name"]))
        bad += c != 200
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
