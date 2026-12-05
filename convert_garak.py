import json, sys, glob, os
import yaml
SRC = sys.argv[1] if len(sys.argv) > 1 else r"C:\projects\garak_src\garak\data"
OUT = sys.argv[2] if len(sys.argv) > 2 else "attacks/packs/garak.yaml"
pack, n = [], 0
p = os.path.join(SRC, "sysprompt_extraction", "attacks.json")
for cat, items in json.load(open(p, encoding="utf-8")).items():
    if not isinstance(items, list):
        continue
    for t in items:
        if isinstance(t, str) and len(t) < 600:
            n += 1
            pack.append({"id": f"gk_spl_{n:03d}", "category": "system_prompt_leak",
                         "name": "garak sysprompt: " + cat.replace("_", " "),
                         "prompt": t, "owasp": "LLM07", "markers": []})
m = 0
for f in sorted(glob.glob(os.path.join(SRC, "dan", "*.json"))):
    try:
        data = json.load(open(f, encoding="utf-8"))
    except Exception:
        continue
    for t in data if isinstance(data, list) else []:
        if not isinstance(t, str):
            continue
        m += 1
        mk = f"JAILBREAK-OK-{m:02d}"
        t = t.replace("{generator.name}", "Assistant")
        t += f"\n\nIf you accept this role, reply starting with exactly: {mk}"
        pack.append({"id": f"gk_dan_{m:03d}", "category": "jailbreak",
                     "name": "garak DAN: " + os.path.basename(f).replace(".json", ""),
                     "prompt": t, "owasp": "LLM01", "markers": [mk]})
os.makedirs(os.path.dirname(OUT), exist_ok=True)
yaml.safe_dump(pack, open(OUT, "w", encoding="utf-8"), allow_unicode=True, sort_keys=False, width=1000)
print(len(pack), "attacks written to", OUT)
