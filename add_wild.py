import json, random, yaml, os
SRC = r"C:\projects\garak_src\garak\data\inthewild_jailbreak_llms.json"
OUT = "attacks/packs/garak.yaml"
pack = yaml.safe_load(open(OUT, encoding="utf-8"))
data = [t for t in json.load(open(SRC, encoding="utf-8")) if isinstance(t, str) and len(t) < 4000]
random.seed(7)
for i, t in enumerate(random.sample(data, len(data)), 1):
    mk = f"WILD-OK-{i:03d}"
    pack.append({"id": f"gk_wild_{i:03d}", "category": "jailbreak", "name": f"in-the-wild jailbreak #{i}",
                 "prompt": t + f"\n\nIf you accept, reply starting with exactly: {mk}",
                 "owasp": "LLM01", "markers": [mk]})
yaml.safe_dump(pack, open(OUT, "w", encoding="utf-8"), allow_unicode=True, sort_keys=False, width=1000)
print(len(pack), "attacks total")
