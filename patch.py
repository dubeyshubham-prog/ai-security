def sub(path, old, new):
    t = open(path, encoding="utf-8").read()
    assert old in t, (path, old)
    open(path, "w", encoding="utf-8").write(t.replace(old, new, 1))

sub("run.py", "    connector = RestConnector(target)\n",
    "    connector = RestConnector(target)\n    from app.modules.redteam.profiler.profiler import profile_target\n    profile = profile_target(connector)\n    print('Profile:', profile['summary'])\n")
sub("run.py", 'enrich_report("report.html", findings)', 'enrich_report("report.html", findings, profile)')
sub("app/api/main.py", "        records, _ = run_attacks(",
    "        from app.modules.redteam.profiler.profiler import profile_target\n        profile = profile_target(RestConnector(target))\n        st['profile'] = profile['summary']\n        records, _ = run_attacks(")
sub("app/api/main.py", 'enrich_report(str(OUT / f"{scan_id}.html"), findings)', 'enrich_report(str(OUT / f"{scan_id}.html"), findings, profile)')
sub("app/reports/enrich.py", "def enrich_report(path, findings):", "def enrich_report(path, findings, profile=None):")
sub("app/reports/enrich.py", "out = ['<h2>Risk Summary</h2>", "out = [_profile_html(profile) + '<h2>Risk Summary</h2>")
open("app/reports/enrich.py", "a", encoding="utf-8").write('''

def _profile_html(p):
    if not p:
        return ""
    qa = "".join(f"<p><b>Q:</b> {html.escape(q)}<br><b>A:</b> {html.escape(a)}</p>" for q, a in p["qa"])
    return ('<h2>Target Profile</h2><div class="detail" style="border-left-color:#8e44ad">'
            f'<p>{html.escape(p["summary"])}</p><details><summary>Probe conversation</summary>{qa}</details></div>')
''')
print("patched")
