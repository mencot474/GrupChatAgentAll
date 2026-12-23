import base64, gzip, json, subprocess, pathlib
root = pathlib.Path(__file__).resolve().parent.parent
subprocess.run(["node", "scripts/build-client.mjs"], cwd=root, check=True)
modules = {name: (root / "src" / name).read_text() for name in ["index.js", "client-html.js", "pwa-assets.js"]}
# Modul dikompres gzip+base64: argumen CLI ada batas panjangnya dan client
# yang membesar membuat payload mentah melewati batas itu.
packed = base64.b64encode(gzip.compress(json.dumps(modules).encode(), 9)).decode()
code = """
async () => {
  const packed = %s;
  const bytes = Uint8Array.from(atob(packed), (c) => c.charCodeAt(0));
  const stream = new Blob([bytes]).stream().pipeThrough(new DecompressionStream('gzip'));
  const modules = JSON.parse(await new Response(stream).text());
  const metadata = {main_module:'index.js', compatibility_date:'2026-12-01', bindings:[{type:'d1', name:'DB', id:'5eda45a6-da8b-48f0-9be8-a8052e0731a7'}]};
  const form = new FormData();
  form.append('metadata', new Blob([JSON.stringify(metadata)], {type:'application/json'}));
  for (const [name, code] of Object.entries(modules)) {
    form.append(name, new Blob([code], {type:'application/javascript+module'}), name);
  }
  const up = await cloudflare.request({method:'PUT', path:`/accounts/${accountId}/workers/scripts/agent-group-chat`, body:form});
  return {uploaded: up.success};
}
""" % json.dumps(packed)
out = subprocess.run(["/opt/hatch/bin/cloudflare", "execute", "--arguments-json", json.dumps({"code": code})], capture_output=True, text=True)
print(out.stdout[-800:])
print(out.stderr[-500:])
