#!/usr/bin/env bash
# HARD-DISABLED LOCAL CANDIDATE. No authorization to run. Never change sentinels without separate reviewed run.
set -eu
umask 077
stage=preflight
fail(){ printf 'FAIL %s\n' "$stage"; exit 1; }
[[ "${MUSE_APPROVAL:-}" == 'REVIEW_REQUIRED_PLACEHOLDER' && "${MUSE_REVIEWED_DESTINATION:-}" == 'REVIEW_REQUIRED_DESTINATION' ]] || fail
# Packet-level egress + image dependency/host context review must explicitly close before execution. Never bypass by changing isolation.
[[ "${MUSE_ISOLATION_REVIEW:-}" == 'REVIEW_REQUIRED_EGRESS_PLACEHOLDER' ]] || fail
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted && "${RUNNER_OS:-}" == Linux && "${RUNNER_ARCH:-}" == X64 && "$(uname -m)" == x86_64 ]] || fail
[[ -d "${RUNNER_TEMP:-/nonexistent}" && -z "${SUPABASE_ACCESS_TOKEN:-}${GITHUB_TOKEN:-}${GH_TOKEN:-}${DOCKER_HOST:-}${DOCKER_CONTEXT:-}${HTTP_PROXY:-}${HTTPS_PROXY:-}${ALL_PROXY:-}${http_proxy:-}${https_proxy:-}${all_proxy:-}" ]] || fail
source_dir="$(cd -- "$(dirname -- "$0")" && pwd -P)"
root="$(mktemp -d "$RUNNER_TEMP/muse-synth-docker.XXXXXXXX")"
project="muse_synth_$(basename "$root" | cut -d. -f2 | tr '[:upper:]' '[:lower:]')"
network="${project}_network"; volume="${project}_db"
mkdir -p "$root/home"; export HOME="$root/home"; export DO_NOT_TRACK=1
# Fixed local socket only after explicit context verification. No cleanup
# before verified daemon identity and baseline. Unknown/partial IDs fail closed.
dlocal(){ command docker --host unix:///var/run/docker.sock "$@"; }
dc(){ timeout 8 docker --host unix:///var/run/docker.sock "$@"; }
cleanup(){
 result=$?; trap - EXIT; set +e; ok=1
 if [[ -f "$root/baseline.ok" && -f "$root/daemon.id" ]]; then
  # Revalidate daemon identity, not a potentially changed CLI context.
  dc info --format '{{.ID}}' >"$root/daemon.cleanup" 2>>"$root/cleanup.private" || ok=0
  cmp -s "$root/daemon.id" "$root/daemon.cleanup" || ok=0
  if [[ "$ok" == 1 ]]; then
   dc container ls -aq --no-trunc >"$root/containers.cleanup" 2>>"$root/cleanup.private" || ok=0
   dc volume ls --format '{{.Name}}' >"$root/volumes.cleanup" 2>>"$root/cleanup.private" || ok=0
   dc network ls --no-trunc --format '{{.ID}} {{.Name}}' >"$root/networks.cleanup" 2>>"$root/cleanup.private" || ok=0
  fi
  # Compare complete inventories before removing anything. A missing/truncated
  # create ID or unexpected resource makes the whole cleanup fail closed.
  if [[ "$ok" == 1 ]]; then
   python3 - "$root" "$project" "$network" "$volume" >"$root/cleanup-plan.private" 2>>"$root/cleanup.private" <<'PYPLAN' || ok=0
import re,sys
from pathlib import Path
p=Path(sys.argv[1]); project,network,volume=sys.argv[2:]
def lines(name):return set((p/name).read_text().splitlines())
def read_id(name):
 f=p/name
 if not f.exists():return None
 x=f.read_text().strip()
 if not re.fullmatch(r'[0-9a-f]{64}',x):raise ValueError()
 return x
assert not lines('containers.before') and not lines('volumes.before')
ids={k:read_id(k+'.id') for k in ('rest','auth','db')}
known={x for x in ids.values() if x}
assert len(known)==sum(x is not None for x in ids.values())
live=lines('containers.cleanup'); assert live.issubset(known)
before_net=lines('networks.before'); after_net=lines('networks.cleanup')
assert before_net.issubset(after_net)
nid=read_id('network.id')
new_net=after_net-before_net
assert not new_net or (nid and new_net=={nid+' '+network})
vl=lines('volumes.cleanup')
assert not vl or (vl=={volume} and (p/'volume.identity.json').exists())
# Output is private, only exact validated IDs, then volume/network flags.
for k in ('rest','auth','db'):
 if ids[k] in live:print('container',k,ids[k])
if vl:print('volume',volume)
if new_net:print('network',nid)
PYPLAN
  fi
  # Validate recorded immutable IDs and full volume identity before removal.
  # No destructive action using a container/network name or label alone.
  if [[ "$ok" == 1 ]]; then
   while read -r typ first second; do
    case "$typ" in
     container)
      dc container inspect "$second" >"$root/$first.cleanup.json" 2>>"$root/cleanup.private" || { ok=0; break; }
      python3 - "$root/$first.cleanup.json" "$second" "${project}_$first" "$project" >"$root/cleanup-check.private" 2>&1 <<'PYC' || { ok=0; break; }
import json,sys
j=json.load(open(sys.argv[1])); assert len(j)==1
v=j[0]; assert v['Id']==sys.argv[2] and v['Name']=='/'+sys.argv[3] and v['Config']['Labels'].get('synthetic.project')==sys.argv[4]
PYC
      ;;
     network)
      dc network inspect "$first" >"$root/network.cleanup.json" 2>>"$root/cleanup.private" || { ok=0; break; }
      python3 - "$root/network.cleanup.json" "$first" "$network" "$project" >"$root/cleanup-check.private" 2>&1 <<'PYN' || { ok=0; break; }
import json,sys
j=json.load(open(sys.argv[1])); assert len(j)==1
v=j[0]; assert v['Id']==sys.argv[2] and v['Name']==sys.argv[3] and v.get('Labels')=={'synthetic.project':sys.argv[4]} and v['Internal'] is True and v['Driver']=='bridge'
PYN
      ;;
     volume)
      dc volume inspect "$volume" >"$root/volume.cleanup.json" 2>>"$root/cleanup.private" || { ok=0; break; }
      python3 - "$root/volume.identity.json" "$root/volume.cleanup.json" "$volume" "$project" >"$root/cleanup-check.private" 2>&1 <<'PYV' || { ok=0; break; }
import json,sys
a,b=[json.load(open(f)) for f in sys.argv[1:3]];assert len(a)==len(b)==1
v,w=a[0],b[0]
fields=('Name','Driver','Scope','Options','Labels','CreatedAt','Mountpoint')
assert all(v.get(k)==w.get(k) for k in fields)
assert v['Name']==sys.argv[3] and v['Driver']=='local' and v['Scope']=='local' and not v.get('Options') and v.get('Labels')=={'synthetic.project':sys.argv[4]}
assert v.get('CreatedAt') and v.get('Mountpoint')
PYV
      ;;
     *) ok=0; break;;
    esac
   done <"$root/cleanup-plan.private"
  fi
  if [[ "$ok" == 1 ]]; then
   while read -r typ first second; do
    case "$typ" in
     container) dc container rm -f "$second" >>"$root/cleanup.private" 2>&1 || { ok=0; break; };;
     volume) dc volume rm "$volume" >>"$root/cleanup.private" 2>&1 || { ok=0; break; };;
     network) dc network rm "$first" >>"$root/cleanup.private" 2>&1 || { ok=0; break; };;
    esac
   done <"$root/cleanup-plan.private"
  fi
  # Readback only on the verified local endpoint. No name-based guessing.
  if [[ "$ok" == 1 ]]; then
   dc container ls -aq --no-trunc >"$root/containers.final" 2>>"$root/cleanup.private" || ok=0
   dc volume ls --format '{{.Name}}' >"$root/volumes.final" 2>>"$root/cleanup.private" || ok=0
   dc network ls --no-trunc --format '{{.ID}} {{.Name}}' >"$root/networks.final" 2>>"$root/cleanup.private" || ok=0
   [[ ! -s "$root/containers.final" && ! -s "$root/volumes.final" ]] || ok=0
   LC_ALL=C sort "$root/networks.before" >"$root/net.bsorted" || ok=0
   LC_ALL=C sort "$root/networks.final" >"$root/net.fsorted" || ok=0
   cmp -s "$root/net.bsorted" "$root/net.fsorted" || ok=0
  fi
 else
  # No verified baseline, therefore no Docker cleanup or success claim.
  ok=0
 fi
 [[ "$ok" == 1 ]] || result=1
 rm -rf -- "$root"
 if [[ "$result" == 0 ]]; then printf 'PASS cleanup\n'; else printf 'FAIL cleanup-or-%s\n' "$stage"; fi
 exit "$result"
}
trap cleanup EXIT; trap 'exit 1' INT TERM
stage=docker-preflight
timeout 8 docker context inspect >"$root/context.json" 2>"$root/context.private" || fail
python3 - "$root/context.json" >"$root/context-check.private" 2>&1 <<'PY' || fail
import json,sys
x=json.load(open(sys.argv[1]));assert len(x)==1 and x[0]['Endpoints']['docker']['Host']=='unix:///var/run/docker.sock'
PY
dlocal info >"$root/docker.private" 2>&1 || fail
dlocal info --format '{{.ID}}' >"$root/daemon.id" 2>>"$root/docker.private" || fail
grep -Eq '^[A-Za-z0-9:-]{12,}$' "$root/daemon.id" || fail
dlocal container ls -aq --no-trunc >"$root/containers.before" 2>>"$root/docker.private" || fail
dlocal volume ls --format '{{.Name}}' >"$root/volumes.before" 2>>"$root/docker.private" || fail
dlocal network ls --no-trunc --format '{{.ID}} {{.Name}}' >"$root/networks.before" 2>>"$root/docker.private" || fail
[[ ! -s "$root/containers.before" && ! -s "$root/volumes.before" ]] || fail
if awk -v n="$network" '$2==n{found=1} END{exit !found}' "$root/networks.before"; then fail; fi
: >"$root/baseline.ok"
python3 - >"$root/ports.private" 2>&1 <<'PY' || fail
import socket
for p in (54321,54323):
 with socket.socket() as s:s.bind(('127.0.0.1',p))
PY
stage=pinned-images
# No code execution from images at pull; exact lock and inspect on local daemon.
for k in db auth rest; do
 image="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["images"][sys.argv[2]]["manifest"])' "$source_dir/images.lock.json" "$k")"
 [[ "$image" =~ ^docker\.io/[a-z0-9/]+@sha256:[0-9a-f]{64}$ ]] || fail
 timeout 120 docker --host unix:///var/run/docker.sock pull --platform linux/amd64 "$image" >"$root/$k.pull.private" 2>&1 || fail
 dlocal image inspect "$image" >"$root/$k.image.json" 2>"$root/$k.image.private" || fail
 printf '%s' "$image" >"$root/$k.image-ref"
done
python3 - "$root" >"$root/images.json" 2>"$root/images.private" <<'PY' || fail
import json,sys
from pathlib import Path
p=Path(sys.argv[1]);print(json.dumps({k:json.loads((p/(k+'.image.json')).read_text())[0] for k in ('db','auth','rest')}))
PY
stage=runtime-synthetic-config
python3 "$source_dir/make_runtime_config.py" "$root" "$project" >"$root/config.private" 2>&1 || fail
stage=create-network-volume
dlocal network create --internal --driver bridge --label "synthetic.project=$project" -o 'com.docker.network.bridge.host_binding_ipv4=127.0.0.1' "$network" >"$root/network.id" 2>"$root/network.private" || fail
grep -Eq '^[0-9a-f]{64}$' "$root/network.id" || fail
dlocal volume create --driver local --label "synthetic.project=$project" "$volume" >"$root/volume.name" 2>"$root/volume.private" || fail
[[ "$(cat "$root/volume.name")" == "$volume" ]] || fail
dlocal volume inspect "$volume" >"$root/volume.identity.json" 2>>"$root/volume.private" || fail
stage=create-stopped
common=(--pull never --platform linux/amd64 --network "$network" --restart no --label "synthetic.project=$project" --security-opt no-new-privileges:true)
dlocal create "${common[@]}" --name "${project}_db" --env-file "$root/db.env" --mount "type=volume,source=$volume,target=/var/lib/postgresql/data" "$(cat "$root/db.image-ref")" postgres -c config_file=/etc/postgresql/postgresql.conf -c log_min_messages=fatal >"$root/db.id" 2>"$root/db.create.private" || fail
dlocal create "${common[@]}" --name "${project}_auth" --env-file "$root/auth.env" -p 127.0.0.1:54321:9999 "$(cat "$root/auth.image-ref")" >"$root/auth.id" 2>"$root/auth.create.private" || fail
dlocal create "${common[@]}" --name "${project}_rest" --env-file "$root/rest.env" -p 127.0.0.1:54323:3000 "$(cat "$root/rest.image-ref")" >"$root/rest.id" 2>"$root/rest.create.private" || fail
for k in db auth rest; do grep -Eq '^[0-9a-f]{64}$' "$root/$k.id" || fail; done
inspect(){
 dlocal network inspect "$(cat "$root/network.id")" >"$root/network.json" 2>>"$root/inspect.private" || fail
 dlocal volume inspect "$volume" >"$root/volume.json" 2>>"$root/inspect.private" || fail
 dlocal container inspect "$(cat "$root/db.id")" "$(cat "$root/auth.id")" "$(cat "$root/rest.id")" >"$root/containers.json" 2>>"$root/inspect.private" || fail
 python3 "$source_dir/prestart_guard.py" "$root/network.json" "$root/containers.json" "$root/images.json" "$source_dir/images.lock.json" "$root/volume.json" "$project" "$root" "$1" >"$root/guard.private" 2>&1 || fail
}
stage=prestart-inspect; inspect pre
# Remaining packet-level host/bridge/DNS controls must be separately reviewed and enforced before sentinel release; no environment escape.
pg(){ dlocal exec -i "$(cat "$root/db.id")" psql -X -v ON_ERROR_STOP=1 -U supabase_admin -d postgres "$@"; }
start_one(){ dlocal start "$(cat "$root/$1.id")" >"$root/$1.start.private" 2>&1 || fail; }
wait_db(){ for _ in $(seq 1 30); do if pg -Atqc 'SELECT 1' >"$root/db.ready.private" 2>&1; then return; fi; sleep 1; done; fail; }
wait_http(){ python3 - "$1" >"$root/http.ready.private" 2>&1 <<'PY' || fail
import sys,time,urllib.request,urllib.error
paths={'auth':'http://127.0.0.1:54321/health','rest':'http://127.0.0.1:54323/'}
class NoRedirect(urllib.request.HTTPRedirectHandler):
 def redirect_request(self,*a,**kw):return None
op=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
for _ in range(35):
 try:
  with op.open(paths[sys.argv[1]],timeout=1) as r:
   if r.status==200:sys.exit(0)
 except Exception:pass
 time.sleep(1)
sys.exit(1)
PY
}
stage=db-bootstrap
start_one db; wait_db
pg <"$root/bootstrap.private.sql" >"$root/bootstrap.result.private" 2>&1 || fail
stage=auth-start
start_one auth; wait_http auth
stage=fixture-schema
pg <"$source_dir/fixture.sql" >"$root/schema.private" 2>&1 || fail
stage=rest-start
start_one rest; wait_http rest
stage=poststart-inspect; inspect post
stage=auth-rest-proof
# Real execution only after gates; no output forwarded except exact fixed pass count.
python3 "$source_dir/auth_rest.py" >"$root/proof.private" 2>&1 || fail
grep -Fxq 'PASS synthetic auth/rest 12 checks' "$root/proof.private" || fail
[[ "$(wc -l < "$root/proof.private")" -eq 1 ]] || fail
printf 'PASS synthetic auth/rest 12 checks\n'
stage=complete
