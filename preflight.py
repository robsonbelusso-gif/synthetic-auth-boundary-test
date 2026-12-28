"""Hard-disabled synthetic loopback preflight and real ephemeral Auth/REST candidate."""
import hashlib, json, os, pathlib, re, signal, socket, subprocess, sys, tempfile, time, uuid

def req(v):
    if not v: raise ValueError("check failed")

def call(*args, timeout=12):
    return subprocess.run(args, capture_output=True, check=True, timeout=timeout).stdout

def jcall(*args): return json.loads(call(*args))
def docker(*args, timeout=12): return call("docker","--host","unix:///var/run/docker.sock",*args,timeout=timeout)
def dj(*args): return json.loads(docker(*args))
def lines(x): return set(x.decode().splitlines())
def one(x): req(len(x)==1); return x[0]
def hexid(x):
    s=x.decode().strip(); req(re.fullmatch("[0-9a-f]{64}",s)); return s
def digest(x): return "sha256:"+hashlib.sha256(x).hexdigest()

LOCK=json.loads(pathlib.Path(__file__).with_name("images.lock.json").read_text())
os.umask(0o077)
stage="gate"
check_id="predicate"
exit_code=None
created=[]
baseline=None
daemon=None
root=None
ok=False
cleanup_ok=False
def stop(*_): raise RuntimeError("interrupted")
signal.signal(signal.SIGTERM,stop)
signal.signal(signal.SIGINT,stop)
try:
    # Deliberately mismatched by workflow; requires a separate review/activation.
    req(os.environ.get("PREFLIGHT_APPROVAL")=="REVIEWED_LOOPBACK_AUTH_FIXTURE_R2")
    req(os.environ.get("NEW_ONE_SHOT_APPROVAL")=="EXPLICIT_NEW_ONE_SHOT_APPROVAL_REQUIRED")
    req(os.environ.get("SERVICE_APPROVAL")=="REVIEWED_SYNTHETIC_SERVICE_PHASE")
    req(os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted")
    req(os.environ.get("RUNNER_OS")=="Linux" and os.environ.get("RUNNER_ARCH")=="X64")
    req(os.environ.get("GITHUB_REPOSITORY")=="robsonbelusso-gif/synthetic-auth-boundary-test" and os.environ.get("GITHUB_REPOSITORY_ID")=="1514501554")
    req(os.environ.get("GITHUB_RUN_ATTEMPT")=="1" and os.environ.get("GITHUB_EVENT_NAME")=="workflow_dispatch")
    req(re.fullmatch("[0-9a-f]{40}",os.environ.get("GITHUB_SHA","")) and os.environ.get("GITHUB_SHA")==os.environ.get("REVIEWED_SHA"))
    req(os.uname().machine=="x86_64")
    req(not any(os.environ.get(k) for k in ("DOCKER_HOST","DOCKER_CONTEXT","GITHUB_TOKEN","GH_TOKEN","SUPABASE_ACCESS_TOKEN","HTTP_PROXY","HTTPS_PROXY","ALL_PROXY","http_proxy","https_proxy","all_proxy")))
    root=tempfile.TemporaryDirectory(dir=os.environ["RUNNER_TEMP"])
    os.environ["HOME"]=root.name
    os.environ["DOCKER_CONFIG"]=root.name
    stage="local-daemon"
    req(one(jcall("docker","context","inspect"))["Endpoints"]["docker"]["Host"]=="unix:///var/run/docker.sock")
    info=json.loads(docker("info","--format","{{json .}}"))
    daemon=info["ID"]; req(daemon and info["OSType"]=="linux" and info["Architecture"]=="x86_64")
    req(not any("rootless" in str(v).lower() for v in info["SecurityOptions"]))
    def inventory():
        return (lines(docker("container","ls","-aq","--no-trunc")),lines(docker("volume","ls","--format","{{.Name}}")),lines(docker("network","ls","--no-trunc","--format","{{.ID}} {{.Name}}")))
    baseline=inventory(); req(not baseline[0] and not baseline[1])
    req({s.split(" ")[1] for s in baseline[2]}=={"bridge","host","none"})
    stage="manifest-lock"
    images={}
    for kind,record in LOCK["images"].items():
        ref=record["manifest"]; req(re.fullmatch(r"docker\.io/[a-z0-9/]+@sha256:[0-9a-f]{64}",ref))
        pin=ref.split("@")[1]
        raw=call("docker","buildx","imagetools","inspect","--raw",ref,timeout=40)
        # CLI may append one newline; accept only exact digest of one of the two byte strings.
        if digest(raw)!=pin and raw.endswith(b"\n"): raw=raw[:-1]
        req(digest(raw)==pin)
        manifest=json.loads(raw)
        req(manifest["schemaVersion"]==2 and "manifests" not in manifest and isinstance(manifest["layers"],list) and manifest["layers"])
        config=manifest["config"]["digest"]; req(re.fullmatch("sha256:[0-9a-f]{64}",config))
        docker("pull","--platform","linux/amd64",ref,timeout=180)
        image=one(dj("image","inspect",ref))
        req(image["Id"]==config and image["Os"]=="linux" and image["Architecture"]=="amd64")
        req(ref in image["RepoDigests"] or ref.removeprefix("docker.io/") in image["RepoDigests"])
        images[kind]=image
    stage="image-config-anchor"
    nonce=uuid.uuid4().hex[:10]
    name="loopback-"+nonce; label="synthetic.preflight="+nonce
    ref=LOCK["images"]["harness"]["manifest"]; image=images["harness"]
    volumes=set((image["Config"].get("Volumes") or {}).keys())
    req(not volumes)
    tmpfs=[]
    python="/usr/local/bin/python3"
    shell="import time;time.sleep(600)"
    # No environment supplied except the pinned image defaults. No real or synthetic password/JWT created.
    # Exact official image defaults; GPG_KEY is a public signing-key fingerprint, not a secret.
    envkeys={x.split("=",1)[0] for x in image["Config"]["Env"]}
    req(envkeys=={"PATH","LANG","GPG_KEY","PYTHON_VERSION","PYTHON_SHA256"})
    req("PYTHON_VERSION=3.13.18" in image["Config"]["Env"])
    host_net=os.readlink("/proc/self/ns/net")
    def inspect(cid,role,mode,running):
        global check_id,exit_code
        check_id="inspect-call"
        c=one(dj("container","inspect",cid)); h=c["HostConfig"]; conf=c["Config"]
        check_id="identity-state"
        if running and not c["State"]["Running"] and c["State"].get("ExitCode") in (126,127):exit_code=c["State"]["ExitCode"]
        req(c["Id"]==cid and c["Image"]==image["Id"] and c["Name"]=="/"+name+"-"+role and c["State"]["Running"] is running)
        check_id="entrypoint-env"
        req(conf["Entrypoint"]==[python] and conf["Cmd"]==["-I","-B","-c",shell] and conf["User"]=="65534:65534" and sorted(conf["Env"])==sorted(image["Config"]["Env"]))
        check_id="network-capabilities"
        req(conf["Labels"]["synthetic.preflight"]==nonce and h["NetworkMode"]==mode and h["ReadonlyRootfs"] and h["CapDrop"]==["ALL"] and h["SecurityOpt"]==["no-new-privileges:true"])
        check_id="dns"
        req(h["Dns"]==(["127.0.0.1"] if role=="anchor" else []) or (role!="anchor" and not h["Dns"]))
        check_id="privileges-restart"
        req(not h["Privileged"] and not h["PublishAllPorts"] and h["RestartPolicy"]["Name"] in ("","no"))
        check_id="logs-healthcheck"
        req(h["LogConfig"]["Type"]=="none" and conf.get("Healthcheck",{}).get("Test")==["NONE"])
        check_id="mounts-device-publish"
        for key in ("Binds","Mounts","VolumesFrom","CapAdd","Devices","DeviceRequests","DeviceCgroupRules","Links","ExtraHosts","PortBindings","DnsSearch","DnsOptions"):
            req(not h.get(key))
        check_id="namespaces"
        for key in ("PidMode","IpcMode","UTSMode","UsernsMode"):
            req(h.get(key,"")!="host" and not h.get(key,"").startswith("container:"))
        check_id="tmpfs"
        req((h.get("Tmpfs") or {})==({"/var/lib/postgresql/data":"rw,noexec,nosuid,nodev,size=1048576"} if volumes else {}))
        req(not any(m.get("Type")!="tmpfs" or m.get("Destination") not in volumes for m in c.get("Mounts",[])))
        check_id="network-attachments"
        req(not any((c["NetworkSettings"].get("Ports") or {}).values()))
        nets=c["NetworkSettings"].get("Networks") or {}
        req(set(nets).issubset({"none"}) if role=="anchor" else not nets)
        for n in nets.values():
            req(not n.get("IPAddress") and not n.get("GlobalIPv6Address") and not n.get("Gateway"))
    def create(role,mode):
        global stage,check_id
        stage=role+"-create";check_id="create-command"
        dns=["--dns","127.0.0.1"] if role=="anchor" else []
        cid=hexid(docker("create","--pull","never","--platform","linux/amd64","--network",mode,"--name",name+"-"+role,"--label",label,*dns,"--entrypoint",python,"--user","65534:65534","--read-only","--cap-drop","ALL","--security-opt","no-new-privileges:true","--pids-limit","24","--memory","128m","--restart","no","--no-healthcheck","--log-driver","none",*tmpfs,ref,"-I","-B","-c",shell))
        created.append((cid,role,mode))
        stage=role+"-stopped-inspect";inspect(cid,role,mode,False)
        stage=role+"-start";check_id="start-command";docker("start",cid)
        stage=role+"-running-inspect";inspect(cid,role,mode,True)
        return cid
    anchor=create("anchor","none")
    stage="namespace-anchor"
    probe=r"""
import fcntl,ipaddress,json,os,pathlib,socket,struct
assert socket.if_nameindex()==[(1,'lo')]
with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
 addr=socket.inet_ntoa(fcntl.ioctl(s.fileno(),0x8915,struct.pack('256s',b'lo'))[20:24]);assert ipaddress.ip_address(addr).is_loopback
assert pathlib.Path('/proc/net/route').read_text().splitlines()[1:]==[]
assert all(x.split()[-1]=='lo' for x in pathlib.Path('/proc/net/ipv6_route').read_text().splitlines())
assert [x.split()[1] for x in pathlib.Path('/etc/resolv.conf').read_text().splitlines() if x.startswith('nameserver ')] in ([],['127.0.0.1'])
# UDP connect performs route lookup, no payload, no endpoint traffic.
for af,ip in ((socket.AF_INET,'192.0.2.1'),(socket.AF_INET6,'2001:db8::1')):
 with socket.socket(af,socket.SOCK_DGRAM) as s:
  try:s.connect((ip,18081));raise RuntimeError()
  except OSError:pass
print(json.dumps({'net':os.readlink('/proc/self/ns/net'),'pid':os.readlink('/proc/self/ns/pid'),'mnt':os.readlink('/proc/self/ns/mnt')}))
"""
    def ns(cid):
        result=json.loads(docker("exec",cid,python,"-I","-B","-c",probe))
        req(set(result)=={"net","pid","mnt"} and all(re.fullmatch(r"(net|pid|mnt):\[[0-9]+\]",v) for v in result.values()))
        req(result["net"]!=host_net)
        return result
    a=ns(anchor)
    stage="namespace-join"
    peer=create("peer","container:"+anchor)
    b=ns(peer)
    req(a["net"]==b["net"] and a["pid"]!=b["pid"] and a["mnt"]!=b["mnt"])
    stage="local-probe"
    # Only this ephemeral shared namespace. Fixed loopback, one byte handshake, no external DNS.
    server=r"""
import socket
with socket.socket() as s:
 s.settimeout(8);s.bind(('127.0.0.1',18181));s.listen(1)
 c,_=s.accept()
 with c:
  c.settimeout(2);assert c.recv(1)==b'P';c.sendall(b'Q')
"""
    client=r"""
import socket,time
for _ in range(20):
 try:
  with socket.create_connection(('127.0.0.1',18181),timeout=.2) as s:
   s.sendall(b'P');assert s.recv(1)==b'Q'
  break
 except ConnectionRefusedError:time.sleep(.1)
else:raise RuntimeError()
"""
    proc=subprocess.Popen(("docker","--host","unix:///var/run/docker.sock","exec",anchor,python,"-I","-B","-c",server),stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    try:
        docker("exec",peer,python,"-I","-B","-c",client,timeout=8)
        proc.communicate(timeout=10);req(proc.returncode==0)
    finally:
        if proc.poll() is None: proc.kill();proc.communicate(timeout=2)
    req(ns(anchor)==a and ns(peer)==b)
    for cid,role,mode in created: inspect(cid,role,mode,True)
    stage="synthetic-services"
    print("PASS loopback preflight (no credentials, no service)",flush=True)
    source=pathlib.Path(__file__).resolve().parent
    runtime=pathlib.Path(root.name)/"runtime"
    runtime.mkdir(mode=0o700)
    call(sys.executable,str(source/"make_runtime_config.py"),str(runtime),"muse_synth_"+nonce)
    def envmap(items):
        pairs=[item.split("=",1) for item in items];req(all(len(p)==2 for p in pairs) and len(dict(pairs))==len(pairs));return dict(pairs)
    def svc_inspect(cid,role,mode,running):
        c=one(dj("container","inspect",cid));h=c["HostConfig"];conf=c["Config"];_i=images[role]
        req(c["Id"]==cid and c["Image"]==_i["Id"] and c["Name"]=="/"+name+"-"+role and c["State"]["Running"] is running)
        req(conf["Labels"]["synthetic.preflight"]==nonce and h["NetworkMode"]==mode)
        req(conf["Entrypoint"]==_i["Config"].get("Entrypoint") and conf["User"]==_i["Config"].get("User"))
        expected_cmd=["postgres","-c","config_file=/etc/postgresql/postgresql.conf","-c","listen_addresses=127.0.0.1","-c","log_min_messages=fatal"] if role=="db" else _i["Config"].get("Cmd")
        req(conf["Cmd"]==expected_cmd)
        expected=envmap(_i["Config"].get("Env") or []);expected.update(envmap((runtime/(role+".env")).read_text().splitlines()))
        req(envmap(conf.get("Env") or [])==expected)
        req(not h["Privileged"] and not h["PublishAllPorts"] and h["RestartPolicy"]["Name"] in ("","no") and h["SecurityOpt"]==["no-new-privileges:true"])
        req(set(h["CapDrop"])=={"NET_ADMIN","NET_RAW"})
        req(h["LogConfig"]["Type"]=="none" and conf.get("Healthcheck",{}).get("Test")==["NONE"])
        for key in ("Binds","Mounts","VolumesFrom","CapAdd","Devices","DeviceRequests","DeviceCgroupRules","Links","ExtraHosts","PortBindings","Dns","DnsSearch","DnsOptions"):
            req(not h.get(key))
        for key in ("PidMode","IpcMode","UTSMode","UsernsMode"):
            req(h.get(key,"")!="host" and not h.get(key,"").startswith("container:"))
        permitted={"/var/lib/postgresql/data":"rw,nosuid,nodev,size=1073741824"} if role=="db" else {}
        req((h.get("Tmpfs") or {})==permitted)
        req(not any(m.get("Type")!="tmpfs" or m.get("Destination") not in permitted for m in c.get("Mounts",[])))
        req(not (c["NetworkSettings"].get("Networks") or {}) and not any((c["NetworkSettings"].get("Ports") or {}).values()))
        if running:
            pid=c["State"]["Pid"];req(isinstance(pid,int) and pid>1)
            target=f"/proc/{pid}/ns/net"
            try:net=os.readlink(target)
            except PermissionError:net=call("sudo","-n","readlink",target).decode().strip()
            req(net==a["net"]);req(ns(anchor)==a)
    def service(role):
        global stage,check_id
        stage=role+"-image-config";check_id="volume-config"
        mode="container:"+anchor;_i=images[role]
        vol=set((_i["Config"].get("Volumes") or {}).keys())
        req(vol.issubset({"/var/lib/postgresql/data"} if role=="db" else set()))
        args=["--tmpfs","/var/lib/postgresql/data:rw,nosuid,nodev,size=1073741824"] if role=="db" else []
        cmd=["postgres","-c","config_file=/etc/postgresql/postgresql.conf","-c","listen_addresses=127.0.0.1","-c","log_min_messages=fatal"] if role=="db" else []
        stage=role+"-create";check_id="create-command"
        cid=hexid(docker("create","--pull","never","--platform","linux/amd64","--network",mode,"--name",name+"-"+role,"--label",label,"--env-file",str(runtime/(role+".env")),"--cap-drop","NET_ADMIN","--cap-drop","NET_RAW","--security-opt","no-new-privileges:true","--pids-limit","128","--memory","2g" if role=="db" else "512m","--restart","no","--log-driver","none","--no-healthcheck",*args,LOCK["images"][role]["manifest"],*cmd))
        created.append((cid,role,mode))
        stage=role+"-stopped-inspect";check_id="service-config";svc_inspect(cid,role,mode,False)
        stage=role+"-start";check_id="start-command";docker("start",cid)
        stage=role+"-running-inspect";check_id="service-config";svc_inspect(cid,role,mode,True)
        return cid
    def execute_in(cid,*args,stdin=None,timeout=20):
        return subprocess.run(("docker","--host","unix:///var/run/docker.sock","exec","-i",cid,*args),input=stdin,capture_output=True,check=True,timeout=timeout).stdout
    def pg(*args,stdin=None):
        return execute_in(db,"psql","-X","-v","ON_ERROR_STOP=1","-U","supabase_admin","-d","postgres",*args,stdin=stdin)
    db=service("db")
    stage="db-psql-availability";check_id="psql-version"
    req(execute_in(db,"psql","--version").startswith(b"psql (PostgreSQL) "))
    stage="db-ready";check_id="local-query"
    for _ in range(30):
        try:
            req(pg("-Atqc","SELECT 1").strip()==b"1");break
        except Exception:time.sleep(1)
    else:raise RuntimeError()
    stage="db-bootstrap";check_id="listen-addresses"
    req(pg("-Atqc","SHOW listen_addresses").strip()==b"127.0.0.1")
    pg(stdin=(runtime/"bootstrap.private.sql").read_bytes())
    ready_code=r"""import urllib.request,sys,time
op=urllib.request.build_opener(urllib.request.ProxyHandler({}),type('NoRedirect',(urllib.request.HTTPRedirectHandler,),{'redirect_request':lambda *a,**k:None})())
for _ in range(25):
 try:
  with op.open(sys.argv[1],timeout=1) as r:
   if r.status==200:sys.exit(0)
 except Exception:pass
 time.sleep(1)
sys.exit(1)
"""
    auth=service("auth")
    stage="auth-ready";check_id="local-http"
    execute_in(anchor,python,"-I","-B","-c",ready_code,"http://127.0.0.1:54321/health",timeout=40)
    stage="fixture-schema";check_id="synthetic-sql"
    pg(stdin=(source/"fixture.sql").read_bytes())
    rest=service("rest")
    stage="rest-ready";check_id="local-http"
    execute_in(anchor,python,"-I","-B","-c",ready_code,"http://127.0.0.1:54323/",timeout=40)
    stage="auth-rest-proof"
    for cid,role,mode in created:
        (inspect if role in ("anchor","peer") else svc_inspect)(cid,role,mode,True)
    req(ns(anchor)==a and ns(peer)==b)
    # Exact local loopback listeners; no unexpected TCP or UDP sockets (TCP port numbers in hex).
    listener_code=r"""
import pathlib
tcp=[]
for file in ('tcp','tcp6'):
 for line in pathlib.Path('/proc/net/'+file).read_text().splitlines()[1:]:
  cols=line.split()
  if cols[3]=='0A':tcp.append((file,cols[1]))
assert set(tcp)=={('tcp','0100007F:1538'),('tcp','0100007F:D431'),('tcp','0100007F:D433'),('tcp','0100007F:0BB9')}
for file in ('udp','udp6'):
 assert not pathlib.Path('/proc/net/'+file).read_text().splitlines()[1:]
"""
    execute_in(anchor,python,"-I","-B","-c",listener_code)
    result=execute_in(anchor,python,"-I","-B","-",stdin=(source/"auth_rest.py").read_bytes(),timeout=90)
    req(result==b"PASS synthetic auth/rest 12 checks\n")
    ok=True
except Exception as error:
    # Only fixed enumerated stages/check identifiers and two safe exit codes; never exceptions, argv, stderr, IDs, env, payload.
    if isinstance(error,subprocess.CalledProcessError) and error.returncode in (126,127):exit_code=error.returncode
    print("FAIL "+stage+" "+check_id+((" exit-"+str(exit_code)) if exit_code in (126,127) else ""),flush=True)
finally:
    try:
        if baseline is not None:
            req(json.loads(docker("info","--format","{{json .}}"))["ID"]==daemon)
            live=inventory(); req(live[0]=={cid for cid,_,_ in created} and live[1:]==baseline[1:])
            # No deletion with unknown/partial resources, immutable exact IDs only.
            for cid,role,mode in created:
                c=one(dj("container","inspect",cid))
                req(c["Id"]==cid and c["Name"]=="/"+name+"-"+role and c["Config"]["Labels"]["synthetic.preflight"]==nonce and c["HostConfig"]["NetworkMode"]==mode)
            for cid,_,_ in reversed(created): docker("container","rm","-f",cid)
            req(inventory()==baseline);cleanup_ok=True
    except Exception:
        print("FAIL cleanup",flush=True)
    if root: root.cleanup()
if ok and cleanup_ok:
    print("PASS synthetic auth/rest 12 checks; exact cleanup 1")
else:sys.exit(1)
