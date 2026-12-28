"""Pure structural inspection guard. Does not call Docker, perform network I/O or run anything.
Input JSON must originate from local Docker inspect after approved create, before startup.
"""
import json,re,sys
from pathlib import Path

def require(v):
    if not v: raise ValueError('guard failure')

def validate(net, containers, images, project, lock, volume, runtime_root, after=False):
    require(re.fullmatch(r'muse_synth_[a-z0-9]{8,32}', project) is not None)
    expected_net=project+'_network'; expected_vol=project+'_db'; names={k:project+'_'+k for k in ('db','auth','rest')}
    require(len(net)==1 and net[0]['Name']==expected_net and net[0]['Internal'] is True and net[0]['Driver']=='bridge')
    require(net[0]['Options']['com.docker.network.bridge.host_binding_ipv4']=='127.0.0.1')
    require(net[0].get('EnableIPv6') is False and net[0].get('Labels')=={'synthetic.project':project})
    require(set(images)==set(names) and len(containers)==3)
    require(len(volume)==1 and volume[0]['Name']==expected_vol)
    require(volume[0]['Driver']=='local' and volume[0]['Scope']=='local' and not volume[0].get('Options'))
    require(volume[0].get('Labels')=={'synthetic.project':project})
    runtime_root=Path(runtime_root)
    require(not (runtime_root.stat().st_mode & 0o077))
    def envmap(items):
        pairs=[x.split('=',1) for x in items]
        require(all(len(p)==2 for p in pairs))
        require(len(dict(pairs))==len(pairs))
        return dict(pairs)
    db_cmd=['postgres','-c','config_file=/etc/postgresql/postgresql.conf','-c','log_min_messages=fatal']
    by_name={c['Name'].lstrip('/'):c for c in containers}
    require(set(by_name)==set(names.values()))
    portmap={'db':{},'auth':{'9999/tcp':[{'HostIp':'127.0.0.1','HostPort':'54321'}]},'rest':{'3000/tcp':[{'HostIp':'127.0.0.1','HostPort':'54323'}]}}
    for k,name in names.items():
        c=by_name[name]; i=images[k]; pinned=lock['images'][k]['manifest']; h=c['HostConfig']; n=c['NetworkSettings']
        require(i['Os']=='linux' and i['Architecture']=='amd64' and re.fullmatch(r'sha256:[0-9a-f]{64}',i['Id']))
        # Docker inspect normalizes docker.io prefix inconsistently. Registry repository + exact digest must match.
        require(pinned in i.get('RepoDigests',[]) or pinned.removeprefix('docker.io/') in i.get('RepoDigests',[]))
        require(c['Image']==i['Id'] and c['Config']['Image'] in (pinned,pinned.removeprefix('docker.io/')))
        require(c['Config']['Labels'].get('synthetic.project')==project)
        require(h['NetworkMode']==expected_net and not h['Privileged'] and not h.get('PublishAllPorts'))
        for flag in ('Binds','VolumesFrom','CapAdd','Devices','DeviceRequests','DeviceCgroupRules','Links','ExtraHosts','Dns','DnsOptions','DnsSearch'):
            require(not h.get(flag))
        for mode in ('PidMode','IpcMode','UTSMode','UsernsMode'):
            require(h.get(mode,'') != 'host' and not str(h.get(mode,'')).startswith('container:'))
        require(h['RestartPolicy']['Name'] in ('no',''))
        require(h.get('SecurityOpt')==['no-new-privileges:true'])
        require(c['Config'].get('Entrypoint')==i['Config'].get('Entrypoint'))
        require(c['Config'].get('Cmd')==(db_cmd if k=='db' else i['Config'].get('Cmd')))
        expected_env=envmap(i['Config'].get('Env') or [])
        expected_env.update(envmap((runtime_root/(k+'.env')).read_text().splitlines()))
        require(envmap(c['Config'].get('Env') or [])==expected_env)
        require(c['Config'].get('User')==i['Config'].get('User'))
        hostmounts=h.get('Mounts') or []
        if k=='db':
            require(len(hostmounts)==1)
            hm=hostmounts[0]
            require(hm['Type']=='volume' and hm['Source']==expected_vol and hm['Target']=='/var/lib/postgresql/data' and not hm.get('ReadOnly'))
            opts=hm.get('VolumeOptions') or {}
            require(not opts.get('DriverConfig') and not opts.get('Labels') and not opts.get('Subpath'))
        else: require(not hostmounts)
        require((h.get('PortBindings') or {})==portmap[k])
        mounts=c.get('Mounts',[])
        if k=='db':
            require(len(mounts)==1 and mounts[0]['Type']=='volume' and mounts[0]['Name']==expected_vol and mounts[0]['Destination']=='/var/lib/postgresql/data' and mounts[0]['RW'] is True)
        else:
            require(not mounts)
        attachments=set((n.get('Networks') or {}).keys())
        if after:
            require(c['State']['Running'] is True and attachments=={expected_net})
            actual={key:val for key,val in (n.get('Ports') or {}).items() if val}
            require(actual==portmap[k])
        else:
            require(c['State']['Running'] is False and attachments in (set(),{expected_net}))
    # No arbitrary port bind/foreign attachment of any fixture container. No claim DNS/host gateway blocked by this check alone.
    return True

def main():
    if len(sys.argv)!=9 or sys.argv[8] not in ('pre','post'): raise ValueError()
    net,containers,images,lock,volume=[json.loads(Path(p).read_text()) for p in sys.argv[1:6]]
    validate(net,containers,images,sys.argv[6],lock,volume,sys.argv[7],sys.argv[8]=='post')
    print('PASS synthetic structure')
if __name__=='__main__':
    try: main()
    except Exception:
        print('FAIL synthetic structure'); sys.exit(1)
