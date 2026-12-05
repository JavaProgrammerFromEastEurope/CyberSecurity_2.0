import json
UNIT='day04-ns-'+'a'*32+'.service';PATH='/system.slice/'+UNIT

def sample():
 def ip(v):return {'exit_code':0,'stdout':json.dumps(v),'stderr':''}
 return {'errors':{},'host_namespace':'net:[4026531833]','unit':UNIT,'expected_uid':'1000','pid':55,'path':PATH,'raw':{'namespace':'net:[4026532444]','cgroup':'0::'+PATH+'\n','mountinfo':'1 2 0:1 / /sys/fs/cgroup ro - cgroup2 cgroup rw\n','status':'Uid:\t1000 1000 1000 1000\nNoNewPrivs:\t1\nSeccomp:\t2\nSeccomp_filters:\t1\nCapEff:\t0\nCapPrm:\t0\nCapBnd:\t0\nCapAmb:\t0\n','sysfs':['lo'],'socket_interfaces':['lo'],'proc_net_dev':'header\nheader\n lo: 0 0\n','ipv4':'Iface Destination Gateway\n','ipv6':'00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200 lo\n','links':ip([{'ifname':'lo','link_type':'loopback','flags':['LOOPBACK','UP']}]),'routes4':ip([{'type':'local','dst':'127.0.0.0/8','dev':'lo'}]),'routes6':ip([{'type':'local','dst':'::1','dev':'lo'}]),'uid':[1000]*3,'pids.max':'384','pids.current':'2','pids.peak':'4','pids.events':'max 0','memory.events':'oom 0\noom_kill 0','apparmor':'unconfined'}}
