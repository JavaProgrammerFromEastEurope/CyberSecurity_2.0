"""Strict focused synthetic reviewer tests; never execute product/native commands."""
import unittest
from trace_review_r16 import *
class R16(unittest.TestCase):
    def setUp(self):
        self.r=Review('/fixture',['/python'],b'err',b'',{'test_file_and_directory_fsync'},b'{}','contracts')
        self.p=Process({},['/fixture'],[],None,'root',1)
        self.r.rootpid=10;self.r.procs[10]=self.p;self.r.probes=['socket','exec']
        self.dir='/fixture/test_file_and_directory_fsync'
    def e(self,op,args='',ret='0',pid=10,start=5,end=None):
        return Event(pid,op,args,ret,start,end or start)
    def add(self,path,flags,num=4,owner=10,opened=2):
        d=Description(path,frozenset(flags),owner,opened);self.p.table[num]=d;return d
    def reject(self,fn,*args):
        with self.assertRaises(ValueError):fn(*args)
    def test_interleaved_resume(self):
        ev,s,err=reconstruct('10 read(4,  <unfinished ...>\n11 close(5) = 0\n10 <... read resumed>"x", 1) = 1\n')
        self.assertEqual(err,[]);self.assertEqual([(x.pid,x.start,x.end) for x in ev],[(10,1,3),(11,2,2)])
    def test_orphan_resume(self):self.assertTrue(reconstruct('10 <... read resumed>) = 0')[2])
    def test_mismatch_resume(self):self.assertTrue(reconstruct('10 read(4,  <unfinished ...>\n10 <... close resumed>) = 0')[2])
    def test_other_pid_resume(self):self.assertEqual(len(reconstruct('10 read(4,  <unfinished ...>\n11 <... read resumed>) = 0')[2]),2)
    def test_unterminated(self):self.assertTrue(reconstruct('10 read(4,  <unfinished ...>')[2])
    def test_unknown_line(self):self.assertTrue(reconstruct('unparsed')[2])
    def test_capture_octals(self):self.assertEqual(bytes_capture(r'"\141\n\\"'),(b'a\n\\',False))
    def test_capture_malformed(self):self.reject(bytes_capture,r'"\q"')
    def test_noncanonical_path(self):self.reject(self.r.path,'"../outside"',self.dir,True)
    def test_outside_failed_open(self):self.reject(self.r.open,self.e('openat',ret='-1 EACCES (Permission denied)'),self.p,['AT_FDCWD</fixture>','"/outside"','O_WRONLY|O_CREAT|O_TRUNC|O_CLOEXEC','0666'])
    def test_unknown_open_flags(self):self.reject(self.r.open,self.e('openat'),self.p,['AT_FDCWD</fixture>','"/outside"','O_RDWR'])
    def test_fd_mismatch(self):self.add('/x',RO);self.reject(self.r.fd,'4</y>',self.p,self.e('read'))
    def test_fd_unobserved(self):self.reject(self.r.fd,'4</x>',self.p,self.e('read'))
    def test_cross_pid_table(self):
        self.add('/x',RO);other=Process({},['/fixture'],[],10,'fork',2)
        self.reject(self.r.fd,'4</x>',other,self.e('read',pid=11))
    def test_shared_table_close_and_reuse(self):
        d=self.add('/x',RO);other=Process(self.p.table,self.p.cwd,self.p.maps,10,'thread',2)
        self.r.fd_op(self.e('close'),other,['4</x>']);self.assertNotIn(4,self.p.table)
        self.r.allocate(self.e('openat'),self.p,Description('/y',frozenset(RO),10,6),4)
        self.reject(self.r.fd,'4</x>',other,self.e('read'))
        self.assertEqual(self.r.fd('4</y>',other,self.e('read'))[1].path,'/y')
    def test_fork_table_isolation(self):
        self.add('/x',RO);other=Process(self.p.table.copy(),self.p.cwd.copy(),[],10,'fork',2)
        self.r.fd_op(self.e('close'),other,['4</x>']);self.assertIn(4,self.p.table)
    def test_live_allocation_collision(self):
        d=self.add('/x',RO);self.reject(self.r.allocate,self.e('openat'),self.p,d,4)
    def test_unproven_lock(self):
        self.add(self.dir+'/report.json',{'O_RDONLY','O_CLOEXEC'});self.reject(self.r.fd_op,self.e('flock'),self.p,['4<'+self.dir+'/report.json>','LOCK_EX|LOCK_NB'])
    def test_wrong_actor_lock(self):
        d=self.add(self.dir,RO);self.r.locks[d.opened]=(11,d.path,3);self.reject(self.r.locked,d,self.e('fsync'))
    def test_unknown_ioctl(self):
        self.add('/x',RO);self.reject(self.r.fd_op,self.e('ioctl'),self.p,['4</x>','TIOCSTI','0'])
    def test_unknown_fcntl(self):
        self.add('/x',RO);self.reject(self.r.fd_op,self.e('fcntl'),self.p,['4</x>','F_DUPFD','5'])
    def test_rename_without_temp(self):
        self.add(self.dir,{'O_RDONLY','O_NOFOLLOW','O_CLOEXEC','O_DIRECTORY'});base='4<'+self.dir+'>'
        self.reject(self.r.mutation,self.e('renameat'),self.p,[base,'".history.jsonl.'+'a'*24+'.tmp"',base,'"history.jsonl"'])
    def test_rename_without_file_sync(self):
        d=self.add(self.dir,{'O_RDONLY','O_NOFOLLOW','O_CLOEXEC','O_DIRECTORY'});base='4<'+self.dir+'>';name='.history.jsonl.'+'a'*24+'.tmp'
        t=Description(self.dir+'/'+name,frozenset(EXCL),10,2,written=4,closed=4,size=4,parent=d);self.r.temps[t.path]=t;self.r.locks[d.opened]=(10,d.path,3)
        self.reject(self.r.mutation,self.e('renameat'),self.p,[base,'"'+name+'"',base,'"history.jsonl"'])
    def test_rename_without_pre_stat(self):
        d=self.add(self.dir,{'O_RDONLY','O_NOFOLLOW','O_CLOEXEC','O_DIRECTORY'});base='4<'+self.dir+'>';name='.history.jsonl.'+'a'*24+'.tmp'
        t=Description(self.dir+'/'+name,frozenset(EXCL),10,2,written=4,closed=4,size=4,sync=True,synced_size=True,parent=d);self.r.temps[t.path]=t;self.r.locks[d.opened]=(10,d.path,3)
        self.reject(self.r.mutation,self.e('renameat'),self.p,[base,'"'+name+'"',base,'"history.jsonl"'])
    def test_fsync_missing_post_stat(self):
        d=self.add(self.dir,{'O_RDONLY','O_NOFOLLOW','O_CLOEXEC','O_DIRECTORY'});self.r.locks[d.opened]=(10,d.path,3);self.r.pending_sync[d.opened]={'rename_line':4}
        self.reject(self.r.fd_op,self.e('fsync'),self.p,['4<'+self.dir+'>'])
    def test_unlock_missing_dirsync(self):
        d=self.add(self.dir,{'O_RDONLY','O_NOFOLLOW','O_CLOEXEC','O_DIRECTORY'});self.r.locks[d.opened]=(10,d.path,3);self.r.pending_sync[d.opened]={'rel':'anything'}
        self.reject(self.r.fd_op,self.e('flock'),self.p,['4<'+self.dir+'>','LOCK_UN'])
    def test_unknown_mmap_flags(self):self.reject(self.r.memory,self.e('mmap',ret='0x10000'),self.p,['NULL','4096','PROT_READ','MAP_PRIVATE|MAP_ANONYMOUS|MAP_UNKNOWN','-1','0'])
    def test_shared_writable_map(self):
        self.add('/usr/lib/aarch64-linux-gnu/gconv/gconv-modules.cache',{'O_RDONLY'})
        self.reject(self.r.memory,self.e('mmap',ret='0x10000'),self.p,['NULL','4096','PROT_READ|PROT_WRITE','MAP_SHARED','4</usr/lib/aarch64-linux-gnu/gconv/gconv-modules.cache>','0'])
    def test_upgrade_shared_even_denied(self):
        self.p.maps=[(0x10000,0x20000)];self.reject(self.r.memory,self.e('mprotect',ret='-1 EACCES (Permission denied)'),self.p,['0x10000','4096','PROT_WRITE'])
    def test_readonly_protection(self):
        self.p.maps=[(0x10000,0x20000)];self.r.memory(self.e('mprotect'),self.p,['0x10000','4096','PROT_READ'])
    def test_mmap_unknown_fd(self):self.reject(self.r.memory,self.e('mmap',ret='0x10000'),self.p,['NULL','4096','PROT_READ','MAP_PRIVATE','4</x>','0'])
    def test_package_mismatch(self):
        path=self.dir+'/package.json';d=self.add(path,{'O_RDONLY'});d.stat_seen=1;self.r.package_state[path]=(3,b'abc')
        self.reject(self.r.fd_op,self.e('read',ret='3'),self.p,['4<'+path+'>','"bad"','3'])
    def test_package_premature_eof(self):
        path=self.dir+'/package.json';d=self.add(path,{'O_RDONLY'});d.stat_seen=1;self.r.package_state[path]=(3,b'abc')
        self.reject(self.r.fd_op,self.e('read',ret='0'),self.p,['4<'+path+'>','""','3'])
    def test_package_correct_read_and_close(self):
        path=self.dir+'/package.json';d=self.add(path,{'O_RDONLY'});self.r.package_state[path]=(3,b'abc')
        self.r.fd_op(self.e('fstat'),self.p,['4<'+path+'>','{st_mode=S_IFREG|0600, st_size=3, ...}'])
        self.r.fd_op(self.e('read',ret='3'),self.p,['4<'+path+'>','"abc"','4'])
        self.r.fd_op(self.e('read',ret='0'),self.p,['4<'+path+'>','""','1'])
        self.r.fd_op(self.e('close'),self.p,['4<'+path+'>']);self.assertEqual(d.read_seen,3)
    def test_unexpected_network_even_denied(self):
        self.reject(self.r.event,self.e('socket','AF_INET, SOCK_DGRAM, IPPROTO_IP','-1 EPERM (Operation not permitted)'))
    def test_unapproved_syscall(self):self.reject(self.r.event,self.e('dup','4','5'))
    def test_unknown_pid(self):self.reject(self.r.event,self.e('close','4</x>',pid=11))
    def test_unproven_stdio(self):self.reject(self.r.fd,'2</dev/null>',self.p,self.e('write'))
    def test_unapproved_wait(self):self.reject(self.r.event,self.e('wait4','11, 0x100, WNOHANG, NULL'))
    def test_cwd_escape(self):self.reject(self.r.event,self.e('chdir','"/outside"'))
if __name__=='__main__':unittest.main(verbosity=2)
