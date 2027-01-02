#!/usr/bin/env python3
"""管理节点配置事务，保存前调用服务端 check-config 校验。"""
import datetime
import unicodedata
import secrets
import socket
import fcntl
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile
import shutil
import grp
import stat
import tomllib


def ask(label, default=None):
    prompt = label + (f' [{default}]' if default is not None else '') + ': '
    if width(prompt) + 4 > dimensions()[0]:
        wrapped(label)
        prompt = f'[{default}] > ' if default is not None and width(str(default))+8 < dimensions()[0] else '> '
        if default is not None and prompt == '> ':
            wrapped('默认 ' + str(default))
    value = input(prompt).strip()
    if value == '/q':
        raise ValueError('已返回')
    return value or default or ''


def flag(label, default):
    while True:
        value = ask(label + ' (y/n)', 'y' if default else 'n').lower()
        if value in ('y', 'yes', '开', '是', '1'):
            return True
        if value in ('n', 'no', '关', '否', '0'):
            return False
        print('请输入 y 开启或 n 关闭。')


def absolute(value):
    if not Path(value).is_absolute():
        raise ValueError('必须使用绝对路径')
    return value


def check(bin_path, path):
    subprocess.run([bin_path, str(path), 'check-config'], check=True)


def managed(path):
    return path.parent in (Path('/etc/mengling'), Path('/etc/mengling/nodes'))


def secure_dir(path, gid):
    path.mkdir(mode=0o710, exist_ok=True)
    if path.is_symlink() or not path.is_dir() or path.stat().st_uid != 0:
        raise ValueError('不安全的证书目录: ' + str(path))
    os.chown(path, 0, gid)
    os.chmod(path, 0o710)


def root_path_field(text, field, value):
    # key_file is also legal inside [node_ech]. Never rewrite that table.
    expected = tomllib.loads(text)
    expected[field] = str(value)
    updated, count = re.subn(r'(?m)^' + re.escape(field) + r'[ \t]*=.*$',
        lambda _: field + ' = ' + json.dumps(str(value), ensure_ascii=False), text, count=1)
    if count != 1 or tomllib.loads(updated) != expected:
        raise ValueError('请检查根级证书路径，其他配置不得改变')
    return updated


def prepare_tls(path, temp):
    if not managed(path):
        return None
    if os.geteuid() != 0:
        raise ValueError('系统节点配置需要管理员权限')
    gid = grp.getgrnam('mengling').gr_gid
    text = Path(temp).read_text()
    cfg = tomllib.loads(text)
    if any(not isinstance(cfg.get(k), str) for k in ('cert_file', 'key_file')):
        raise ValueError('缺少有效证书或私钥配置')
    sources = [Path(absolute(cfg[k])) for k in ('cert_file', 'key_file')]
    base = Path('/etc/mengling/tls')
    # Already deployed immutable pair: do not duplicate on every edit.
    if all(x.parent == sources[0].parent and x.parent.parent == base and
           x.name == name and not x.is_symlink() and x.is_file() and
           x.stat().st_uid == 0 and x.stat().st_gid == gid and
           stat.S_IMODE(x.stat().st_mode) == 0o640
           for x, name in zip(sources, ('fullchain.pem', 'privkey.pem'))) and not sources[0].parent.is_symlink() and not base.is_symlink():
        return None
    secure_dir(base, gid)
    dest = Path(tempfile.mkdtemp(prefix='pair-', dir=base))
    try:
        secure_dir(dest, gid)
        for k, source, name in zip(('cert_file', 'key_file'), sources, ('fullchain.pem', 'privkey.pem')):
            target = dest / name
            if not source.is_file():
                raise ValueError('证书或私钥不存在或不是普通文件')
            with source.open('rb') as inp:
                if not stat.S_ISREG(os.fstat(inp.fileno()).st_mode):
                    raise ValueError('证书必须为普通文件')
                with target.open('xb') as out:
                    os.fchmod(out.fileno(), 0o600)
                    shutil.copyfileobj(inp, out)
                    os.fchown(out.fileno(), 0, gid)
                    os.fchmod(out.fileno(), 0o640)
                    out.flush(); os.fsync(out.fileno())
            text = root_path_field(text, k, target)
        parsed = tomllib.loads(text)
        if any(parsed[k] != str(dest / n) for k, n in zip(('cert_file','key_file'), ('fullchain.pem','privkey.pem'))):
            raise ValueError('证书路径替换失败')
        Path(temp).write_text(text)
        for name in ('fullchain.pem', 'privkey.pem'):
            subprocess.run(['runuser','-u','mengling','--','test','-r',str(dest/name)], check=True)
        if shutil.which('openssl'):
            cert_pub = subprocess.check_output(['openssl', 'x509', '-in', str(dest/'fullchain.pem'), '-pubkey', '-noout'])
            key_pub = subprocess.check_output(['openssl', 'pkey', '-in', str(dest/'privkey.pem'), '-passin', 'pass:', '-pubout'])
            if cert_pub != key_pub:
                raise ValueError('证书与私钥不匹配')
        return dest
    except BaseException:
        shutil.rmtree(dest)
        raise


def transaction(path, bin_path, content=None, editor=False, new=False, expected=None, cert_unit=None, apply_live=False, site_mode=''):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with open(path.parent / ('.' + path.name + '.lock'), 'a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if path.is_symlink() or (new and path.exists()) or (not new and not path.is_file()):
            raise ValueError('配置不存在、已存在或为符号链接')
        original = None if new else path.read_bytes()
        if expected is not None and expected != original:
            raise ValueError("配置已变更，请重新读取")
        fd, temp = tempfile.mkstemp(prefix='.ml-', dir=path.parent)
        deployed = None
        committed = False
        undo_site = contextlib.ExitStack()
        try:
            with os.fdopen(fd, 'wb') as out:
                out.write(original if editor else content)
            if editor:
                subprocess.run(shlex.split(os.environ.get('EDITOR') or ('nano' if shutil.which('nano') else 'vi')) + [temp], check=True)
            if site_mode=='1':
                original_site=Path(temp).read_text()
                updated=site_prepare(path,original_site,bin_path,undo_site)
                Path(temp).write_text(updated)
            if site_mode=='external':
                text=external_config(path,Path(temp).read_text(),undo_site)
                Path(temp).write_text(text)
            deployed = prepare_tls(path, temp)
            check(bin_path, temp)
            if site_mode in ('1','external'):
                site_check(bin_path,temp)
            if managed(path):
                os.chown(temp, 0, grp.getgrnam('mengling').gr_gid)
                os.chmod(temp, 0o640)
                subprocess.run(['runuser', '-u', 'mengling', '--', 'test', '-r', str(temp)], check=True)
            if cert_unit or (new and managed(path)):
                candidate = read_config(Path(temp))
                verify_pair(candidate['cert_file'],candidate['key_file'],candidate['public_host'])
            if not cert_unit and ask('通过静态检查，保存配置？请输入 yes') != 'yes':
                raise ValueError('已取消，原配置未改动')
            if original is not None:
                history = path.parent / (path.name + '.history')
                history.mkdir(mode=0o700, exist_ok=True)
                stamp = datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
                with (history / (stamp + '.toml')).open('xb') as backup:
                    backup.write(original)
                    backup.flush()
                    os.fsync(backup.fileno())
            if managed(path):
                os.chown(temp, 0, grp.getgrnam('mengling').gr_gid)
                os.chmod(temp, 0o640)
            else:
                os.chmod(temp, 0o600)
            with open(temp, 'rb') as saved:
                os.fsync(saved.fileno())
            if new:
                with open(path.parent / '.create.lock', 'a') as guard:
                    fcntl.flock(guard, fcntl.LOCK_EX)
                    cfg = read_config(Path(temp))
                    _, port, h3 = endpoint(cfg)
                    problem = conflicts(path.parent.parent, port, h3)
                    if problem or os.path.lexists(cfg['devices_file']):
                        raise ValueError(problem or '数据库已存在，请更换名称')
                    os.link(temp, path)
            else:
                os.replace(temp, path)
            if apply_live:
                try:
                    restart_checked(cert_unit,candidate)
                except BaseException:
                    print('新证书未通过在线检查，恢复原配置并尝试重启。')
                    with tempfile.NamedTemporaryFile(dir=path.parent,delete=False) as old:
                        old.write(original)
                        if managed(path):
                            os.fchown(old.fileno(),0,grp.getgrnam('mengling').gr_gid)
                            os.fchmod(old.fileno(),0o640)
                    os.replace(old.name,path)
                    run('systemctl','restart',cert_unit)
                    raise
            committed = True
            undo_site.pop_all()
            dirfd = os.open(path.parent, os.O_DIRECTORY)
            try:
                os.fsync(dirfd)
            finally:
                os.close(dirfd)
            if not cert_unit:
                print('已保存；运行中服务未自动重启。')
        finally:
            Path(temp).unlink(missing_ok=True)
            if deployed is not None and not committed:
                shutil.rmtree(deployed)
            undo_site.close()


def certificate_paths(host=None):
    if host and re.fullmatch(r'[A-Za-z0-9.-]+', host) and '..' not in host and host not in ('.', '..'):
        candidates = [
            (f'/root/cert/{host}/fullchain.pem',
             f'/root/cert/{host}/privkey.pem'),
            (f'/etc/letsencrypt/live/{host}/fullchain.pem',
             f'/etc/letsencrypt/live/{host}/privkey.pem'),
            (f'/root/.acme.sh/{host}_ecc/fullchain.cer',
             f'/root/.acme.sh/{host}_ecc/{host}.key'),
            (f'/root/.acme.sh/{host}/fullchain.cer',
             f'/root/.acme.sh/{host}/{host}.key'),
            (f'/etc/mengling/tls/{host}/fullchain.pem',
             f'/etc/mengling/tls/{host}/privkey.pem'),
            (f'/etc/ssl/{host}/fullchain.pem',
             f'/etc/ssl/{host}/privkey.pem'),
        ]
        found = []
        for cert, key in candidates:
            if Path(cert).is_file() and Path(key).is_file():
                found.append((cert, key))

        if found:
            print('检测到以下 TLS 证书：')
            for i, (cert, key) in enumerate(found, 1):
                print(f'{i}. {cert}')
            print('0. 手动指定证书')
            choice = ask('请选择', '1')
            if choice.isdigit() and 1 <= int(choice) <= len(found):
                return found[int(choice) - 1]
        else:
            print('未找到已有证书。')
            if os.geteuid()==0 and flag('使用 Certbot 申请',False):
                issue(host)
                if (LIVE/host/'fullchain.pem').is_file():
                    return str(LIVE/host/'fullchain.pem'),str(LIVE/host/'privkey.pem')

    cert = absolute(ask('证书绝对路径'))
    sibling = str(Path(cert).with_name('privkey.pem'))
    key = absolute(ask('私钥绝对路径',
                       sibling if Path(sibling).is_file() else None))
    return cert, key


def renew(path, bin_path):
    original = path.read_bytes()
    text = original.decode()
    cert, key = certificate_paths()
    for k, value in zip(('cert_file', 'key_file'), (cert, key)):
        text = root_path_field(text, k, value)
    transaction(path, bin_path, text.encode(), expected=original)


NAME = r'[A-Za-z0-9_-]{1,64}'


def configs(root):
    for path in [root / 'config.toml', *sorted((root / 'nodes').glob('*.toml'))]:
        if path.is_file() and not path.is_symlink():
            yield path


def read_config(path):
    with path.open('rb') as stream:
        return tomllib.load(stream)


def endpoint(cfg):
    ip, port = cfg['listen_addr'].rsplit(':', 1)
    h3 = cfg.get('h3_enabled', cfg.get('relay_enabled', False) and cfg.get('relay_udp_enabled', False))
    return ip.strip('[]'), int(port), h3


def command(*args):
    try:
        result = subprocess.run(args, capture_output=True, text=True, timeout=4)
        if not result.returncode:
            return result.stdout.strip()
    except (OSError, subprocess.TimeoutExpired, UnicodeError):
        pass
    return ''


def dimensions():
    try:
        w, h = os.get_terminal_size(1)
    except OSError:
        w, h = shutil.get_terminal_size((80, 24))
    return (w or 80) - 1, (h or 24)


def width(text):
    return sum(2 if unicodedata.east_asian_width(c) in 'WF' else 1 for c in text)


def fit(text, limit):
    if width(text) <= limit:
        return text
    end = text[-5:] if limit >= 12 else ''
    head = ''
    for char in text:
        if width(head + char + '..' + end) > limit:
            break
        head += char
    return head + '..' + end


def wrapped(text):
    limit, _ = dimensions()
    line = ''
    for char in text:
        if line and width(line + char) > limit:
            print(line)
            line = ''
        line += char
    print(line)


MENU = [
    '1 节点列表', '2 新建节点', '5 服务状态', '20 导出节点链接',
    '6 启动', '7 停止', '8 重启', '30 开机自启',
    '9 设备列表', '10 授权设备', '11 撤销授权', '28 流量配额',
    '12 注册状态', '13 开放申请', '14 关闭申请', '15 授权 ID',
    '3 编辑配置', '4 配置检查', '16 历史回滚', '26 备份配置',
    '32 DNS 设置', '31 防火墙', '19 网页回落', '29 证书管理',
    '17 系统日志', '22 DoH ECH', '21 监控授权', '23 网络优化',
    '18 功能说明', '24 版本许可', '25 日志管理', '27 卸载程序', '33 移除节点', '34 节点 ECH',
]


# ML compact menus v4
def ml_columns(labels, w):
    step = max((width(t) for t in labels), default=1) + 3
    return max(1, min(4, (w + 3) // step))

def grid(items, w):
    labels = list(items)
    n = ml_columns(labels, w)
    step = min(23, (w + 3) // n)
    for pos in range(0, len(labels), n):
        yield ''.join(t + ' ' * max(0,step-width(t)) for t in labels[pos:pos+n]).rstrip()

def ml_browse(group):
    titles = dict(a='节点管理', b='设备授权', c='运行监控', d='网络设置',
                  g='配置与网站', h='系统维护', i='帮助与许可')
    entries = {int(t.split()[0]):t.split(maxsplit=1)[1] for t in MENU}
    keys = sorted(GROUPS[group] if group else entries)
    labels = [f'{k:2}  {entries[k]}' for k in keys]
    pos = 0
    while True:
        w,h = dimensions()
        n = ml_columns(labels,w)
        rows = max(1,h-3)
        size = n*rows
        pos = min(pos//size*size, (len(keys)-1)//size*size)
        end = min(len(keys),pos+size)
        title = titles.get(group,'全部功能')+' · '+str(len(keys))+' 项'
        if len(keys)>size:
            title += f'  {pos//size+1}/{(len(keys)+size-1)//size} 页'
            if width(title)>w: title=f'{len(keys)} 项  {pos//size+1}/{(len(keys)+size-1)//size} 页'
        wrapped(title)
        step = min(23,(w+3)//n)
        for i in range(pos,end,n):
            line = ''.join(t+' '*max(0,step-width(t)) for t in labels[i:min(i+n,end)])
            wrapped(line.rstrip())
        if len(keys)>size:
            wrapped('p 上页   n 下页')
        ans = input('编号 / 回车返回 > ' if w>=20 else '编号 > ').strip().lower()
        if ans in ('','0','/q'):return
        if ans in ('p','n'):
            pos = max(0,pos-size) if ans=='p' else (end if end<len(keys) else pos)
            continue
        if re.fullmatch('[0-9]{1,2}',ans) and int(ans) in keys:
            os.write(3,str(int(ans)).encode())
            return
        print('无效编号')

def ml_bytes(text):
    from decimal import Decimal
    m=re.fullmatch(r'([0-9]{1,19}(?:\.[0-9]{1,8})?)\s*([KMGT]I?B|B)',text.upper().strip())
    if not m:raise ValueError('请输入带单位的容量，例如 100GB 或 1.5TiB')
    unit=m[2]
    v=Decimal(m[1])*(1024 if 'I' in unit else 1000)**'BKMGT'.index(unit[0])
    if v!=int(v) or not 1<=v<2**63:raise ValueError('容量必须是有效的正整数字节数')
    return int(v)

def ml_size(v):
    for unit in ('B','KB','MB','GB','TB','PB','EB'):
        if v<1000:return f'{v:.3f}'.rstrip('0').rstrip('.')+' '+unit
        v/=1000

def ml_quota(path,binary):
    periods={'day':'每日','month':'每月','auth':'不自动重置'}
    def call(*args):
        cmd=[str(binary),str(path),*args]
        cwd=None
        if os.geteuid()==0 and path.parent in (Path('/etc/mengling'),Path('/etc/mengling/nodes')):
            import pwd
            try:pwd.getpwnam('mengling')
            except KeyError:pass
            else:
                cwd='/var/lib/mengling'
                cmd=['runuser','-u','mengling','--',*cmd]
        r=subprocess.run(cmd,cwd=cwd,text=True,capture_output=True,timeout=20)
        if r.returncode:
            raise ValueError('服务端操作失败：'+(r.stderr.strip() or r.stdout.strip() or str(r.returncode))[-300:])
        return r.stdout.strip()
    def device():
        rows=[]
        for line in call('list').splitlines():
            parts=line.split()
            if len(parts)<2 or parts[-1]!='UTC':continue
            if not re.fullmatch('[A-Za-z0-9_.-]{1,128}',parts[0]) or parts[0]=='total':continue
            rows.append(parts[:2])
        if not rows:
            print('未找到可选设备')
            return
        pos=0
        while True:
            w,h=dimensions()
            size=max(1,h-4)
            pos=min(pos//size*size,(len(rows)-1)//size*size)
            print('选择设备 ·',len(rows),'台')
            for i,(uid,state) in enumerate(rows[pos:pos+size],pos+1):
                state={'authorized':'已授权','pending':'待授权','revoked':'已撤销','expired':'已过期'}.get(state,'其他')
                print(str(i),fit(uid,max(5,w-width(state)-len(str(i))-2)),state)
            if len(rows)>size:print('p 上页  n 下页')
            v=ask('编号或回车返回').lower()
            if not v or v=='0':return
            if v=='n' and pos+size<len(rows):pos+=size
            elif v=='p':pos=max(0,pos-size)
            elif re.fullmatch('[1-9][0-9]{0,8}',v) and int(v)<=len(rows):return rows[int(v)-1][0]
    def view(owner,*op):
        data=json.loads(call('quota',owner,*op))
        if not isinstance(data,list):raise ValueError('无法识别配额结果')
        scope='total' if owner=='total' else 'device'
        own=None
        for row in data:
            if row['scope']==scope:own=row
            wrapped(('总配额' if row['scope']=='total' else '设备配额')+'  '+ml_size(row['cap'])+' · '+periods[row['period']])
            wrapped('已预留 '+ml_size(row['used'])+'  剩余 '+ml_size(row['left']))
            if row['reset']:
                wrapped('重置 '+datetime.datetime.fromtimestamp(row['reset'],datetime.timezone.utc).strftime('%Y-%m-%d %H:%M UTC'))
        if not own:wrapped('未设置总配额' if owner=='total' else '未单独限制此设备')
        return own
    while True:
        wrapped('流量配额 · '+path.stem)
        print('1 节点总配额\n2 设备配额\n0 返回')
        v=ask('选择')
        if v in ('','0'):return
        if v not in ('1','2'):continue
        owner='total' if v=='1' else device()
        if not owner:continue
        label='当前设备库的全部设备' if owner=='total' else '设备 '+owner
        wrapped(label)
        current=view(owner,'show')
        print('1 设置额度')
        if current:print('2 清零已预留流量\n3 关闭此配额')
        v=ask('选择或回车返回')
        if v=='1':
            wrapped('GB 按 1000 进位，GiB 按 1024 进位')
            amount=ask('容量，例如 100GB 或 1TiB')
            if not amount:continue
            value=ml_bytes(amount)
            print('1 每日 UTC 零点\n2 每月 1 日 UTC 零点\n3 不自动重置')
            period={'1':'day','2':'month','3':'auth'}.get(ask('重置周期'))
            if not period:continue
            op=('set',str(value),period)
            desc='设置 '+amount.strip()+'（'+str(value)+' 字节） · '+periods[period]
            wrapped('调整配额保留原预留量，续期不清零。')
        elif current and v=='2':
            op=('reset',)
            desc='清零已预留流量，保留上限'
        elif current and v=='3':
            op=('set','0',current['period'])
            desc='关闭此配额，保留预留记录'
        else:continue
        wrapped(label)
        wrapped(desc)
        if ask('输入 yes 确认，回车取消')!='yes':
            print('已取消')
            continue
        view(owner,*op)
        print('操作完成')

def nodes(root):
    for path in configs(root):
        if path.parent == root:
            yield 'mengling.service', '默认节点', path
        elif re.fullmatch(NAME, path.stem):
            yield f'mengling@{path.stem}.service', path.stem, path


def states_for(items):
    states = {}
    if items:
        data = command('systemctl', 'show', '-p', 'Id,ActiveState', *(item[0] for item in items))
        for block in data.split('\n\n'):
            info = dict(row.split('=', 1) for row in block.splitlines() if '=' in row)
            states[info.get('Id')] = info.get('ActiveState')
    return states


def switch(value):
    return '开' if value else '关'


def node_line(item, states, w):
    unit, name, path = item
    labels = dict(active='运行中', inactive='已停止', failed='失败',
                  activating='启动中', deactivating='停止中', reloading='重载中')
    status = labels.get(states.get(unit), '未知')
    try:
        cfg = read_config(path)
        ip, port, h3 = endpoint(cfg)
        routing = cfg.get('routing', {})
        suffix = f' {status} :{port}'
        if cfg.get('node_ech'):
            suffix += ' ECH配置双钥' if cfg['node_ech'].get('previous_key_file') else ' ECH已配置'
        if w >= 42:
            suffix += ' 配置 H2+H3' if h3 else ' 配置 H2'
        if w >= 62:
            suffix += ' PPL' + switch(cfg.get('ppl_enabled', True))
            suffix += ' DNS' + switch(routing.get('dns_enabled', True))
        if w >= 87:
            suffix += ' UDP' + switch(cfg.get('relay_udp_enabled', False))
            if routing.get('doh_ech'):
                suffix += ' DoH ECH'
    except (ValueError, KeyError, OSError, AttributeError, TypeError):
        suffix = f' {status} 配置异常'
    return fit(fit(name, max(3, w - width(suffix))) + suffix, w)


def dashboard(root, current):
    w, h = dimensions()
    items = list(nodes(root))
    selected = next((item for item in items if item[0] == current), None)
    print(f'梦灵 ML | {len(items)} 节点')
    if selected:
        print(node_line(selected,states_for([selected]),w))
        try:
            print(cert_days(read_config(selected[2])['cert_file']))
        except (OSError, ValueError, KeyError, TypeError):
            print('证书状态未知')
        options=['1 节点列表','2 新建节点','a 节点管理','b 设备授权','c 运行监控','d 网络设置','e 证书管理','f 配额管理','g 配置与网站','h 系统维护','i 帮助许可']
        if h < 11 or (w<29 and h<17):
            options=['1 节点列表','2 新建节点','e 证书管理']
        options += ['m 全部功能','0 退出']
        if (len(options)+ml_columns(options,w)-1)//ml_columns(options,w)>h-4:
            options=['1 节点列表','2 新建节点','m 全部功能','0 退出']
        print(*grid(options,w),sep='\n')
    else:
        print(*grid(['2 新建节点','29 证书管理','23 网络优化','18 功能说明','24 版本许可'],w),sep='\n')
        print('0 退出')


GROUPS = dict(a=[1,2,5,6,7,8,20,30,33],b=[9,10,11,12,13,14,15,21],
              c=[5,17,21],d=[22,23,31,32,34],g=[3,4,16,19,26],h=[25,27],i=[18,24])


def browse(root, current, select, group=None):
    if not select:
        return ml_browse(group)
    items = list(nodes(root)) if select else MENU
    if group:
        items = [label for label in MENU if int(label.split()[0]) in GROUPS[group]]
    if not items:
        print('暂无节点，输入 2 创建。')
        return
    start = 0
    while True:
        w, h = dimensions()
        rows = items if select else list(grid(items, w))
        size = max(1, h - 4)
        start = min(start, ((len(rows) - 1) // size) * size)
        page = rows[start:start+size]
        print(('节点' if select else '菜单') + f' {start+1}-{start+len(page)}/{len(rows)}')
        if select:
            states = states_for(page)
            for i, item in enumerate(page, start+1):
                prefix = ('*' if item[0] == current else ' ') + str(i) + ' '
                print(prefix + node_line(item, states, w-len(prefix)))
        else:
            print(*page, sep='\n')
        if len(rows) > size:
            print('n 下页  p 上页')
        answer = input('序号或回车返回 > ').strip().lower()
        if not answer or answer == '0':
            return
        if answer in ('n', 'p'):
            start = max(0, min(((len(rows)-1)//size)*size, start + (size if answer=='n' else -size)))
            continue
        if not select and answer in {s.split()[0] for s in items}:
            os.write(3, answer.encode())
            return
        if select and re.fullmatch('[1-9][0-9]{0,8}', answer) and int(answer) <= len(items):
            unit, name, path = items[int(answer)-1]
            if name not in node_line(items[int(answer)-1], states, w-len(answer)-2):
                wrapped(name)
                if not flag('切换到此节点', False):
                    continue
            os.write(3, unit.encode())
            return
        print('无效序号')


CLOUDFLARE = ['https://cloudflare-dns.com/dns-query']


def choose_upstream(old=None):
    print('1 Cloudflare（自动）')
    wrapped(CLOUDFLARE[0])
    wrapped('优先 DoH，失败后尝试 DoT。')
    print('2 客户端指定')
    if old is not None:
        print('3 保留原上游')
    while True:
        choice = ask('DNS 上游', '3' if old is not None else '1')
        if choice == '1':
            return CLOUDFLARE
        if choice == '2':
            wrapped('未指定服务端上游时，部分请求可能无法解析。')
            return []
        if choice == '3' and old is not None:
            return old
        print('请输入上方序号。')


def replace_node_ech(text, entry):
    """Only edit a standalone node_ech table. Verify all other parsed values."""
    expected = tomllib.loads(text)
    if 'node_ech' in expected:
        header = re.search(r'(?m)^[ \t]*\[node_ech\][ \t]*(?:#.*)?$', text)
        if not header:
            raise ValueError('请先将节点 ECH 整理为独立的 [node_ech] 配置段')
        end = re.compile(r'(?m)^[ \t]*\[').search(text, header.end())
        text = text[:header.start()] + (text[end.start():] if end else '')
        del expected['node_ech']
    if entry is not None:
        expected['node_ech'] = entry
        text = text.rstrip() + '\n\n[node_ech]\n'
        for name, value in entry.items():
            text += name + ' = ' + json.dumps(value, ensure_ascii=False) + '\n'
    if tomllib.loads(text) != expected:
        raise ValueError('检测到其他配置变化，取消保存')
    return text.encode()


def node_ech_settings(path, binary):
    original = path.read_bytes()
    text = original.decode()
    cfg = tomllib.loads(text)
    old = cfg.get('node_ech')
    if old is not None and (not isinstance(old, dict) or
            set(old) - {'key_file', 'public_name', 'previous_key_file'}):
        raise ValueError('不支持的节点 ECH 配置')
    grace = old is not None and 'previous_key_file' in old
    wrapped('节点 ECH 配置（磁盘） ' + ('新旧双钥' if grace else '单钥' if old is not None else '关闭'))
    wrapped('实际协商请看握手统计。换钥后仅发布新链接，旧钥在手动退役并重启之前仍有效。')
    choice = ask('1 启用  2 轮换  3 退役旧钥  4 关闭  0 返回','0')
    if choice == '0':
        return
    allowed = {'1'} if old is None else {'3' if grace else '2','4'}
    if choice not in allowed:
        raise ValueError('当前状态不支持此操作')
    created = None
    entry = None
    if choice in ('1','2'):
        name = old['public_name'] if old else ask('公开域名').lower()
        if not cfg.get('public_host') or name == cfg['public_host'].lower() or not name:
            raise ValueError('需先配置业务域名，且公开域名须与其不同')
        if managed(path):
            import pwd
            account = pwd.getpwnam('mengling')
            folder = Path('/etc/mengling/ech')
            secure_dir(folder, grp.getgrnam('mengling').gr_gid)
        else:
            folder = path.parent
        fd, filename = tempfile.mkstemp(prefix='ech-', dir=folder)
        created = Path(filename)
        entry = dict(public_name=name, key_file=filename)
        if old:
            entry['previous_key_file'] = old['key_file']
        try:
            with os.fdopen(fd, 'wb') as out:
                out.write(secrets.token_bytes(32))
                out.flush()
                os.fsync(fd)
                if managed(path):
                    os.fchown(fd, account.pw_uid, account.pw_gid)
                os.fchmod(fd, 0o400)
        except BaseException:
            created.unlink(missing_ok=True)
            raise
    elif choice == '3':
        wrapped('仍使用旧配置的设备会连接失败。旧文件留供回滚，退役不擦除文件。')
        entry = dict(old)
        del entry['previous_key_file']
    else:
        wrapped('关闭后不再要求节点 ECH。已有严格客户端不会自动降级。')
        if ask('确认关闭请输入 OFF') != 'OFF':
            return
    try:
        content = replace_node_ech(text, entry)
        transaction(path, binary, content, expected=original)
    except BaseException:
        # A directory fsync may fail after the configuration has been committed.
        if created and str(created) not in path.read_text():
            created.unlink(missing_ok=True)
        raise
    wrapped('请在维护窗口用菜单 8 重启，核对状态后用 20 导出。旧密钥文件需单独安全保管。')


def ech_settings(path, binary):
    import base64
    import ipaddress
    original = path.read_bytes()
    text = original.decode()
    cfg = tomllib.loads(text)
    route = cfg.get('routing', {})
    old = route.get('doh_ech')
    wrapped('仅用于服务端路由解析时访问 DoH 上游，要求 ECH 协商成功。此设置不启用客户端到节点的 ECH，菜单 34 管理节点 ECH。')
    wrapped('不改变手机到节点的 TLS，也不覆盖客户端转发的 DNS 报文。')
    wrapped('当前配置 ' + (old['host'] + ' / ' + old['address'] if old else '关闭'))
    choice = ask('1 配置或更新  2 关闭  0 返回', '0')
    if choice == '0' or (choice == '2' and not old):
        return
    if choice not in ('1','2'):
        raise ValueError('无效操作')
    if old:
        match = re.search(r'(?m)^[ \t]*\[routing\.doh_ech\][ \t]*(?:#.*)?$', text)
        if not match:
            raise ValueError('内联配置请使用菜单 3，原配置未变。')
        after = text[match.end():]
        end = re.search(r'(?m)^[ \t]*\[', after)
        text = text[:match.start()] + (after[end.start():] if end else '')
        del route['doh_ech']
    if choice == '1':
        if not route.get('dns_enabled', True):
            raise ValueError('请先在 32 开启服务端 DNS。')
        host = ask('DoH 证书域名', (old or {}).get('host')).lower()
        ip = ipaddress.ip_address(ask('上游公网 IP'))
        port = int(ask('HTTPS 端口', '443'))
        if not ip.is_global or ip.is_multicast or not 1 <= port <= 65535:
            raise ValueError('需要公网单播 IP 和有效端口')
        addr = f'[{ip}]:{port}' if ip.version == 6 else f'{ip}:{port}'
        raw = ask('ECHConfigList 的标准 Base64')
        if not raw or len(raw)>90000 or not base64.b64decode(raw,validate=True):
            raise ValueError('ECHConfigList 无效')
        entry = dict(host=host,address=addr,ech_config_base64=raw)
        cfg.setdefault('routing',{})['doh_ech'] = entry
        text = text.rstrip() + '\n\n[routing.doh_ech]\n'
        for key,value in entry.items():
            text += key + ' = ' + json.dumps(value) + '\n'
    if tomllib.loads(text) != cfg:
        raise ValueError('配置结构复杂，请用菜单 3 编辑。原文件未变。')
    if choice == '2':
        wrapped('即将关闭严格 ECH，恢复普通路由解析。')
    transaction(path, binary, text.encode(), expected=original)
    wrapped('请用 8 重启生效。配置检查不代表已经协商成功。')


def dns_settings(path, bin_path):
    original = path.read_bytes()
    text = original.decode()
    cfg = tomllib.loads(text)
    route = cfg.setdefault('routing', {})
    enabled = route.get('dns_enabled', True)
    fallback = route.get('dns_system_fallback', False)
    upstream = route.get('relay_dns_resolvers', [])
    wrapped(str(path))
    print('服务端 DNS', switch(enabled), '（已配置）' if 'dns_enabled' in route else '（默认值）')
    wrapped('上游 ' + (', '.join(upstream) or '未指定，依赖客户端选择或允许的回退'))
    if route.get('doh_ech'):
        wrapped('路由域名解析使用严格 DoH ECH。菜单 22 管理。以下为转发 DNS 设置。')
    if enabled and upstream == CLOUDFLARE:
        wrapped('内置策略优先 DoH，失败后尝试 DoT。')
    print('系统回退', switch(fallback))
    if enabled and not upstream and not fallback:
        wrapped('客户端未指定可用上游时，查询可能失败。')
    if not flag('修改 DNS 设置', False):
        return
    enabled = flag('开启服务端 DNS', enabled)
    if not enabled and route.get('doh_ech'):
        raise ValueError('请先在 22 关闭路由解析的 DoH ECH。')
    if enabled:
        upstream = choose_upstream(upstream)
        fallback = flag('允许系统 DNS 回退（可能明文解析）', fallback)
    else:
        wrapped('依赖服务端解析的域名请求将失败。')
        fallback = False
    updates = dict(dns_enabled=enabled, relay_dns_resolvers=upstream, dns_system_fallback=fallback)
    route.update(updates)
    header = re.search(r'(?m)^[ \t]*\[routing\][ \t]*(?:#[^\n]*)?$', text)
    before = tomllib.loads(text)
    if not header:
        text = text.rstrip() + '\n\n[routing]\n'
        header = re.search(r'(?m)^\[routing\]$', text)
    start = header.end()
    next_table = re.search(r'(?m)^[ \t]*\[', text[start:])
    end = start + next_table.start() if next_table else len(text)
    block = text[start:end].strip('\n') + '\n'
    for key, value in updates.items():
        literal = json.dumps(value, ensure_ascii=False)
        pattern = r'(?m)^([ \t]*' + key + r'[ \t]*=[ \t]*)(true|false|\[[^\[\]#]*\])([ \t]*(?:#.*)?)$'
        block, count = re.subn(pattern, lambda m: m[1]+literal+m[3], block)
        if not count:
            block += key + ' = ' + literal + '\n'
    updated = text[:start] + '\n' + block + text[end:]
    try:
        if tomllib.loads(updated) != cfg:
            raise ValueError()
    except ValueError:
        raise ValueError('复杂 TOML 布局，请用菜单 3 编辑。原文件未变。')
    if before == cfg:
        print('设置未变。')
        return
    print('准备保存 DNS', switch(enabled), '系统回退', switch(fallback))
    wrapped('上游 ' + (', '.join(upstream) or '未指定'))
    transaction(path, bin_path, updated.encode(), expected=original)
    print('运行中的节点需用 8 重启生效。')


def firewall(port, h3):
    wrapped(f'请核对入站端口 {port}/TCP' + (f' 和 {port}/UDP' if h3 else '') + '，云安全组需另查。')
    ufw = command('env', 'LC_ALL=C', 'ufw', 'status')
    if ufw.startswith('Status: active'):
        hits = [line for line in ufw.splitlines() if re.search(rf'(?<!\d){port}(?!\d)', line)]
        print('UFW 已启用，相关规则（仅供核对）', *hits[:6] or ['未找到直接匹配'], sep='\n')
    elif command('firewall-cmd', '--state') == 'running':
        for proto in (['tcp', 'udp'] if h3 else ['tcp']):
            opened = command('firewall-cmd', '--query-port', f'{port}/{proto}')
            print(f'firewalld 默认区域 {port}/{proto}', '已显式放行' if opened == 'yes' else '未确认放行')
    else:
        rules = command('nft', 'list', 'ruleset') or command('iptables', '-S')
        print('检测到本机规则，请核对入站策略。' if rules else '未能确认本机防火墙状态。')
    wrapped('以上检查不会修改规则，也无法确认公网可达性。')


def conflicts(root, port, h3, skip=None):
    for other in configs(root):
        if other == skip:
            continue
        try:
            ip, used, _ = endpoint(read_config(other))
        except (ValueError, KeyError, OSError, AttributeError, TypeError):
            print(f'无法检查配置 {other.name!r}，请手动核对。')
            continue
        if used == port and (':' not in ip or ip == '::'):
            return f'{other.name!r} 已配置 TCP {port}，请换端口以便同时运行'
    for kind, label in [(socket.SOCK_STREAM, 'TCP'), (socket.SOCK_DGRAM, 'UDP')][:2 if h3 else 1]:
        try:
            with socket.socket(socket.AF_INET, kind) as sock:
                if kind == socket.SOCK_STREAM:
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                sock.bind(('0.0.0.0', port))
                if kind == socket.SOCK_STREAM:
                    sock.listen()
        except OSError as exc:
            return f'{label} {port} 无法监听，{exc}'
    return None


def create(root, bin_path):
    state = Path('/var/lib/mengling') if root == Path('/etc/mengling') else root / 'nodes'
    def taken(name):
        return (name == 'default' or os.path.lexists(root / 'nodes' / (name + '.toml'))
                or os.path.lexists(state / (name + '.sqlite3')))
    first = not any(configs(root)) and not taken('ML-01')
    print('输入 /q 可取消创建')
    wrapped('【1/3】节点身份   直接回车采用' + (' ML-01' if first else '随机名称'))
    while True:
        node = ask('节点名称（1–64 位英文字母、数字、下划线或短横线）')
        if not node:
            node = 'ML-01' if first else 'ML-' + secrets.token_hex(4)
            while taken(node):
                node = 'ML-' + secrets.token_hex(4)
        if re.fullmatch(NAME, node) and not taken(node):
            break
        print('名称无效、已保留或已有配置 / 数据库，请重新输入。')
    print('本次创建', node)
    host = ask('公网域名（与证书一致）')
    while not host:
        host = ask('域名不能为空，请重新输入')
    host = domain(host)
    cert, key = certificate_paths(host)
    if not all(Path(p).is_file() for p in (cert, key)):
        raise ValueError('证书或私钥不存在')
    wrapped('【2/3】功能选择   回车采用方括号内的默认值')
    ppl = flag('开启 PPL（允许客户端协商帧填充，会增加少量流量）', True)
    dns = flag('开启服务端 DNS（关闭后依赖服务端解析的域名请求会失败）', True)
    upstream = choose_upstream() if dns else []
    udp = flag('允许转发 UDP 流量', False)
    h3 = udp and flag('开启 H3（需要放行同端口 UDP 入站）', False)
    values = dict(node_key=node, node_name=node, database_label=node,
                  remote_monitor=False, monitor_devices=[], ppl_enabled=ppl,
                  devices_file=str(state / (node + '.sqlite3')), public_host=host,
                  cert_file=cert, key_file=key, relay_enabled=True,
                  relay_udp_enabled=udp, h3_enabled=h3,
                  relay_ipv6_enabled=flag('允许 IPv6 出站', False),
                  ats_enabled=flag('开启 ATS 自适应传输调度', False),
                  allow_tcp_25=flag('允许邮件发送端口 TCP 25 出站', False),
                  require_hybrid_kem=flag('强制混合密钥交换（不兼容的客户端无法连接）', False))
    print('【3/3】端口与检查')
    suggested = '443'
    for candidate in (443, 8443, 9443, 10443, 11443):
        problem = conflicts(root, candidate, h3)
        if not problem:
            suggested = str(candidate)
            break
        print(problem)
    else:
        suggested = None
    while True:
        raw = ask('监听端口（1–65535）', suggested)
        if not re.fullmatch('[0-9]{1,5}', raw) or not 1 <= int(raw) <= 65535:
            print('端口无效，请重新输入。')
            continue
        port = int(raw)
        problem = conflicts(root, port, h3)
        if not problem:
            break
        print(problem)
    firewall(port, h3)
    values.update(listen_addr=f'0.0.0.0:{port}', public_port=port)
    page=''
    if flag('开启网页回落',False):
        print('1 已有本机网站 / Nginx\n2 独立静态首页')
        page={'1':'external','2':'1'}.get(ask('选择回落方式','1'))
        if not page:
            raise ValueError('无效站点选项')
    values['fallback_web_enabled']=False
    print('网页回落',{'external':'已有网站','1':'独立首页','':'关'}[page])
    wrapped(f'{node}  {host}:{port}')
    wrapped('独立设备库  远程监控关闭')
    summary = []
    for label, enabled in [('PPL', ppl), ('DNS', dns), ('UDP', udp), ('H3', h3),
                           ('IPv6', values['relay_ipv6_enabled']), ('ATS', values['ats_enabled']),
                           ('邮件端口', values['allow_tcp_25']), ('混合密钥强制', values['require_hybrid_kem'])]:
        summary.append(label + switch(enabled))
    print(*grid(summary, dimensions()[0]), sep='\n')
    wrapped('DNS 上游 ' + (', '.join(upstream) if upstream else ('客户端指定' if dns else '关闭')))
    wrapped('系统 DNS 回退关闭。保存后面板将检查网站并尝试启动新节点。')
    content = ''.join(f'{k} = {json.dumps(v, ensure_ascii=False)}\n' for k, v in values.items())
    content += f'\n[routing]\ndns_enabled = {json.dumps(dns)}\nrelay_dns_resolvers = {json.dumps(upstream)}\ndns_system_fallback = false\n'
    path = root / 'nodes' / (node + '.toml')
    transaction(path, bin_path, content.encode(), new=True, site_mode=page)
    if os.getenv('ML_RESULT_FD') == '3':
        os.write(3, (node + '\n').encode())


# Managed single-page website, revision 2.
import hashlib
import contextlib

SITE_INDEX = """<!DOCTYPE html>
<html lang="zh-CN">
<head>

<!-- 字符编码 -->
<meta charset="UTF-8">

<!-- 屏幕自适应：手机、平板、电脑及全面屏设备 -->
<meta name="viewport"
      content="width=device-width, initial-scale=1.0, viewport-fit=cover">

<!-- 自动适配系统深色与浅色模式 -->
<meta name="color-scheme" content="light dark">

<!-- 浏览器主题颜色 -->
<meta name="theme-color"
      content="#f3f6fc"
      media="(prefers-color-scheme: light)">

<meta name="theme-color"
      content="#101522"
      media="(prefers-color-scheme: dark)">

<!-- 隐私保护：禁止发送来源地址 -->
<meta name="referrer" content="no-referrer">

<!-- 禁止移动浏览器自动识别电话号码、邮箱及地址 -->
<meta name="format-detection"
      content="telephone=no, email=no, address=no">

<!--
    内容安全策略（Content Security Policy）

    default-src    默认禁止加载资源
    script-src     禁止执行 JavaScript
    object-src     禁止加载插件及嵌入对象
    connect-src    禁止网络接口及 WebSocket 连接
    frame-src      禁止加载嵌入式网页
    worker-src     禁止创建 Web Worker
    style-src      仅允许页面内联样式
    img-src        仅允许内嵌图片
    font-src       禁止加载外部字体
    media-src      禁止加载音视频资源
    manifest-src   禁止加载应用清单
    base-uri       禁止修改基础 URL
    form-action    禁止提交表单
-->
<meta http-equiv="Content-Security-Policy"
      content="
        default-src 'none';
        script-src 'none';
        object-src 'none';
        connect-src 'none';
        frame-src 'none';
        worker-src 'none';
        style-src 'unsafe-inline';
        img-src data:;
        font-src 'none';
        media-src 'none';
        manifest-src 'none';
        base-uri 'none';
        form-action 'none';
      ">

<title>网站建设中</title>

<style>

/* ==============================
   全局基础样式
   ============================== */

*,
*::before,
*::after {
    box-sizing: border-box;
}

* {
    margin: 0;
    padding: 0;
}

:root {
    color-scheme: light dark;

    --background: #f3f6fc;
    --surface: rgba(255, 255, 255, 0.82);
    --title: #202c45;
    --text: #596982;
    --secondary: #67758d;
    --border: rgba(148, 163, 184, 0.22);

    --primary: #6366f1;
    --accent: #4f46e5;
    --cyan: #38bdf8;

    --progress-bg: #e7ebf5;
    --shadow: rgba(45, 55, 100, 0.09);

    --glow-one: rgba(129, 140, 248, 0.19);
    --glow-two: rgba(56, 189, 248, 0.14);
    --glow-three: rgba(192, 132, 252, 0.09);
}

html {
    min-height: 100%;
    -webkit-text-size-adjust: 100%;
    text-size-adjust: 100%;
}

body {
    min-height: 100vh;
    min-height: 100dvh;

    display: grid;
    place-items: center;

    padding: 24px;
    padding-top: max(24px, env(safe-area-inset-top));
    padding-right: max(24px, env(safe-area-inset-right));
    padding-bottom: max(24px, env(safe-area-inset-bottom));
    padding-left: max(24px, env(safe-area-inset-left));

    font-family:
        -apple-system,
        BlinkMacSystemFont,
        "Segoe UI",
        "PingFang SC",
        "Microsoft YaHei",
        system-ui,
        sans-serif;

    color: var(--title);

    background:
        radial-gradient(
            ellipse at 12% 15%,
            var(--glow-one),
            transparent 45%
        ),
        radial-gradient(
            ellipse at 90% 85%,
            var(--glow-two),
            transparent 48%
        ),
        radial-gradient(
            ellipse at 75% 15%,
            var(--glow-three),
            transparent 35%
        ),
        var(--background);

    line-height: 1.6;
    overflow-wrap: anywhere;
    -webkit-font-smoothing: antialiased;
}

/* ==============================
   主体卡片
   ============================== */

.container {
    position: relative;
    width: 100%;
    max-width: 480px;

    padding: 48px 38px;

    text-align: center;

    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 28px;

    -webkit-backdrop-filter: blur(20px);
    backdrop-filter: blur(20px);

    box-shadow:
        0 20px 65px var(--shadow),
        0 4px 12px rgba(0, 0, 0, 0.025);

    animation: fade-in 0.65s ease-out both;
}

@keyframes fade-in {
    from {
        opacity: 0;
        transform: translateY(14px);
    }

    to {
        opacity: 1;
        transform: translateY(0);
    }
}

/* ==============================
   网站图标
   ============================== */

.icon-wrapper {
    position: relative;

    display: grid;
    place-items: center;

    width: 88px;
    height: 88px;

    margin: 0 auto 28px;
}

.icon-wrapper::before {
    content: "";

    position: absolute;
    inset: 0;

    border-radius: 30px;
    background: rgba(99, 102, 241, 0.10);

    transform: rotate(-10deg);
}

.icon {
    position: relative;

    display: grid;
    place-items: center;

    width: 76px;
    height: 76px;

    border-radius: 23px;

    background: linear-gradient(
        135deg,
        #818cf8 0%,
        #6366f1 55%,
        #4f46e5 100%
    );

    box-shadow:
        0 12px 28px rgba(99, 102, 241, 0.28),
        inset 0 1px 1px rgba(255, 255, 255, 0.28);
}

.window {
    position: relative;
    width: 38px;
    height: 31px;

    border: 2px solid #ffffff;
    border-radius: 6px;
}

.window::before {
    content: "";

    position: absolute;
    top: 8px;
    left: 0;
    right: 0;

    height: 2px;
    background: rgba(255, 255, 255, 0.88);
}

.window-dots {
    position: absolute;
    top: 3px;
    left: 4px;

    width: 3px;
    height: 3px;

    border-radius: 50%;
    background: #ffffff;

    box-shadow:
        5px 0 0 #ffffff,
        10px 0 0 #ffffff;
}

.window-content {
    position: absolute;
    top: 15px;
    left: 5px;

    width: 23px;
    height: 2px;

    border-radius: 3px;
    background: rgba(255, 255, 255, 0.95);
}

.window-content::after {
    content: "";

    position: absolute;
    top: 5px;
    left: 0;

    width: 15px;
    height: 2px;

    border-radius: 3px;
    background: rgba(255, 255, 255, 0.72);
}

/* ==============================
   标题与说明
   ============================== */

h1 {
    color: var(--title);

    font-size: clamp(26px, 5vw, 34px);
    font-weight: 700;

    line-height: 1.4;
    letter-spacing: 2px;
}

.subtitle {
    margin-top: 10px;

    color: var(--accent);

    font-size: 11px;
    font-weight: 600;

    letter-spacing: 3px;
    line-height: 1.6;
}

.description {
    margin: 26px 0 30px;

    color: var(--text);

    font-size: clamp(14px, 3.5vw, 16px);
    font-weight: 400;

    line-height: 2;
}

.description p + p {
    margin-top: 4px;
}

/* ==============================
   动态建设状态
   ============================== */

.progress {
    position: relative;

    width: 100%;
    height: 5px;

    border-radius: 10px;
    overflow: hidden;

    background: var(--progress-bg);
}

.progress::after {
    content: "";

    display: block;

    width: 38%;
    height: 100%;

    border-radius: inherit;

    background: linear-gradient(
        90deg,
        #818cf8,
        #6366f1,
        #38bdf8
    );

    animation: loading 2.8s ease-in-out infinite;
}

@keyframes loading {
    0% {
        transform: translateX(-110%);
    }

    100% {
        transform: translateX(270%);
    }
}

.status {
    display: flex;
    align-items: center;
    justify-content: center;

    gap: 9px;
    margin-top: 17px;

    color: var(--secondary);

    font-size: 13px;
    letter-spacing: 0.5px;
}

.status-dot {
    flex-shrink: 0;

    width: 7px;
    height: 7px;

    border-radius: 50%;

    background: #818cf8;
    box-shadow: 0 0 0 4px rgba(129, 140, 248, 0.15);

    animation: breathing 2.4s ease-in-out infinite;
}

@keyframes breathing {
    0%, 100% {
        opacity: 0.55;
    }

    50% {
        opacity: 1;
    }
}

/* ==============================
   页脚
   ============================== */

footer {
    margin-top: 32px;
    padding-top: 22px;

    border-top: 1px solid var(--border);

    color: var(--secondary);

    font-size: 12px;
    letter-spacing: 1px;
}

/* ==============================
   深色模式
   ============================== */

@media (prefers-color-scheme: dark) {
    :root {
        --background: #101522;
        --surface: rgba(27, 34, 52, 0.88);

        --title: #edf2ff;
        --text: #b2bfd4;
        --secondary: #a0aec0;

        --border: rgba(148, 163, 184, 0.16);

        --primary: #818cf8;
        --accent: #a5b4fc;

        --progress-bg: #313c55;
        --shadow: rgba(0, 0, 0, 0.24);

        --glow-one: rgba(99, 102, 241, 0.15);
        --glow-two: rgba(56, 189, 248, 0.09);
        --glow-three: rgba(168, 85, 247, 0.08);
    }
}

/* ==============================
   小屏手机适配
   ============================== */

@media (max-width: 400px) {
    body {
        padding-left: max(16px, env(safe-area-inset-left));
        padding-right: max(16px, env(safe-area-inset-right));
    }

    .container {
        padding: 36px 22px;
        border-radius: 22px;
    }

    .icon-wrapper {
        width: 78px;
        height: 78px;
        margin-bottom: 22px;
    }

    .icon {
        width: 68px;
        height: 68px;
        border-radius: 20px;
    }

    .subtitle {
        font-size: 10px;
        letter-spacing: 2px;
    }

    .description {
        margin: 22px 0 26px;
    }

    footer {
        margin-top: 26px;
        padding-top: 18px;
    }
}

/* ==============================
   横屏及低高度窗口适配
   ============================== */

@media (max-height: 520px) {
    .container {
        padding-top: 24px;
        padding-bottom: 24px;
    }

    .icon-wrapper {
        margin-bottom: 15px;
    }

    .description {
        margin: 16px 0 20px;
        line-height: 1.8;
    }

    footer {
        margin-top: 20px;
        padding-top: 14px;
    }
}

/* ==============================
   无障碍与减少动画
   ============================== */

@media (prefers-reduced-motion: reduce) {
    *,
    *::before,
    *::after {
        animation: none !important;
        transition: none !important;
    }

    .progress::after {
        width: 100%;
        opacity: 0.65;
    }
}

/* ==============================
   高对比度模式
   ============================== */

@media (prefers-contrast: more) {
    .container {
        border: 2px solid var(--title);
    }

    .description,
    .status,
    footer {
        color: var(--title);
    }
}

</style>
</head>

<body>

<main class="container">

    <!-- 网站图标 -->
    <div class="icon-wrapper" aria-hidden="true">
        <div class="icon">
            <div class="window">
                <span class="window-dots"></span>
                <span class="window-content"></span>
            </div>
        </div>
    </div>

    <!-- 网站标题 -->
    <h1>网站建设中</h1>

    <p class="subtitle" lang="en">
        UNDER CONSTRUCTION
    </p>

    <!-- 页面说明 -->
    <div class="description">
        <p>感谢您的访问！</p>
        <p>
            我们正在精心准备全新的内容，<br>
            期待不久后与您正式见面。
        </p>
    </div>

    <!-- 建设状态 -->
    <div class="progress" aria-hidden="true"></div>

    <div class="status">
        <span class="status-dot" aria-hidden="true"></span>
        <span>正在建设中，敬请期待</span>
    </div>

    <!-- 页面底部 -->
    <footer>
        感谢您的耐心与支持
    </footer>

</main>

</body>
</html>

"""
SITE_LIMIT = 1000 * 1024


PUBLIC_PAGE_HEADERS = b"cache-control: no-store\r\nx-content-type-options: nosniff\r\nx-frame-options: DENY\r\nreferrer-policy: no-referrer\r\ncross-origin-opener-policy: same-origin\r\ncross-origin-resource-policy: same-origin\r\npermissions-policy: camera=(), microphone=(), geolocation=(), usb=(), payment=()\r\ncontent-security-policy: sandbox allow-same-origin; default-src 'none'; script-src 'none'; object-src 'none'; connect-src 'none'; frame-src 'none'; worker-src 'none'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; media-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'\r\n"


def page_worker():
    """Answer only the two requests used by the existing static-site client."""
    import asyncio
    if os.environ.get('LISTEN_PID') != str(os.getpid()) or os.environ.get('LISTEN_FDS') != '1':
        raise ValueError('需要 systemd 传入本机监听套接字')
    listener = socket.socket(fileno=3)
    if listener.getsockname()[0] != '127.0.0.1':
        raise ValueError('只接受本机监听')
    credentials = Path(os.environ['CREDENTIALS_DIRECTORY'])
    token = (credentials/'proof').read_bytes()
    page = (credentials/'index').read_bytes()
    if not re.fullmatch(b'[a-f0-9]{64}', token) or not 0 < len(page) <= SITE_LIMIT:
        raise ValueError('静态站文件无效')
    count = 0
    last = time.monotonic()

    async def reply(reader, writer):
        first = await reader.readuntil(b'\r\n\r\n')
        if first != (b'GET /_ml/fallback-verify.txt HTTP/1.1\r\nHost: localhost\r\n'
                     b'Connection: keep-alive\r\nAccept-Encoding: identity\r\n\r\n'):
            return
        writer.write(b'HTTP/1.1 200 OK\r\nContent-Length: 64\r\nConnection: keep-alive\r\n\r\n'+token)
        await writer.drain()
        second = await reader.readuntil(b'\r\n\r\n')
        match = re.fullmatch(rb'(GET|HEAD) /(?:index\.html)? HTTP/1\.0\r\nHost: localhost\r\nConnection: close\r\nAccept-Encoding: identity\r\n\r\n',second)
        if not match:
            return
        writer.write(b'HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n'
                     b'Connection: close\r\nContent-Length: '+str(len(page)).encode()+b'\r\n'+PUBLIC_PAGE_HEADERS+b'\r\n')
        if match[1] == b'GET':
            writer.write(page)
        await writer.drain()

    async def handle(reader, writer):
        nonlocal count, last
        count += 1
        try:
            if count <= 48:
                await asyncio.wait_for(reply(reader,writer),4)
        except (OSError, asyncio.IncompleteReadError, asyncio.LimitOverrunError, TimeoutError):
            pass
        finally:
            writer.close()
            last = time.monotonic()
            count -= 1

    async def serve():
        server = await asyncio.start_server(handle,sock=listener,limit=2048)
        async with server:
            while True:
                await asyncio.sleep(10)
                if not count and time.monotonic()-last >= 60:
                    return
    asyncio.run(serve())


SITE_ROOT = Path("/etc/mengling/sites")
SITE_HEADER = '# Managed by MengLing public page v2\n'

import hashlib, contextlib
# ML separate web root v1
ML_WEB = Path('/var/www/mengling')

def ml_index(folder, create=False):
    target=ML_WEB/folder.name
    for d in (ML_WEB.parent,ML_WEB,target):
        if create:
            site_dir(d)
        elif os.path.lexists(d):
            site_object(d,True)
    return target/'index.html'


def site_names(path):
    if not managed(path) or not re.fullmatch(NAME,path.stem):
        raise ValueError('仅支持面板管理的节点')
    primary=path.parent.name!='nodes'
    key='main' if primary else 'node-'+path.stem
    unit='mengling.service' if primary else 'mengling@'+path.stem+'.service'
    return SITE_ROOT/key, unit, 'ml-page-'+key


def site_object(p, directory=False):
    st=p.lstat()
    if (st.st_uid!=0 or st.st_mode & 0o022 or
        not (stat.S_ISDIR(st.st_mode) if directory else stat.S_ISREG(st.st_mode) and st.st_nlink==1)):
        raise ValueError('非安全的托管路径 '+str(p))


def site_dir(p):
    p.mkdir(mode=0o755,exist_ok=True)
    site_object(p,True)


def site_file(p,data,mode=0o600):
    with p.open('xb') as f:
        f.write(data)
        os.fchmod(f.fileno(),mode)
        f.flush()
        os.fsync(f.fileno())


def site_units(path,port):
    folder,unit,key=site_names(path)
    sock=SYSTEM/(key+'.socket')
    worker=SYSTEM/(key+'.service')
    drop=SYSTEM/(unit+'.d')/'55-ml-page.conf'
    return {
        sock:SITE_HEADER+f"""[Unit]
Description=MengLing local static page
PartOf={unit}
[Socket]
ListenStream=127.0.0.1:{port}
Accept=no
""",
        worker:SITE_HEADER+f"""[Unit]
Description=MengLing static page responder
BindsTo={key}.socket
After={key}.socket
[Service]
Type=simple
DynamicUser=yes
ExecStart=/usr/bin/python3 -I -B /usr/local/bin/ml-config.py page-worker
LoadCredential=index:{ml_index(folder)}
LoadCredential=proof:{folder}/proof
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
CapabilityBoundingSet=
RestrictAddressFamilies=AF_UNIX AF_INET
UMask=0077
""",
        drop:SITE_HEADER+f"""[Unit]
Wants={key}.socket
After={key}.socket
"""
    }


def site_stop(path):
    folder,unit,key=site_names(path)
    definitions=site_units(path,0)
    present=[]
    for p in definitions:
        if not os.path.lexists(p):
            continue
        site_object(p.parent,True)
        site_object(p)
        if not p.read_text().startswith(SITE_HEADER):
            raise ValueError('保留非面板管理的文件 '+str(p))
        present.append(p)
    if not present:
        return
    for ext in ('.socket','.service'):
        if SYSTEM/(key+ext) in present:
            run('systemctl','stop',key+ext)
    for p in present:
        p.unlink()
    run('systemctl','daemon-reload')


def site_check(binary,path):
    try:
        subprocess.run([binary,str(path),'check-website'],check=True,timeout=25)
    except subprocess.SubprocessError as e:
        raise ValueError('静态站检查失败，请查看当前节点的网页服务日志') from e


def site_config(text,updates):
    original=tomllib.loads(text)
    for k,v in updates.items():
        line=k+' = '+json.dumps(v,ensure_ascii=False)
        if k in original:
            text,n=re.subn(r'(?m)^[ \t]*'+k+r'[ \t]*=[^\n]*$',lambda _:line,text)
            if n!=1:
                raise ValueError('配置字段格式特殊，未修改')
        else:
            text=line+'\n'+text
    if tomllib.loads(text)!={**original,**updates}:
        raise ValueError('无法保留原有配置，请检查字段格式')
    return text


def site_folder(path):
    folder,_,_=site_names(path)
    site_dir(SITE_ROOT)
    site_dir(folder)
    page=ml_index(folder,True)
    proof=folder/'proof'
    if not os.path.lexists(page):
        site_file(page,SITE_INDEX.encode())
    if not os.path.lexists(proof):
        site_file(proof,secrets.token_hex(32).encode())
    for p in (page,proof):
        site_object(p)
    if not 0 < page.stat().st_size <= SITE_LIMIT or proof.stat().st_size!=64:
        raise ValueError('首页须为非空 HTML 且不超过 1000 KiB。请同时核对校验数据')
    if not re.fullmatch(b'[a-f0-9]{64}',proof.read_bytes()):
        raise ValueError('校验数据异常')
    return folder


def site_prepare(path,text,binary,rollback):
    folder,_,_=site_names(path)
    site_dir(SITE_ROOT)
    created=not os.path.lexists(folder)
    if created:
        def cleanup_new():
            (folder/'proof').unlink(missing_ok=True)
            with contextlib.suppress(OSError):
                folder.rmdir()
        rollback.callback(cleanup_new)
    newpage=ml_index(folder,True)
    if not os.path.lexists(newpage):
        rollback.callback(newpage.unlink,missing_ok=True)
    folder=site_folder(path)
    page=ml_index(folder,True)
    wrapped('仅公开 / 和 /index.html，使用 '+str(page))
    cfg=tomllib.loads(text)
    _,unit,key=site_names(path)
    sock=SYSTEM/(key+'.socket')
    if os.path.lexists(sock):
        site_object(sock)
        found=re.search(r'(?m)^ListenStream=127\.0\.0\.1:(\d+)$',sock.read_text())
        if not found:
            raise ValueError('存在其他同名监听配置，已保留')
        port=int(found[1])
    else:
        for _ in range(20):
            with socket.socket() as probe:
                probe.bind(('127.0.0.1',0))
                port=probe.getsockname()[1]
            if port!=endpoint(cfg)[1]:
                break
    if port==endpoint(cfg)[1]:
        raise ValueError('节点端口与本机站点冲突')
    defs=site_units(path,port)
    for p,data in defs.items():
        if os.path.lexists(p):
            site_object(p.parent,True)
            site_object(p)
            if p.read_text()!=data:
                raise ValueError('已有不同的 systemd 配置，保留原文件')
    fresh=not any(os.path.lexists(p) for p in defs)
    if not fresh and not all(p.exists() for p in defs):
        raise ValueError('托管服务文件不完整，请先关闭再开启')
    out=site_config(text,dict(fallback_web_enabled=True,
        fallback_web_origin='127.0.0.1:'+str(port),
        fallback_web_paths=['/','/index.html'],
        fallback_web_verify_path='/_ml/fallback-verify.txt',
        fallback_web_verify_sha256=hashlib.sha256((folder/'proof').read_bytes()).hexdigest()))
    if fresh:
        written=[]
        def undo():
            for ext in ('.socket','.service'):
                if SYSTEM/(key+ext) in written:
                    with contextlib.suppress(subprocess.CalledProcessError):
                        run('systemctl','stop',key+ext)
            for p in written:
                p.unlink(missing_ok=True)
            run('systemctl','daemon-reload')
        rollback.callback(undo)
        for p,data in defs.items():
            site_dir(p.parent)
            site_file(p,data.encode(),0o644)
            written.append(p)
        run('systemctl','daemon-reload')
    run('systemctl','start',sock.name)
    return out


def site_menu(path,binary):
    if not path.is_file() or path.is_symlink():
        raise ValueError('先选择节点')
    folder,unit,key=site_names(path)
    original=path.read_bytes()
    text=original.decode()
    cfg=tomllib.loads(text)
    enabled=cfg.get('fallback_web_enabled',False)
    ours=(SYSTEM/(key+'.socket')).exists()
    wrapped('节点：'+path.stem)
    print('网页回落配置：'+('已开启' if enabled else '已关闭'))
    if 'fallback_web_enabled' not in cfg:
        print('未设置开关，默认关闭')
    if enabled:
        print('模式：'+('独立静态首页' if ours else '已有网站'))
        wrapped('站点：'+cfg.get('fallback_web_origin','未配置'))
        wrapped('公开路径：'+' '.join(cfg.get('fallback_web_paths',[])))
        wrapped("H3 网页随节点 UDP 监听启用。实际可用性需从客户端验证。")
    page=ml_index(folder)
    if ours or page.is_file():
        print('独立首页：'+('文件已存在' if page.is_file() else '文件缺失'))
        if ours:
            try:
                state=command('systemctl','show',key+'.socket','-p','SubState','--value')
            except (OSError,subprocess.SubprocessError,ValueError):
                state=''
            print('本地监听：'+{
                'listening':'监听中',
                'running':'服务运行中',
                'dead':'已停止',
                'failed':'失败'
            }.get(state,'未知'))
        if page.is_file():
            print('首页路径：')
            if width(str(page))>dimensions()[0]:
                wrapped(str(page.parent)+'/')
                print(page.name)
            else:
                print(page)
    print('1 已有网站 / Nginx\n2 独立静态首页\n3 检查网站\n4 编辑独立首页\n5 关闭回落\n0 返回')
    op={'1':'external','2':'1','3':'3','4':'4','5':'2'}.get(ask('选择'),'')
    if op=='3':
        if enabled:
            site_check(binary,path)
        else:
            print('当前配置未开启')
        return
    if op=='4':
        if not ours or not enabled:
            print('请先开启独立首页')
            return
        page=ml_index(site_folder(path))
        old=page.read_bytes()
        with tempfile.TemporaryDirectory(dir=page.parent) as work:
            tmp=Path(work)/'index.html'
            tmp.write_bytes(old)
            editor=shlex.split(os.environ.get('EDITOR') or ('nano' if shutil.which('nano') else 'vi'))
            run(*editor,tmp)
            site_object(tmp)
            if not 0 < tmp.stat().st_size <= SITE_LIMIT:
                raise ValueError('首页为空或超过 1000 KiB')
            tmp.read_text(encoding='utf-8')
            if old==tmp.read_bytes() or not flag('立即发布新首页',False):
                return
            if page.read_bytes()!=old:
                raise ValueError('首页已经变化，请重新编辑')
            tmp.chmod(0o600)
            os.replace(tmp,page)
            try:
                run('systemctl','stop',key+'.service')
                site_check(binary,path)
            except BaseException:
                previous=Path(work)/'previous'
                site_file(previous,old)
                os.replace(previous,page)
                run('systemctl','stop',key+'.service')
                raise
        print('已更新首页，节点未重启')
        return
    if op not in ('1','2','external'):
        return
    if op=='1' and ours and enabled:
        run('systemctl','start',key+'.socket')
        site_check(binary,path)
        print('已开启。若此前只保存了配置，请用 8 重启当前节点。')
        return
    if op=='2' and not enabled and not ours:
        print('已关闭')
        return
    if op=='1':
        wrapped('将切换到独立静态首页，不修改已有网站。')
        if not flag('继续',False):
            return
    if op=='2':
        if not ours and not flag('关闭网页回落并保留站点文件',False):
            return
        text=site_config(text,{'fallback_web_enabled':False})
    running=active(unit)
    retire=ours and op in ('external','2')
    if retire and running and not flag('切换后须重启当前节点，会断开连接。确认保存后立即重启',False):
        return
    transaction(path,binary,text.encode(),expected=original,site_mode=op)
    if retire:
        site_stop(path)
    if not running:
        if op=='1':
            run('systemctl','stop',key+'.socket')
        print('下次启动生效，节点保持停止。')
    elif retire or flag('现在重启 '+unit+'？当前连接会断开',False):
        run('systemctl','restart',unit)
        print('节点已重启' if active(unit) else '请用 17 查看日志')
    else:
        print('已保存，使用 8 重启当前节点生效。')


# Existing HTTP origin and managed homepage, revision 3.
def local_origin(cfg, default):
    import ipaddress
    value=ask('静态网站端口或回环地址',default or '127.0.0.1:8080')
    if value.isascii() and value.isdigit():
        value='127.0.0.1:'+value
    host,sep,port=value.rpartition(':')
    if host=='localhost':
        host='127.0.0.1'
    if not sep or '%' in host or not re.fullmatch('[0-9]{1,5}',port) or not 1<=int(port)<=65535:
        raise ValueError('请填写端口号，例如 8080，或 127.0.0.1:8080')
    addr=ipaddress.ip_address(host.removeprefix('[').removesuffix(']'))
    if not addr.is_loopback or int(port)==endpoint(cfg)[1]:
        raise ValueError('只支持本机回环 HTTP，不能复用节点端口')
    return f'[{addr}]:{int(port)}' if addr.version==6 else f'{addr}:{int(port)}'


def published_paths(cfg):
    wrapped("仅公开列出的静态路径。请逐项加入页面引用的样式、图片和音视频。普通文件上限 1 MiB，音视频上限 8 MiB。")
    paths=list(dict.fromkeys(ask('精确公开路径，空格分隔，首项须能访问',
        ' '.join(cfg.get('fallback_web_paths',[])) or '/ /index.html').split()))
    if not paths:
        raise ValueError('请至少指定一个路径')
    for p in paths:
        if (not re.fullmatch(r'/[a-zA-Z0-9_./~-]{0,2047}',p) or '//' in p or
            p.split('/')[1].lower() in ('_ml','v3') or any(v.startswith('.') for v in p.split('/'))):
            raise ValueError('不支持该路径 '+repr(p))
    return paths


def prove_directory(stack):
    wrapped('同目录可被多个端口读取，只有专用目录才适合此选项。')
    root=Path(absolute(ask('静态站根目录','/var/www/html')))
    if root==Path('/') or '..' in root.parts:
        raise ValueError('站点根目录无效')
    for parent in [*reversed(root.parents),root]:
        site_object(parent,True)
    folder=root/'_ml'
    target=folder/'fallback-verify.txt'
    wrapped('只创建或复用 '+str(target)+'，保留网站原有文件。')
    if not flag('确认此目录由目标静态站独占',False):
        raise ValueError('已取消')
    if not os.path.lexists(folder):
        folder.mkdir(mode=0o755)
        folder.chmod(0o755)
        def clean_dir():
            with contextlib.suppress(OSError):
                folder.rmdir()
        stack.callback(clean_dir)
    site_object(folder,True)
    if os.path.lexists(target):
        site_object(target)
        if target.stat().st_size!=64:
            raise ValueError('已有验证文件长度错误，已保留原文件')
        data=target.read_bytes()
        if not re.fullmatch(b'[0-9A-Fa-f]{64}',data):
            raise ValueError('已有验证文件格式不符，未修改')
    else:
        data=secrets.token_hex(32).encode()
        site_file(target,data,0o644)
        inode=target.stat().st_ino
        def clean_file():
            with contextlib.suppress(OSError):
                if target.lstat().st_ino==inode and target.read_bytes()==data:
                    target.unlink()
        stack.callback(clean_file)
    return '/_ml/fallback-verify.txt',hashlib.sha256(data).hexdigest()


def nginx_proof(origin):
    path='/_ml/verify-'+secrets.token_hex(10)+'.txt'
    token=secrets.token_hex(32)
    wrapped('仅将下面的 location 放入 '+origin+' 对应、能响应 localhost 的独立 server 块。')
    wrapped('若两个端口在同一个 server 块，请先分开。不要放入共用片段。')
    print('location = '+path+' {')
    print('    default_type text/plain;')
    print('    return 200 "'+token+'";')
    print('}')
    wrapped('请在另一终端执行 nginx -t && systemctl reload nginx。面板不会自动编辑或重载 Nginx。')
    if not flag('已完成并继续检查',False):
        raise ValueError('已取消；如已添加该片段，可手动移除')
    return path,hashlib.sha256(token.encode()).hexdigest()


def external_config(path,text,stack):
    cfg=tomllib.loads(text)
    folder,_,key=site_names(path)
    current=cfg.get('fallback_web_origin','')
    proof=cfg.get('fallback_web_verify_sha256','')
    marker=cfg.get('fallback_web_verify_path','/_ml/fallback-verify.txt')
    if (SYSTEM/(key+'.socket')).exists() or (
        (folder/'proof').is_file() and not (folder/'proof').is_symlink() and
        hashlib.sha256((folder/'proof').read_bytes()).hexdigest()==proof):
        current=''
    wrapped('已有网站：仅限本机 HTTP 静态页面，须响应 Host: localhost 并支持 HTTP/1.1 长连接。')
    origin=local_origin(cfg,current)
    for p in SYSTEM.glob('ml-page-*.socket'):
        if p.is_file() and not p.is_symlink():
            definition=p.read_text()
            if definition.startswith(SITE_HEADER) and 'ListenStream='+origin in definition.splitlines():
                raise ValueError('这是独立首页的监听地址，请填写现有网站端口')
    paths=published_paths(cfg)
    wrapped('将公开 '+origin+' 的 '+' '.join(paths))
    reuse=bool(current==origin and re.fullmatch('[0-9a-fA-F]{64}',proof))
    print('1 专用静态目录，自动验证\n2 共用目录，按 Nginx 站点验证')
    if reuse:
        print('3 保留原验证方式')
    mode=ask('请选择','3' if reuse else '1')
    if mode=='1':
        marker,proof=prove_directory(stack)
    elif mode=='2':
        marker,proof=nginx_proof(origin)
    elif not (reuse and mode=='3'):
        raise ValueError('未选择验证方式')
    return site_config(text,dict(fallback_web_enabled=True,fallback_web_origin=origin,
        fallback_web_paths=paths,fallback_web_verify_path=marker,fallback_web_verify_sha256=proof))



import ssl
import time

LIVE = Path('/etc/letsencrypt/live')
DATA = Path('/var/lib/mengling')
SYSTEM = Path('/etc/systemd/system')
JOB = 'ml-cert-sync'
SERVICE = """[Unit]
Description=MengLing certificate synchronization
After=network-online.target
[Service]
Type=oneshot
UMask=0077
ExecStart=/usr/bin/python3 /usr/local/bin/ml-config.py sync /etc/mengling /usr/local/bin/mengling-server
"""
TIMER = """[Unit]
Description=Check MengLing certificates twice daily
[Timer]
OnCalendar=*-*-* 02,14:00:00
RandomizedDelaySec=45m
Persistent=true
[Install]
WantedBy=timers.target
"""


def run(*args):
    subprocess.run(list(map(str, args)), check=True)


def domain(host):
    host = host.lower()
    if len(host)>253 or not re.fullmatch(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?', host):
        raise ValueError('请输入完整的公网域名，不带协议、路径或端口')
    return host


def cert_days(path):
    result = command('openssl','x509','-in',str(path),'-noout','-enddate')
    if not result:
        return '证书不可读'
    seconds = ssl.cert_time_to_seconds(result.split('=',1)[1]) - time.time()
    return '证书已过期' if seconds <= 0 else f'证书剩余 {int(seconds//86400)} 天'


def verify_pair(cert, key, host):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(cert), str(key), password='')
    run('openssl', 'verify', '-purpose', 'sslserver', '-verify_hostname', domain(host),
        '-untrusted', cert, cert)


def issue(host):
    host = domain(host)
    if not shutil.which('certbot'):
        if not shutil.which('apt-get') or not flag('缺少 Certbot，现在通过 apt 安装', False):
            raise ValueError('请安装 Certbot 后重试')
        run('apt-get','update')
        run('apt-get','install','-y','certbot')
    if (LIVE/host).exists():
        raise ValueError('已有同名证书，请选择续签或导入')
    wrapped('域名须指向本机并放行 TCP 80。已有网站可选择网站根目录验证。')
    method = ask('1 独立验证  2 网站根目录', '1')
    if method == '1':
        with socket.socket() as sock:
            sock.bind(('0.0.0.0',80))
        opts = ['--standalone']
    elif method == '2':
        folder = absolute(ask('网站根目录绝对路径'))
        if not Path(folder).is_dir():
            raise ValueError('目录不存在')
        opts = ['--webroot','-w',folder]
    else:
        raise ValueError('取消申请')
    wrapped('将启动 Certbot，按提示确认账号和服务条款。不会停止已有网站。')
    if not flag('申请 '+host,False):
        return
    run('certbot','certonly',*opts,'--cert-name',host,'-d',host)
    verify_pair(LIVE/host/'fullchain.pem', LIVE/host/'privkey.pem', host)
    print('证书已申请。创建节点后可用 29 → 5 绑定自动部署。')


def active(unit):
    state = command('systemctl','show',unit,'-p','ActiveState','--value')
    if state not in ('active','inactive','failed'):
        raise ValueError(unit+' 状态不稳定或未知，请稍后重试')
    return state == 'active'


def restart_checked(unit,cfg):
    ip, port, _ = endpoint(cfg)
    ip = {'0.0.0.0':'127.0.0.1','::':'::1'}.get(ip,ip)
    host = domain(cfg['public_host'])
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.set_alpn_protocols(['h2'])
    expected = subprocess.check_output(['openssl','x509','-in',cfg['cert_file'],'-outform','DER'])
    run('systemctl','restart',unit)
    for attempt in range(12):
        try:
            with socket.create_connection((ip,port),timeout=2) as sock:
                with ctx.wrap_socket(sock,server_hostname=host) as tls:
                    if tls.getpeercert(binary_form=True) == expected and active(unit):
                        return
        except OSError:
            pass
        time.sleep(.5)
    raise ValueError('重启后未能验证新证书')


def deploy(item, binary, cert, key, expected_host=None):
    unit,name,path = item
    original = path.read_bytes()
    cfg = tomllib.loads(original.decode())
    host = domain(cfg['public_host'])
    if expected_host and host != expected_host:
        raise ValueError('域名已改变，取消部署')
    verify_pair(cert,key,host)
    if all(Path(cfg[k]).is_file() and Path(cfg[k]).read_bytes()==Path(src).read_bytes()
           for k,src in [('cert_file',cert),('key_file',key)]):
        print(name,'证书未变，跳过重启')
        return
    text = original.decode()
    for field, source in [('cert_file', cert), ('key_file',key)]:
        text = root_path_field(text, field, source)
    running = active(unit)
    transaction(path,binary,text.encode(),expected=original,cert_unit=unit,apply_live=running)
    print(name,'新证书已生效' if running else '已更新配置，节点保持停止')


def enroll_file(path):
    return path.parent/('.'+path.name+'.cert-auto')


def binding(item):
    record = enroll_file(item[2])
    if record.is_file() and not record.is_symlink():
        return json.loads(record.read_text())
    return {}


def timer(enable):
    for ext,content in [('service',SERVICE),('timer',TIMER)]:
        path = SYSTEM/(JOB+'.'+ext)
        if path.is_symlink() or (path.exists() and path.read_text()!=content):
            raise ValueError('已有不同的定时任务文件，未覆盖')
        if enable and not path.exists():
            with path.open('x') as f:
                f.write(content)
            path.chmod(0o644)
    run('systemctl','daemon-reload')
    run('systemctl','enable' if enable else 'disable','--now',JOB+'.timer')


def sync(root,binary,only=None):
    failures = 0
    groups = {}
    for item in nodes(root):
        try:
            b = binding(item)
            if b and (only is None or b['lineage']==only):
                host = domain(b['host'])
                if host != domain(read_config(item[2])['public_host']):
                    raise ValueError('绑定域名已变化，请重新绑定')
                lineage = domain(b['lineage'])
                groups.setdefault(lineage,[]).append((item,host))
        except (ValueError,KeyError,OSError) as exc:
            print(item[1],exc)
            failures += 1
    for lineage,items in groups.items():
        if only is None:
            try:
                run('certbot','renew','--cert-name',lineage,'--non-interactive')
            except (subprocess.CalledProcessError,OSError) as exc:
                print('续签检查失败，仍尝试同步已有有效证书',exc)
                failures += 1
        for item,host in items:
            try:
                deploy(item,binary,LIVE/lineage/'fullchain.pem',LIVE/lineage/'privkey.pem',host)
            except (ValueError,OSError,KeyError,subprocess.SubprocessError) as exc:
                failures += 1
                print(item[1],'同步失败',exc)
    if failures:
        raise ValueError(f'{failures} 项检查失败，请查看日志')


def cert_menu(root,binary,current):
    item = next((x for x in nodes(root) if x[0]==current),None)
    host = ''
    if item:
        cfg = read_config(item[2])
        host = cfg.get('public_host','')
        print(item[1],host)
        print(cert_days(cfg['cert_file']))
        b = binding(item)
        if b:
            print('绑定证书',b['lineage'],'定时器',command('systemctl','is-active',JOB+'.timer') or '未运行')
        else:
            print('自动部署关闭')
    print('1 证书详情与检查\n2 申请证书\n3 立即续签 Certbot 证书')
    if item:
        print('4 导入并部署\n5 绑定自动续签和部署\n6 取消本节点绑定\n7 查看自动任务日志')
    op = ask('回车返回')
    if not op or op=='0':
        return
    if op=='2':
        issue(ask('申请域名',host))
        return
    if op=='1' and item:
        run('openssl','x509','-in',cfg['cert_file'],'-noout','-dates','-issuer','-subject','-ext','subjectAltName')
        verify_pair(cfg['cert_file'],cfg['key_file'],host)
        return
    if op=='7' and item:
        run('journalctl','-u',JOB+'.service','-n','40','--no-pager')
        return
    if op=='6' and item:
        if flag('解除绑定（不改变 Certbot 自带任务）',False):
            enroll_file(item[2]).unlink(missing_ok=True)
            if not any(binding(x) for x in nodes(root)) and (SYSTEM/(JOB+'.timer')).exists():
                timer(False)
        return
    if op=='4' and item:
        cert,key = certificate_paths(host)
        if flag('部署至当前节点，运行中会重启并解除原自动绑定',False):
            deploy(item,binary,cert,key)
            enroll_file(item[2]).unlink(missing_ok=True)
        return
    if op not in ('1','3','5') or (op=='5' and not item):
        return
    default = (binding(item).get('lineage') if item else '') or host
    lineage = domain(ask('Certbot 证书名称',default))
    pair = LIVE/lineage
    cert,key = pair/'fullchain.pem',pair/'privkey.pem'
    if not cert.is_file():
        raise ValueError('未找到该 Certbot 证书，先申请或用选项 4 手动导入')
    if op=='1':
        run('openssl','x509','-in',cert,'-noout','-dates','-issuer','-subject')
        print(cert_days(cert))
    elif op=='3':
        names = [x[1] for x in nodes(root) if binding(x).get('lineage')==lineage]
        wrapped('仅同步已绑定节点，证书变化时重启运行中的节点。绑定名单 '+(', '.join(names) or '空'))
        if flag('强制续签一次，可能触发签发频率限制',False):
            run('certbot','renew','--cert-name',lineage,'--force-renewal')
            sync(root,binary,lineage)
            print('未绑定节点请另选 4 部署或 5 绑定。')
    elif op=='5':
        if not shutil.which('certbot'):
            raise ValueError('未安装 Certbot')
        verify_pair(cert,key,host)
        wrapped('每天两次检查续签，立即同步当前节点。证书变化时重启该节点，会断开连接。')
        if flag('确认绑定 '+item[1]+' 到 '+lineage,False):
            timer(True)
            deploy(item,binary,cert,key)
            record = enroll_file(item[2])
            with tempfile.NamedTemporaryFile(dir=record.parent,delete=False,mode='w') as f:
                json.dump(dict(host=host,lineage=lineage),f)
            os.replace(f.name,record)
            print('已绑定。其他共用此证书的节点请分别绑定。')


def removal_site(path, dest, rollback):
    folder, _, _ = site_names(path)
    definitions = {}
    for p in site_units(path, 0):
        if os.path.lexists(p):
            site_object(p.parent, True)
            site_object(p)
            data = p.read_bytes()
            if not data.startswith(SITE_HEADER.encode()):
                raise ValueError('保留非面板管理的文件 '+str(p))
            definitions[p] = (data, stat.S_IMODE(p.stat().st_mode))
    if definitions:
        rollback.callback(run, 'systemctl', 'daemon-reload')
    def restore(p, data, mode):
        if not os.path.lexists(p):
            site_file(p, data, mode)
        elif p.is_symlink() or p.read_bytes() != data:
            raise ValueError('恢复时发现文件已变更 '+str(p))
    for p, (data, mode) in definitions.items():
        rollback.callback(restore, p, data, mode)
    site_stop(path)
    if folder.exists():
        site_object(folder, True)
        page = ml_index(folder)
        if os.path.lexists(page):
            site_object(page)
            data = page.read_bytes()
            site_file(dest/'homepage.html', data)
            rollback.callback(restore, page, data, stat.S_IMODE(page.stat().st_mode))
            page.unlink()
        folder.rename(dest/'site')
        rollback.callback((dest/'site').rename, folder)


def remove_node(root,current):
    unit,name,path = next(x for x in nodes(root) if x[0]==current)
    with open(path.parent/('.'+path.name+'.lock'),'a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        cfg = read_config(path)
        db = Path(cfg['devices_file'])
        independent = (path.parent==root/'nodes' and db==DATA/(name+'.sqlite3')
                       and db.is_file() and not db.is_symlink() and db.stat().st_nlink==1)
        for other in configs(root):
            if other!=path:
                alt = DATA/read_config(other)['devices_file']
                if alt.resolve()==db.resolve() or (alt.exists() and db.exists() and alt.samefile(db)):
                    independent=False
        print('移除',name,'将停止并禁用此节点。证书和日志保留。')
        archive = independent and flag('同时移走独立设备库并保留备份',False)
        if ask('确认请完整输入 '+name) != name:
            raise ValueError('已取消')
        dest = Path(tempfile.mkdtemp(prefix='.removed-',dir=root))
        print('备份目录',dest)
        shutil.copyfile(path,dest/path.name)
        was_active = active(unit)
        enabled = command('systemctl','is-enabled',unit)=='enabled'
        # PartOf can stop the socket as soon as the node stops.
        _, _, site_key = site_names(path)
        running = {site_key+ext for ext in ('.socket', '.service')
                   if (SYSTEM/(site_key+ext)).exists() and active(site_key+ext)}
        with contextlib.ExitStack() as rollback:
            if was_active:
                rollback.callback(run,'systemctl','start',unit)
            if enabled:
                rollback.callback(run,'systemctl','enable',unit)
            for ext in ('.service', '.socket'):
                if site_key+ext in running:
                    rollback.callback(run,'systemctl','start',site_key+ext)
            run('systemctl','disable','--now',unit)
            if active(unit):
                raise ValueError('节点未停止')
            files = [enroll_file(path),path.parent/(path.name+'.history')]
            if archive:
                files += [Path(str(db)+s) for s in ('','-wal','-shm','-journal')]
            for source in files:
                if source.exists():
                    if source.is_symlink():
                        raise ValueError('跳过不安全的链接')
                    source.rename(dest/source.name)
                    rollback.callback((dest/source.name).rename,source)
            removal_site(path, dest, rollback)
            path.unlink()
            rollback.pop_all()
        print('已移除节点，保留备份。')



def main():
    if sys.argv[1:]==['page-worker']:
        return page_worker()
    action, target, bin_path = sys.argv[1:]
    path = Path(absolute(target))
    if action in ('cert','sync','remove'):
        root = path
        current = os.environ.get('ML_CURRENT','mengling.service')
        with open(root/'.panel-operation.lock','a') as guard:
            fcntl.flock(guard,fcntl.LOCK_EX)
            if action == 'cert':
                cert_menu(root,bin_path,current)
            elif action == 'sync':
                sync(root,bin_path)
            else:
                remove_node(root,current)
    elif action == 'node-ech':
        node_ech_settings(path,bin_path)
    elif action == 'ech':
        ech_settings(path, bin_path)
    elif action == 'quota-menu':
        check(bin_path,path)
        ml_quota(path,bin_path)
    elif action in GROUPS:
        browse(path,bin_path,False,action)
    elif action in ('select', 'menu'):
        browse(path, bin_path, action == 'select')
    elif action == 'dns':
        dns_settings(path, bin_path)
    elif action == 'dashboard':
        dashboard(path, bin_path)
    elif action == 'firewall':
        _, port, h3 = endpoint(read_config(path))
        firewall(port, h3)
    elif action == 'marker':
        with open(path.parent/'.ml-page.lock','a') as guard:
            fcntl.flock(guard,fcntl.LOCK_EX)
            site_menu(path,bin_path)
    elif action == 'page-cleanup':
        for _,_,cfg in nodes(path):
            site_stop(cfg)
    elif action == 'create':
        create(path, bin_path)
    elif action == 'monitor':
        original = path.read_bytes()
        current_cfg = tomllib.loads(original.decode())
        current_ids = current_cfg.get('monitor_devices', []) if current_cfg.get('remote_monitor') else []
        wrapped(f'当前配置允许 {len(set(current_ids))} 台设备查看节点汇总。仍须通过业务授权。')
        wrapped('包括节点速率、系统负载、在线设备数量和连接质量，不提供其他设备身份。')
        ids = ask('替换监控名单，设备 ID 用空格分隔，留空关闭，/q 返回').split()
        if any(not re.fullmatch('[0-9a-f]{32}', item) for item in ids):
            raise ValueError('需要 32 位小写十六进制设备 ID')
        if not path.is_file() or path.is_symlink():
            raise ValueError('请先选择有效节点配置')
        text = original.decode()
        if any(re.match(r'^[ \t]*monitor_devices\s*=',line) and ']' not in line for line in text.splitlines()):
            raise ValueError('多行名单请使用菜单 3 编辑')
        for key in ('remote_monitor', 'monitor_devices'):
            text = re.sub(r'(?m)^[ \t]*' + key + r'[ \t]*=.*$', '', text)
        prefix = 'remote_monitor = ' + str(bool(ids)).lower() + '\nmonitor_devices = ' + json.dumps(sorted(set(ids))) + '\n'
        transaction(path, bin_path, (prefix + text.lstrip()).encode(), expected=original)
        print('运行中的服务需重启后才会采用新权限。')
    elif action == 'renew':
        renew(path, bin_path)
    elif action == 'edit':
        transaction(path, bin_path, editor=True)
    elif action == 'rollback':
        versions = sorted((path.parent / (path.name + '.history')).glob('*.toml'), reverse=True)
        if not versions:
            print('没有历史版本'); return
        for i, version in enumerate(versions, 1):
            print(i, version.name)
        index = int(ask('选择版本编号'))
        if not 1 <= index <= len(versions):
            raise ValueError('无效版本')
        data=versions[index-1].read_bytes()
        rollback_cfg=tomllib.loads(data.decode())
        _,_,key=site_names(path)
        current=read_config(path)
        old={k:v for k,v in current.items() if k.startswith('fallback_web_')}
        target={k:v for k,v in rollback_cfg.items() if k.startswith('fallback_web_')}
        if old!=target and (old.get('fallback_web_enabled') or target.get('fallback_web_enabled')):
            if not flag('历史网页设置与当前不同。保留当前网页设置并回滚其他配置',False):
                return
            text=site_config(data.decode(),dict(old,fallback_web_enabled=old.get('fallback_web_enabled',False)))
            data=text.encode()
        transaction(path,bin_path,data)
    else:
        raise ValueError('未知操作')


if __name__ == '__main__':
    os.umask(0o077)
    try:
        main()
    except (OSError, ValueError, KeyError, AttributeError, TypeError, StopIteration, EOFError, KeyboardInterrupt, subprocess.SubprocessError) as exc:
        print(f'操作取消或失败：{exc}', file=sys.stderr)
        sys.exit(1)
