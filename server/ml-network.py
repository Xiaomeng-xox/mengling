#!/usr/bin/env python3
"""SSH 本地管理。只修改默认队列，不替换运行中网卡的队列树。"""
import fcntl
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import tempfile

CONF = Path('/etc/sysctl.d/90-mengling.conf')
STATE = Path('/etc/mengling/network-rollback.json')
QUEUES = ('fq_codel', 'fq', 'cake')
BUFFERS = ('net.core.rmem_max', 'net.core.wmem_max', 'net.core.somaxconn',
           'net.core.netdev_max_backlog', 'net.ipv4.tcp_max_syn_backlog',
           'net.ipv4.tcp_notsent_lowat', 'net.ipv4.tcp_limit_output_bytes',
           'net.ipv4.udp_rmem_min', 'net.ipv4.udp_wmem_min',
           'net.ipv4.tcp_rmem', 'net.ipv4.tcp_wmem')
BASE = {'net.ipv4.tcp_congestion_control': 'bbr',
        'net.core.default_qdisc': 'fq_codel'}
for name, value in dict(window_scaling=1, moderate_rcvbuf=1, mtu_probing=1,
                        sack=1, dsack=1, recovery=1, early_retrans=3, timestamps=1,
                        autocorking=1, syncookies=1, abort_on_overflow=0).items():
    BASE['net.ipv4.tcp_' + name] = str(value)


def read(key):
    path = Path('/proc/sys') / key.replace('.', '/')
    return ' '.join(path.read_text().split()) if path.is_file() else None


def write(key, value):
    subprocess.run(['sysctl', '-q', '-w', key + '=' + value], check=True)
    if read(key) != value:
        raise ValueError(key + ' 读回值不一致')


def save(path, text):
    fd, temp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, 'w') as stream:
            if path != STATE:
                if path.exists():
                    st = path.stat()
                    os.fchown(fd, st.st_uid, st.st_gid)
                    os.fchmod(fd, st.st_mode & 0o777)
                else:
                    os.fchmod(fd, 0o644)
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, path)
        directory = os.open(path.parent, os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        Path(temp).unlink(missing_ok=True)


def queues():
    if shutil.which('tc'):
        subprocess.run(['tc', 'qdisc', 'show'], check=False)
    else:
        print('缺少 tc，无法核实实际网卡队列。')
    print('默认队列不代表当前网卡队列，保留运行中的网卡配置。')


CONF = Path('/etc/sysctl.conf')

def restore(record):
    CONF = Path(
        '/etc/sysctl.conf'
        if record.get('v23')
        else '/etc/sysctl.d/90-mengling.conf'
    )
    if CONF.is_symlink():
        raise ValueError('拒绝覆盖符号链接')
    failed = []
    for key, value in reversed(list(record['before'].items())):
        try:
            if read(key) != value:
                write(key, value)
        except (OSError, ValueError, subprocess.CalledProcessError):
            failed.append(key)
    if record['config'] is None:
        CONF.unlink(missing_ok=True)
    else:
        save(CONF, record['config'])
    if failed:
        raise ValueError('回滚不完整，已保留备份 ' + ', '.join(failed))
    STATE.unlink()
    print('已恢复原始配置和内核参数')

def reload23(values):
    if STATE.exists() or STATE.is_symlink() or CONF.is_symlink():
        raise ValueError('已有回滚记录或符号链接，请先检查')

    old = CONF.read_text() if CONF.exists() else None
    pending = values.copy()
    lines = []
    before = {}

    for line in (old or '').splitlines(True):
        if line.strip() and not line.lstrip().startswith(('#', ';')):
            name, eq, v = line.partition('=')
            k = name.strip().lstrip('-').replace('/', '.')

            if not eq or not re.fullmatch(r'[\w-]+(?:\.[\w-]+)+', k):
                raise ValueError('无法安全备份配置行 ' + name)

            before[k] = read(k)

            if k in values:
                line = k + ' = ' + values[k] + '\n'
                pending.pop(k, None)

        lines.append(line)

    before.update({k: read(k) for k in values})

    if None in before.values():
        raise ValueError('存在无法读取的参数，未修改')

    new = ''.join(lines)

    if new and not new.endswith('\n'):
        new += '\n'

    new += ''.join(
        f'{k} = {v}\n' for k, v in pending.items()
    )

    print('\n========== 网络优化确认 ==========')
    print('配置文件：', CONF)
    print('文件状态：', '不存在' if old is None else '已存在')
    print('写入方式：', '创建文件' if old is None else '覆盖同名参数')
    print('其他配置：保留')
    print('自动备份：开启')
    print('立即生效：开启')
    print('失败回滚：开启')
    print('执行命令：sysctl -p /etc/sysctl.conf')
    print('==================================')

    extra = before.keys() - values.keys()

    if extra:
        print('同时重新加载以下已有参数：')
        for k in sorted(extra):
            print('  ', k)

    if input('确认应用到整台服务器？输入 yes > ') != 'yes':
        print('已取消，未修改配置')
        return

    if old != (CONF.read_text() if CONF.exists() else None):
        raise ValueError('配置文件已发生变化，请重新进入')

    record = dict(before=before, config=old, v23=True)

    save(STATE, json.dumps(record))

    try:
        print('正在备份并写入配置...')
        save(CONF, new)

        print('正在执行 sysctl -p ...')
        subprocess.run(
            ['sysctl', '-p', str(CONF)],
            check=True
        )

        print('正在验证内核参数...')

        for k, v in values.items():
            if read(k) != v:
                raise ValueError(k + ' 验证失败')

    except BaseException:
        print('应用失败，正在恢复原始配置...')
        restore(record)
        raise

    print('\n========== 优化完成 ==========')
    print('配置写入：成功')
    print('内核重载：成功')
    print('参数验证：通过')
    print('无需重启服务器')
    print('==============================')

def main():
    print('内核', platform.release(), '管理员', os.geteuid() == 0)
    if shutil.which('systemd-detect-virt'):
        subprocess.run(['systemd-detect-virt'], check=False)
    queues()
    available = 'net.ipv4.tcp_available_congestion_control'
    for key in [available, *BASE, *BUFFERS]:
        print(key, read(key) or '不可用')
    for path in ('/proc/meminfo', '/proc/pressure/memory', '/sys/fs/cgroup/memory.max'):
        if Path(path).is_file():
            print(path, Path(path).read_text().splitlines()[:3])
    print('缓冲建议按实测带宽 Mbps × RTT ms × 125 估算单流在途字节，结合并发、内存压力核对，默认不调大。')
    if os.geteuid() != 0:
        return
    op = input('1 推荐设置  2 自定义  3 回滚  其他返回 > ')
    if op == '3':
        if input('恢复备份将替换之后的改动，输入 yes 确认 > ') == 'yes':
            restore(json.loads(STATE.read_text()))
            queues()
        return
    if op not in ('1', '2'):
        return
    if 'bbr' not in (read(available) or '').split():
        if input('未检测到 BBR，输入 yes 尝试加载 tcp_bbr 模块 > ') == 'yes':
            subprocess.run(['modprobe', 'tcp_bbr'], check=True)
        if 'bbr' not in (read(available) or '').split():
            raise ValueError('内核不支持或未加载 BBR，未应用')
    q = input('推荐 fq_codel，可填 fq、cake，回车保留默认队列 > ').strip()
    if q and q not in QUEUES:
        raise ValueError('未知队列')
    values = {k: v for k, v in BASE.items() if read(k) is not None}
    if q:
        values['net.core.default_qdisc'] = q
    else:
        values.pop('net.core.default_qdisc', None)
    if 'net.ipv4.tcp_congestion_control' not in values:
        raise ValueError('系统不支持设置拥塞控制')
    if op == '2':
        for k in BUFFERS:
            if read(k) is None:
                continue
            v = input(k + '（留空保留）> ').strip()
            if not v:
                continue
            parts = v.split()
            if len(parts) != len(read(k).split()) or any(not re.fullmatch('[0-9]{1,10}', x) for x in parts):
                raise ValueError('格式错误')
            nums = list(map(int, parts))
            if sorted(nums) != nums or min(nums) <= 0 or max(nums) > 2147483647:
                raise ValueError('数值无效')
            values[k] = ' '.join(map(str, nums))
        if input('专项排障启用 MTU probing 2？输入 yes > ') == 'yes':
            values['net.ipv4.tcp_mtu_probing'] = '2'
    for key, value in values.items():
        print(key, read(key), '→', value)
    files = [Path('/etc/sysctl.conf')]
    for directory in ['/etc/sysctl.d', '/usr/lib/sysctl.d', '/run/sysctl.d', '/usr/local/lib/sysctl.d']:
        files.extend(Path(directory).glob('*.conf'))
    for path in files:
        if path.is_file():
            for line in path.read_text(errors='replace').splitlines():
                key = line.partition('=')[0].strip().lstrip('-').replace('/', '.')
                if key in values:
                    print('已有配置，注意加载顺序', path, key)
    reload23(values)

if __name__ == '__main__':
    os.umask(0o077)
    try:
        if os.geteuid() == 0:
            lock = open('/etc/mengling/.network.lock', 'a')
            fcntl.flock(lock, fcntl.LOCK_EX)
        main()
    except (OSError, EOFError, ValueError, KeyboardInterrupt, subprocess.CalledProcessError) as error:
        raise SystemExit('未完成，请检查备份和实际参数。' + str(error))
