#!/usr/bin/env bash
# 构建并安装服务端，同时部署管理脚本和 systemd 单元。
set -Eeuo pipefail

caller_dir=$PWD
cd "$(dirname "$0")/.."
umask 022

log() {
    printf '\n[梦灵] %s\n' "$*"
}

fail() {
    printf '\n[梦灵] 错误：%s\n' "$*" >&2
    exit 1
}

[[ $EUID -eq 0 ]] || fail "请使用 root 权限运行安装脚本"

[[ $# -le 1 ]] || fail "用法：bash deploy/install.sh [预编译文件路径]"

# 防止多个安装进程同时运行。

command -v flock >/dev/null ||
    fail "缺少 flock，请先安装 util-linux"

exec 9>/run/mengling-install.lock
flock -n 9 || fail "已有其他梦灵安装任务正在运行"

# 安装目标。

BIN_DIR=/usr/local/bin
SHARE_DIR=/usr/local/share/mengling
CONFIG_DIR=/etc/mengling
DATA_DIR=/var/lib/mengling
SYSTEMD_DIR=/etc/systemd/system

targets=(
    "$BIN_DIR/ML"
    "$BIN_DIR/ml"
    "$BIN_DIR/ml-config.py"
    "$BIN_DIR/ml-network.py"
    "$BIN_DIR/mengling-server"
    "$SHARE_DIR/NOTICE.txt"
    "$SYSTEMD_DIR/mengling.service"
    "$SYSTEMD_DIR/mengling@.service"
)

# 安装状态与失败回滚。

created_files=()
created_dirs=()
account_created=0
install_completed=0
rustup_installer=""
backup_dir=""
replaced_files=()

cleanup() {
    local status=$?
    local i

    trap - EXIT
    set +e

    if [[ -n "$rustup_installer" ]]; then
        rm -f -- "$rustup_installer"
    fi

    if [[ $install_completed -eq 0 ]]; then

        for ((i=${#replaced_files[@]}-1; i>=0; i--)); do
            cp -a --remove-destination -- "$backup_dir/${replaced_files[i]#/}" "${replaced_files[i]}" || printf '恢复失败：%s\n' "${replaced_files[i]}" >&2
        done
        if (( ${#created_files[@]} > 0 ||
              ${#created_dirs[@]} > 0 ||
              ${#replaced_files[@]} > 0 ||
              account_created > 0 )); then

            printf '\n[梦灵] 安装未完成，正在回滚本次安装...\n' >&2

            for ((i=${#created_files[@]}-1; i>=0; i--)); do
                rm -f -- "${created_files[i]}"
            done

            for ((i=${#created_dirs[@]}-1; i>=0; i--)); do
                rmdir -- "${created_dirs[i]}" 2>/dev/null || true
            done

            if [[ $account_created -eq 1 ]]; then
                userdel mengling 2>/dev/null || true

                if getent group mengling >/dev/null; then
                    groupdel mengling 2>/dev/null || true
                fi
            fi

            systemctl daemon-reload 2>/dev/null || true

            printf '[梦灵] 已尝试回滚本次安装，请检查是否存在残留。\n' >&2
        fi

        if [[ $status -ne 0 ]]; then
            printf '[梦灵] 安装失败，退出状态：%s\n' "$status" >&2
        fi
    fi

    if [[ -n "$backup_dir" ]]; then
        printf '[梦灵] 原文件备份：%s\n' "$backup_dir"
    fi
    exit "$status"
}

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

printf '%s\n' \
    '========================================' \
    '        梦灵 MengLing 自动安装程序' \
    '========================================'

# 检查系统环境。

[[ "$(uname -s)" == "Linux" ]] ||
    fail "目前仅支持 Linux 服务端"

command -v systemctl >/dev/null ||
    fail "当前系统不支持 systemd"

[[ -d /run/systemd/system ]] ||
    fail "当前系统未运行 systemd"

command -v getent >/dev/null ||
    fail "缺少 getent 命令"

log "系统架构：$(uname -m)"

if [[ -r /etc/os-release ]]; then
    grep '^PRETTY_NAME=' /etc/os-release || true
fi

# 保留已有部署，拒绝异常文件类型。
log "正在检查已有部署"
for file in "${targets[@]}"; do
    if [[ "$file" == "$BIN_DIR/ml" && -L "$file" ]]; then
        [[ $(readlink "$file") == ML ]] || fail "ml 链接指向未知目标"
    elif [[ -e "$file" || -L "$file" ]]; then
        [[ -f "$file" && ! -L "$file" ]] || fail "异常目标：$file"
    fi
done
for path in "$CONFIG_DIR" "$CONFIG_DIR/nodes" "$CONFIG_DIR/tls" "$DATA_DIR"; do
    if [[ -e "$path" || -L "$path" ]]; then
        [[ -d "$path" && ! -L "$path" ]] || fail "异常目录：$path"
    fi
done
if getent passwd mengling >/dev/null; then
    [[ $(id -u mengling) != 0 && $(id -gn mengling) == mengling ]] || fail "已有服务账户不符合安全要求"
elif getent group mengling >/dev/null; then
    fail "存在孤立的 mengling 用户组，请检查账户来源"
fi

# 检查必要项目文件。

for src in \
    ML \
    ml-config.py \
    ml-network.py \
    NOTICE.txt \
    deploy/mengling.service \
    deploy/mengling@.service; do

    [[ -f "$src" ]] ||
        fail "缺少必要项目文件：$src"
done

bash -n ML ||
    fail "ML 管理脚本语法检查失败"

# 识别系统包管理器。

if command -v apt-get >/dev/null; then
    package_manager=apt
elif command -v dnf >/dev/null; then
    package_manager=dnf
elif command -v yum >/dev/null; then
    package_manager=yum
elif command -v pacman >/dev/null; then
    package_manager=pacman
elif command -v zypper >/dev/null; then
    package_manager=zypper
else
    fail "暂不支持当前系统的包管理器"
fi

log "系统包管理器：$package_manager"

# 仅安装缺失的依赖包。

apt_updated=0

install_packages() {
    local pkg
    local -a missing=()

    for pkg in "$@"; do
        case "$package_manager" in
            apt)
                if [[ $(dpkg-query -W -f='${Status}' \
                    "$pkg" 2>/dev/null || true) != \
                    "install ok installed" ]]; then
                    missing+=("$pkg")
                fi
                ;;
            dnf|yum|zypper)
                rpm -q "$pkg" >/dev/null 2>&1 ||
                    missing+=("$pkg")
                ;;
            pacman)
                pacman -Q "$pkg" >/dev/null 2>&1 ||
                    missing+=("$pkg")
                ;;
        esac
    done

    if ((${#missing[@]} == 0)); then
        log "所需依赖均已安装"
        return 0
    fi

    log "正在安装缺失依赖：${missing[*]}"

    case "$package_manager" in
        apt)
            if [[ $apt_updated -eq 0 ]]; then
                apt-get update
                apt_updated=1
            fi

            DEBIAN_FRONTEND=noninteractive \
                apt-get install -y \
                --no-install-recommends \
                "${missing[@]}"
            ;;
        dnf)
            dnf install -y "${missing[@]}"
            ;;
        yum)
            yum install -y "${missing[@]}"
            ;;
        pacman)
            pacman -S --needed --noconfirm "${missing[@]}"
            ;;
        zypper)
            zypper --non-interactive install "${missing[@]}"
            ;;
    esac
}

# 安装运行依赖。

log "正在检查运行依赖"

case "$package_manager" in
    apt)
        install_packages \
            python3 passwd util-linux \
            ca-certificates openssl iproute2
        ;;
    dnf|yum)
        install_packages \
            python3 shadow-utils util-linux \
            ca-certificates openssl iproute
        ;;
    pacman)
        install_packages \
            python shadow util-linux \
            ca-certificates openssl iproute2
        ;;
    zypper)
        install_packages \
            python3 shadow util-linux \
            ca-certificates openssl iproute2
        ;;
esac

for tool in python3 useradd userdel groupdel \
    getent runuser install systemctl; do

    command -v "$tool" >/dev/null ||
        fail "缺少必要命令：$tool"
done

# 检查 Python 管理工具语法。

python3 - <<'PY'
from pathlib import Path
import tomllib

for name in ("ml-config.py", "ml-network.py"):
    source = Path(name).read_text(encoding="utf-8")
    compile(source, name, "exec")
PY

# 默认源码编译。
# 仅显式传入预编译文件时跳过编译。

if [[ $# -eq 1 ]]; then

    binary="$1"
    [[ "$binary" == /* ]] || binary="$caller_dir/$binary"

    [[ -f "$binary" && -x "$binary" ]] ||
        fail "指定的预编译文件不存在或不可执行：$binary"

    log "使用管理员指定的预编译文件：$binary"
    log "跳过源码编译"

else

    [[ -f Cargo.toml && -f Cargo.lock ]] ||
        fail "缺少 Cargo.toml 或 Cargo.lock"

    log "正在检查编译依赖"

    case "$package_manager" in
        apt)
            install_packages \
                build-essential \
                pkg-config \
                cmake \
                clang \
                libclang-dev \
                libssl-dev \
                ca-certificates \
                curl \
                git \
                perl
            ;;
        dnf|yum)
            install_packages \
                gcc gcc-c++ make \
                pkgconf-pkg-config \
                cmake clang clang-devel \
                openssl-devel \
                ca-certificates \
                curl git perl
            ;;
        pacman)
            install_packages \
                gcc make pkgconf \
                cmake clang openssl \
                ca-certificates \
                curl git perl
            ;;
        zypper)
            install_packages \
                gcc gcc-c++ make \
                pkg-config \
                cmake clang \
                libopenssl-devel \
                ca-certificates \
                curl git perl
            ;;
    esac

    # 加载已有 Rust 环境。

    if [[ -f "$HOME/.cargo/env" ]]; then
        source "$HOME/.cargo/env"
    fi

    # 缺少 Rust 时自动安装。

    if ! command -v rustc >/dev/null ||
       ! command -v cargo >/dev/null; then

        log "未检测到完整 Rust 工具链，正在自动安装"

        rustup_installer=$(mktemp)

        curl \
            --proto '=https' \
            --tlsv1.2 \
            --fail \
            --silent \
            --show-error \
            --location \
            --retry 3 \
            https://sh.rustup.rs \
            --output "$rustup_installer"

        bash "$rustup_installer" \
            -y \
            --profile minimal \
            --default-toolchain stable \
            --no-modify-path

        rm -f -- "$rustup_installer"
        rustup_installer=""

        if [[ -f "$HOME/.cargo/env" ]]; then
            source "$HOME/.cargo/env"
        fi
    fi

    command -v rustc >/dev/null ||
        fail "Rust 编译器不可用"

    command -v cargo >/dev/null ||
        fail "Cargo 不可用"

    log "当前 Rust 工具链"

    rustc --version
    cargo --version

    log "正在编译梦灵服务端"
    log "首次编译可能需要较长时间，请耐心等待"
    # Keep compilation pressure separate from runtime forwarding budgets.
    if [[ -z ${CARGO_BUILD_JOBS:-} ]]; then
        available_mib=$(python3 - <<'MEM'
from pathlib import Path
limits = []
try:
    for row in Path('/proc/meminfo').read_text().splitlines():
        if row.startswith('MemAvailable:'):
            limits.append(int(row.split()[1]) // 1024)
except (OSError, ValueError, IndexError):
    pass
for root, cap, used in (('/sys/fs/cgroup', 'memory.max', 'memory.current'),
                        ('/sys/fs/cgroup/memory', 'memory.limit_in_bytes', 'memory.usage_in_bytes')):
    try:
        limits.append(max(0, int((Path(root)/cap).read_text()) -
                          int((Path(root)/used).read_text())) // 1048576)
    except (OSError, ValueError):
        pass
print(min(limits) if limits else -1)
MEM
        )
        if (( available_mib >= 0 && available_mib < 2048 )); then
            export CARGO_BUILD_JOBS=1
        fi
    fi
    log "编译并发：${CARGO_BUILD_JOBS:-Cargo 自动管理}（仅影响构建）"

    cargo build --release --locked

    # 获取 Cargo 实际编译输出目录。

    target_dir=$(
        cargo metadata \
            --no-deps \
            --format-version 1 |
        python3 -c \
            'import json,sys; print(json.load(sys.stdin)["target_directory"])'
    )

    binary="$target_dir/release/mengling-server"

    log "服务端编译完成"
fi

[[ -f "$binary" && -x "$binary" ]] ||
    fail "未找到有效的服务端可执行文件：$binary"

# 创建目录并记录本次安装产生的文件。

create_directory() {
    local path="$1"
    local owner="$2"
    local group="$3"
    local mode="$4"

    if [[ -d "$path" && ! -L "$path" ]]; then
        return 0
    fi
    [[ ! -e "$path" && ! -L "$path" ]] || fail "异常目录：$path"

    mkdir -- "$path"
    created_dirs+=("$path")

    chown "$owner:$group" "$path"
    chmod "$mode" "$path"
}

install_file() {
    local source="$1"
    local destination="$2"
    local mode="$3"

    local temp
    if [[ -e "$destination" || -L "$destination" ]]; then
        [[ -f "$destination" && ! -L "$destination" ]] || fail "异常目标：$destination"
        if [[ -z "$backup_dir" ]]; then
            backup_dir=$(mktemp -d /var/backups/mengling-install.XXXXXXXX)
            chmod 0700 "$backup_dir"
        fi
        mkdir -p "$backup_dir/$(dirname "${destination#/}")"
        cp -a -- "$destination" "$backup_dir/${destination#/}"
        replaced_files+=("$destination")
    else
        created_files+=("$destination")
    fi
    temp=$(mktemp "$(dirname "$destination")/.mengling-install.XXXXXXXX")
    if ! install -o root -g root -m "$mode" "$source" "$temp" || ! mv -fT -- "$temp" "$destination"; then
        rm -f -- "$temp"
        fail "安装文件失败：$destination"
    fi
}

# 创建独立低权限服务账户。

log "正在创建独立低权限服务账户"

[[ -x /usr/sbin/nologin ]] ||
    fail "未找到 /usr/sbin/nologin"

if ! getent passwd mengling >/dev/null; then
useradd \
    --system \
    --user-group \
    --no-create-home \
    --home-dir "$DATA_DIR" \
    --shell /usr/sbin/nologin \
    mengling

account_created=1
fi

# 初始化配置及数据目录。

log "正在初始化配置及数据目录"

create_directory "$CONFIG_DIR" root mengling 0710
create_directory "$CONFIG_DIR/nodes" root mengling 0710
create_directory "$CONFIG_DIR/tls" root mengling 0710
create_directory "$DATA_DIR" mengling mengling 0700

install -d -m 0755 "$BIN_DIR"
install -d -m 0755 /usr/local/share

if [[ ! -e "$SHARE_DIR" && ! -L "$SHARE_DIR" ]]; then
    create_directory "$SHARE_DIR" root root 0755
else
    [[ -d "$SHARE_DIR" && ! -L "$SHARE_DIR" ]] ||
        fail "许可声明目录异常：$SHARE_DIR"
fi

# 安装服务端。

log "正在安装梦灵服务端"

install_file \
    "$binary" \
    "$BIN_DIR/mengling-server" \
    0755

# 安装管理工具。

log "正在安装 ML 管理面板"

install_file ML "$BIN_DIR/ML" 0755
install_file ml-config.py "$BIN_DIR/ml-config.py" 0755
install_file ml-network.py "$BIN_DIR/ml-network.py" 0755

if [[ ! -e "$BIN_DIR/ml" && ! -L "$BIN_DIR/ml" ]]; then
    ln -s ML "$BIN_DIR/ml"
    created_files+=("$BIN_DIR/ml")
elif [[ -L "$BIN_DIR/ml" && $(readlink "$BIN_DIR/ml") == ML ]]; then
    :
else
    install_file ML "$BIN_DIR/ml" 0755
fi

# 安装第三方许可声明。

log "正在安装开源许可声明"

install_file \
    NOTICE.txt \
    "$SHARE_DIR/NOTICE.txt" \
    0644

# 注册 systemd 服务。

log "正在注册 systemd 服务"

install_file \
    deploy/mengling.service \
    "$SYSTEMD_DIR/mengling.service" \
    0644

install_file \
    deploy/mengling@.service \
    "$SYSTEMD_DIR/mengling@.service" \
    0644

systemctl daemon-reload

# 最终安装检查。

log "正在检查安装完整性"

for file in "${targets[@]}"; do
    [[ -e "$file" ]] ||
        fail "安装完整性检查失败：$file"
done

for file in \
    "$BIN_DIR/ML" \
    "$BIN_DIR/ml" \
    "$BIN_DIR/mengling-server" \
    "$BIN_DIR/ml-config.py" \
    "$BIN_DIR/ml-network.py"; do

    [[ -x "$file" ]] ||
        fail "文件不可执行：$file"
done

getent passwd mengling >/dev/null ||
    fail "服务账户检查失败"

if [[ -d "$CONFIG_DIR/tls" ]]; then
    while IFS= read -r -d '' cert; do
        if ! runuser -u mengling -- test -r "$cert"; then
            printf '[梦灵] TLS 文件不可读：%s（请通过管理面板检查证书配置）\n' "$cert" >&2
        fi
    done < <(find "$CONFIG_DIR/tls" -maxdepth 2 -type f -print0)
fi
install_completed=1

printf '\n'
printf '%s\n' \
    '========================================' \
    '       梦灵 MengLing 安装成功' \
    '========================================' \
    '' \
    ' 服务端：/usr/local/bin/mengling-server' \
    ' 管理面板：ML 或 ml' \
    ' 配置目录：/etc/mengling' \
    ' 数据目录：/var/lib/mengling' \
    ' 证书目录：/etc/mengling/tls' \
    ' 运行账户：mengling（低权限账户）' \
    '' \
    ' 已保留原配置、证书及数据库；未自动重启服务。' \
    ' 新安装请先配置节点；升级请确认配置兼容后重启。' \
    ' TLS 证书及私钥需允许服务账户读取。' \
    ' 推荐所有者：root:mengling' \
    ' 推荐文件权限：0640' \
    '' \
    ' 输入 ML 或 ml 进入管理面板。' \
    '========================================'
