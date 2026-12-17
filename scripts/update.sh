#!/usr/bin/env bash
#
# ARTEX 更新脚本 —— 从 GitHub Release 拉二进制并换装，服务重启后生效。
#
# 为什么不复用页面上的"一键更新"：
#   页面更新要求当前版本是纯净三段式（如 0.3.17）。源码编译的本地构建版本号是
#   dev / 0.3.17-3-gabc1234，被 selfupdate.parseVersion 判为不可比较，按钮直接禁用。
#   本脚本不做这道硬门禁：读不到可比较版本时按"需要更新"处理。
#
# 用法:
#   ./scripts/update.sh              # 检查并更新到最新 Release
#   ./scripts/update.sh --check      # 只看当前/最新版本，不动任何文件
#   ./scripts/update.sh --force      # 版本相同也重装
#   ./scripts/update.sh --dry-run    # 下载+校验都做，但不停服务、不换文件
#   ./scripts/update.sh --rollback   # 回滚到上一次备份
#   ./scripts/update.sh --list       # 列出本地备份与可用 Release
#
# 环境变量:
#   ARTEX_DIR      安装目录（默认 /opt/artex，或脚本所在仓库根）
#   ARTEX_REPO     GitHub 仓库（默认 0vitamin/ARTEX-fork）
#   ARTEX_PORT     HTTP 端口，用于健康检查（默认 8787）
#   ARTEX_OS / ARTEX_ARCH   覆盖平台检测（预检用，如 ARTEX_OS=linux）
#   GITHUB_TOKEN   GitHub API 未认证限流 60 次/小时，撞限流时用
#
# 只替换 artex 二进制本身：data/、config.json、skills/、数据库全部不动。

set -euo pipefail

REPO="${ARTEX_REPO:-0vitamin/ARTEX-fork}"
PORT="${ARTEX_PORT:-8787}"
API="https://api.github.com/repos/$REPO"
DL="https://github.com/$REPO/releases/download"

MODE="update"; FORCE=0; DRY=0
for a in "$@"; do
    case "$a" in
        --check)    MODE="check" ;;
        --force)    FORCE=1 ;;
        --dry-run)  DRY=1 ;;
        --rollback) MODE="rollback" ;;
        --list)     MODE="list" ;;
        -h|--help)  sed -n '2,32p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "未知参数: $a（--help 看用法）" >&2; exit 2 ;;
    esac
done

die()  { echo "错误: $*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }

# 原生 Windows 程序（curl.exe）不认 MSYS 的 /tmp、/c/... 路径；Linux/macOS 上原样返回。
npath() { if have cygpath; then cygpath -m "$1"; else printf '%s' "$1"; fi; }

# ---------------------------------------------------------------- 安装目录
guess_dir() {
    if [ -n "${ARTEX_DIR:-}" ]; then printf '%s' "$ARTEX_DIR"; return 0; fi
    local self="${BASH_SOURCE[0]:-}"
    if [ -n "$self" ] && [ -f "$self" ]; then
        local cand
        cand="$(cd "$(dirname "$self")/.." 2>/dev/null && pwd || true)"
        if [ -n "$cand" ] && [ -f "$cand/artex" ]; then printf '%s' "$cand"; return 0; fi
    fi
    printf '%s' "/opt/artex"
}
DIR="$(guess_dir)"

# ---------------------------------------------------------------- 平台
detect_os() {
    if [ -n "${ARTEX_OS:-}" ]; then printf '%s' "$ARTEX_OS"; return 0; fi
    case "$(uname -s)" in
        Linux)  echo linux ;;
        Darwin) echo darwin ;;
        *)      die "不支持的系统: $(uname -s)（可用 ARTEX_OS=linux 覆盖）" ;;
    esac
}
detect_arch() {
    if [ -n "${ARTEX_ARCH:-}" ]; then printf '%s' "$ARTEX_ARCH"; return 0; fi
    case "$(uname -m)" in
        x86_64|amd64)  echo amd64 ;;
        aarch64|arm64) echo arm64 ;;
        *)             die "不支持的架构: $(uname -m)（可用 ARTEX_ARCH=amd64 覆盖）" ;;
    esac
}

# ---------------------------------------------------------------- 服务控制
stop_service() {
    if have systemctl && systemctl is-active --quiet artex 2>/dev/null; then
        START_MODE=systemd
        systemctl stop artex
        sleep 1
        return 0
    fi
    START_MODE=script
    # 顺序有讲究：start.sh 是守护循环，先杀 artex 的话它会立刻把旧二进制再拉起来。
    pkill -TERM -f "start\.sh" 2>/dev/null || true
    pkill -TERM -f "$DIR/artex" 2>/dev/null || true
    # 关键：start.sh 里可能是 ./artex 启动，argv 不含绝对路径，只能按进程名匹配。
    pkill -TERM -x artex 2>/dev/null || true
    # 等它自己退出再往下走 —— 端口没释放，新进程根本起不来，健康检查就会读到老进程。
    local i
    for i in $(seq 1 10); do
        pgrep -x artex >/dev/null 2>&1 || break
        sleep 1
    done
    if pgrep -x artex >/dev/null 2>&1; then
        echo "进程未退出，强制结束"
        pkill -KILL -f "$DIR/artex" 2>/dev/null || true
        pkill -KILL -x artex 2>/dev/null || true
        sleep 1
    fi
    if pgrep -x artex >/dev/null 2>&1; then
        echo "仍在运行的 artex 进程:" >&2
        pgrep -af artex 2>/dev/null | sed 's/^/  /' >&2 || true
        die "杀不掉 artex 进程，端口会被占用，请手工处理后重试"
    fi
    return 0
}
start_service() {
    if [ "${START_MODE:-script}" = "systemd" ]; then
        systemctl start artex
    else
        ( cd "$DIR" && nohup ./start.sh >>"$DIR/artex.log" 2>&1 & echo $! > "$DIR/.artex.pid" )
    fi
    return 0
}

# ---------------------------------------------------------------- GitHub API
# 统一拉到文件再 grep：不用 python，避免各种解析环境差异。
api_get() {  # api_get <输出文件> <url>
    if [ -n "${GITHUB_TOKEN:-}" ]; then
        curl -fsSL -o "$(npath "$1")" \
            -H "Accept: application/vnd.github+json" \
            -u "${GITHUB_USER:-x-access-token}:${GITHUB_TOKEN}" "$2"
    else
        curl -fsSL -o "$(npath "$1")" \
            -H "Accept: application/vnd.github+json" "$2"
    fi
}
jstr() {  # jstr <json文件> <key> → 该 key 的第一个字符串值
    grep -o "\"$2\": *\"[^\"]*\"" "$1" 2>/dev/null \
        | head -n1 | sed 's/^[^:]*: *"//; s/"$//'
}
jlist() {  # jlist <json文件> <key> → 该 key 的所有字符串值，一行一个
    grep -o "\"$2\": *\"[^\"]*\"" "$1" 2>/dev/null \
        | sed 's/^[^:]*: *"//; s/"$//'
}

# 取最新 tag。优先用 github.com 的 302 跳转（不消耗 API 配额，共享出口 IP 也不会被限流），
# API 只作兜底 —— 未认证限流只有 60 次/小时，Kali 上很容易撞满。
latest_tag() {
    local loc t
    # 注意：不能用 -o /dev/null —— Windows 原生 curl 打不开 /dev/null 会 exit 23。
    curl -sS --max-time 20 \
        -D "$(npath "$TMP/redirect.hdr")" -o "$(npath "$TMP/redirect.body")" \
        "https://github.com/$REPO/releases/latest" 2>/dev/null || true
    loc="$(grep -i '^location:' "$TMP/redirect.hdr" 2>/dev/null | tail -n1 | tr -d '\r' | sed 's/^[Ll]ocation: *//')"
    case "$loc" in
        */tag/*) printf '%s' "${loc##*/tag/}"; return 0 ;;
    esac
    if api_get "$TMP/latest.json" "$API/releases/latest" 2>/dev/null; then
        t="$(jstr "$TMP/latest.json" tag_name)"
        if [ -n "$t" ]; then printf '%s' "$t"; return 0; fi
    fi
    return 1
}

# ---------------------------------------------------------------- 当前版本
current_version() {
    local body
    body="$(curl -fsS --max-time 5 "http://127.0.0.1:$PORT/api/health" 2>/dev/null)" || return 0
    printf '%s' "$body" | grep -o '"version": *"[^"]*"' | head -n1 | sed 's/^[^:]*: *"//; s/"$//'
}

is_semver() { [[ "$1" =~ ^v?[0-9]+\.[0-9]+\.[0-9]+$ ]]; }
ver_lt() {  # a<b 时返回 0
    local a="${1#v}" b="${2#v}"
    [ "$a" = "$b" ] && return 1
    [ "$(printf '%s\n%s\n' "$a" "$b" | sort -V | head -n1)" = "$a" ]
}

# ---------------------------------------------------------------- 前置检查
[ -d "$DIR" ] || die "安装目录不存在: $DIR（用 ARTEX_DIR=... 指定）"
[ -f "$DIR/artex" ] || die "$DIR/artex 不存在，确认这是 ARTEX 安装目录"
have curl  || die "需要 curl"
have unzip || die "需要 unzip"

TMP="$(mktemp -d)"
# Windows 上 mktemp 给 /tmp/...，而 curl.exe 不认，转成 C:/ 形式；Linux/macOS 无 cygpath，原样保留。
if have cygpath; then TMP="$(cygpath -m "$TMP")"; fi
trap 'rm -rf "$TMP"' EXIT

OS="$(detect_os)"
ARCH="$(detect_arch)"
CUR="$(current_version)"
WAS_RUNNING=0
if [ -n "$CUR" ]; then WAS_RUNNING=1; fi

echo "安装目录 : $DIR"
echo "平台     : $OS/$ARCH"
echo "当前版本 : ${CUR:-<未运行，读不到版本>}"

# ---------------------------------------------------------------- --list
if [ "$MODE" = "list" ]; then
    echo
    echo "本地备份:"
    if ls -1t "$DIR"/artex.bak.* >/dev/null 2>&1; then
        ls -1t "$DIR"/artex.bak.* | head -10 | sed 's#.*/#  #'
    else
        echo "  (无)"
    fi
    echo
    echo "可用 Release:"
    if api_get "$TMP/releases.json" "$API/releases?per_page=10" 2>/dev/null; then
        # tag_name 按 Release 顺序出现，一行一个
        jlist "$TMP/releases.json" tag_name | sed 's/^/  /'
    else
        echo "  (GitHub API 限流/不可达；最新版看 --check，或 export GITHUB_TOKEN=... 再试)"
    fi
    exit 0
fi

# ---------------------------------------------------------------- --rollback
if [ "$MODE" = "rollback" ]; then
    LAST="$(ls -1t "$DIR"/artex.bak.* 2>/dev/null | head -n1 || true)"
    [ -n "$LAST" ] || die "没有找到任何备份（$DIR/artex.bak.*）"
    echo "回滚到: $LAST"
    if [ "$DRY" = 1 ]; then echo "[dry-run] 不执行"; exit 0; fi
    stop_service
    cp -p "$LAST" "$DIR/artex"
    start_service
    sleep 3
    echo "回滚后版本: $(current_version || echo '<未响应>')"
    exit 0
fi

# ---------------------------------------------------------------- 查最新版
echo
echo "查询最新版本 ..."
LATEST="$(latest_tag || true)"
[ -n "$LATEST" ] || die "取不到最新版本号 —— 网络不通、仓库没有正式 Release，或 GitHub 响应异常"
VER="${LATEST#v}"
ASSET="artex-$VER-$OS-$ARCH.zip"

# 资产预检只有 API 拿到清单时才做；302 法不含资产列表，直接交给下载环节报错。
if [ -f "$TMP/latest.json" ] && [ -n "$(jlist "$TMP/latest.json" browser_download_url)" ]; then
    if ! jlist "$TMP/latest.json" browser_download_url | grep -q "/$ASSET\$"; then
        echo "该 Release 的下载资产:" >&2
        jlist "$TMP/latest.json" browser_download_url | sed 's#.*/#  - #' >&2
        die "缺少当前平台的安装包: $ASSET"
    fi
fi

echo "最新版本 : $LATEST  ($ASSET)"

# ---------------------------------------------------------------- 版本判断
if [ "$MODE" = "check" ]; then
    if ! is_semver "$CUR"; then
        echo "结论     : 当前版本不是正式三段式，需要更新（页面一键更新会被禁用）"
    elif ver_lt "$CUR" "$VER"; then
        echo "结论     : 有新版本，可更新"
    else
        echo "结论     : 已是最新"
    fi
    exit 0
fi

if [ "$FORCE" != 1 ] && is_semver "$CUR" && ! ver_lt "$CUR" "$VER"; then
    echo "已经是最新版本 $CUR，无需更新（--force 可强制重装）"
    exit 0
fi

# ---------------------------------------------------------------- 下载 + 校验
echo
echo "下载 $ASSET ..."
curl -fL --progress-bar -o "$(npath "$TMP/$ASSET")" "$DL/$LATEST/$ASSET" \
    || die "下载失败: $DL/$LATEST/$ASSET"
curl -fsSL -o "$(npath "$TMP/SHA256SUMS")" "$DL/$LATEST/SHA256SUMS" \
    || die "下载 SHA256SUMS 失败（该 Release 没上传校验文件）"

echo "校验 SHA256 ..."
( cd "$TMP" && sha256sum -c --ignore-missing SHA256SUMS ) || die "SHA256 校验不通过，拒绝安装"

unzip -q "$TMP/$ASSET" -d "$TMP/x" || die "解压失败"
NEWBIN="$TMP/x/artex-$VER-$OS-$ARCH/artex"
if [ ! -f "$NEWBIN" ]; then
    NEWBIN="$(find "$TMP/x" -type f -name artex | head -n1)"
fi
[ -n "$NEWBIN" ] && [ -f "$NEWBIN" ] || die "压缩包里找不到 artex 可执行文件"
chmod +x "$NEWBIN"

if [ "$DRY" = 1 ]; then
    echo "[dry-run] 校验通过，二进制 $(du -h "$NEWBIN" | cut -f1)；未停服务、未替换文件"
    exit 0
fi

# ---------------------------------------------------------------- 停服
echo
echo "停止服务 ..."
stop_service

# ---------------------------------------------------------------- 备份 + 换装
BAK="$DIR/artex.bak.${CUR:-unknown}.$(date +%Y%m%d-%H%M%S)"
cp -p "$DIR/artex" "$BAK" || die "备份失败，已中止（服务当前是停止状态，请手工确认）"
echo "备份     : $BAK"

echo "换装 ..."
if ! { install -m 755 "$NEWBIN" "$DIR/artex.new" && mv -f "$DIR/artex.new" "$DIR/artex"; }; then
    echo "换装失败，恢复备份" >&2
    cp -p "$BAK" "$DIR/artex"
    start_service
    die "换装失败，已回滚"
fi

# ---------------------------------------------------------------- 启动 + 健康检查
echo "启动服务 ..."
start_service

NEWVER=""
for _ in $(seq 1 "${ARTEX_HEALTH_WAIT:-60}"); do
    sleep 1
    NEWVER="$(current_version)"
    if [ -n "$NEWVER" ]; then break; fi
done

# 端口被旧进程占着时新进程起不来，健康检查会"成功"读到旧版本 —— 这种假成功必须揪出来。
if [ -n "$NEWVER" ] && [ "$NEWVER" = "$CUR" ] && [ "$VER" != "$CUR" ]; then
    echo >&2
    echo "!! 期望 $VER，健康检查却仍报 $CUR —— 新进程没起来，旧进程可能在占端口" >&2
    echo "   现场:" >&2
    pgrep -af artex 2>/dev/null | sed 's/^/     /' >&2 || true
    if command -v ss >/dev/null 2>&1; then
        ss -ltnp 2>/dev/null | grep -E ":${PORT:-8787}\b" | sed 's/^/     /' >&2 || true
    fi
    if [ -f "$DIR/artex.log" ]; then
        echo "   $DIR/artex.log 末 15 行:" >&2
        tail -n 15 "$DIR/artex.log" | sed 's/^/     /' >&2 || true
    fi
    stop_service
    cp -p "$BAK" "$DIR/artex"
    start_service
    sleep 5
    die "更新未生效（已回滚到 $CUR）"
fi

if [ -z "$NEWVER" ]; then
    echo >&2
    echo "!! 新版本 ${ARTEX_HEALTH_WAIT:-60} 秒内没有响应 /api/health，自动回滚" >&2
    if [ -f "$DIR/artex.log" ]; then
        echo "   $DIR/artex.log 末 15 行:" >&2
        tail -n 15 "$DIR/artex.log" | sed 's/^/     /' >&2 || true
    fi
    stop_service
    cp -p "$BAK" "$DIR/artex"
    start_service
    sleep 5
    echo "回滚后版本: $(current_version || echo '<仍未响应，请手工检查>')" >&2
    die "更新失败（已回滚）"
fi

echo
echo "更新完成: ${CUR:-?} → $NEWVER"
if [ "$WAS_RUNNING" = 0 ]; then
    echo "提示: 更新前服务本来没在运行，这次是脚本拉起来的"
fi

cat <<'TIP'

若本次是跨版本更新，检查 reporter 触发器工具名是否已迁移:
  psql -U artex -d artex -c \
    "SELECT agent_key,on_tool_call,tool_names,enabled FROM agent_triggers WHERE on_tool_call;"
应为 ["record_finding_verdict"]。若库里的提示词被改过，自动迁移按设计会跳过，需手工纠偏:
  UPDATE agent_triggers SET tool_names='["record_finding_verdict"]'
  WHERE agent_key='reporter' AND on_tool_call AND tool_names LIKE '%report_finding%';

回滚: ./scripts/update.sh --rollback
TIP
