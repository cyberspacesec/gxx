#!/usr/bin/env bash
# 发版前的性能与功能对比：把当前工作区与上一个版本（默认取上一个 v* 标签）放在同一台机器上交替运行。
#
#   scripts/perf/compare.sh                 # Go 基准 + CLI 扫描对比 + 端口压力
#   scripts/perf/compare.sh -b v1.8.0 -r 6  # 指定基线与扫描轮数
#   scripts/perf/compare.sh --ide           # 另外核对 IDE 后端接口（需要已构建的 cmd/gxx-ide/frontend/dist）
#
# 只访问 127.0.0.1 上由 scripts/perf/fixture 启动的本地站点。支持 macOS 与 Linux；说明见 scripts/perf/README.md。
set -euo pipefail

usage() {
  sed -n '2,8p' "$0" | sed 's/^# \{0,1\}//'
  cat <<'EOF'

选项:
  -b REF        基线版本（标签、分支或提交），默认上一个 v* 标签
  -r N          扫描场景的轮数，默认 4（基线与当前交替先跑）
  -br N         Go 基准的轮数，默认 6（benchstat 至少 6 个样本才给出置信区间）
  -n N          扫描场景的站点数，默认 1000；延迟场景用一半
  -t N          CLI 并发线程数（-t），默认 50
  -p PORT       本地站点的第一个端口，默认 18100；控制端口为 PORT-1，站点占用 PORT 起的 N 个端口
  --skip-bench  跳过 Go 基准
  --skip-scan   跳过 CLI 扫描对比与端口压力
  --ide         核对 IDE 后端接口（30 项）并统计耗时
  -k            保留临时目录（默认结束后删除）
EOF
}

BASE_REF=""; ROUNDS=4; BENCH_ROUNDS=6; SITES=1000; THREADS=50; PORT_BASE=18100; BENCH=1; SCAN=1; IDE=0; KEEP=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    -b) BASE_REF="$2"; shift 2 ;;
    -r) ROUNDS="$2"; shift 2 ;;
    -br) BENCH_ROUNDS="$2"; shift 2 ;;
    -n) SITES="$2"; shift 2 ;;
    -t) THREADS="$2"; shift 2 ;;
    -p) PORT_BASE="$2"; shift 2 ;;
    --skip-bench) BENCH=0; shift ;;
    --skip-scan) SCAN=0; shift ;;
    --ide) IDE=1; shift ;;
    -k) KEEP=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "未知选项: $1" >&2; usage; exit 2 ;;
  esac
done

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"
export GOTOOLCHAIN="${GOTOOLCHAIN:-local}" GOFLAGS="${GOFLAGS:--mod=readonly}"

if [[ -z "$BASE_REF" ]]; then
  current_tag="$(git describe --tags --exact-match HEAD 2>/dev/null || true)"
  BASE_REF="$(git tag --list 'v*' --sort=-v:refname | grep -vx "${current_tag:-}" | head -1 || true)"
  [[ -n "$BASE_REF" ]] || { echo "找不到可作为基线的 v* 标签，请用 -b 指定" >&2; exit 2; }
fi

WORK="$(mktemp -d "${TMPDIR:-/tmp}/gxx-perf.XXXXXX")"
FIXTURE_PID=""; IDE_PID=""
cleanup() {
  local rc=$?
  [[ -n "$FIXTURE_PID" ]] && kill "$FIXTURE_PID" 2>/dev/null && wait "$FIXTURE_PID" 2>/dev/null || true
  [[ -n "$IDE_PID" ]] && kill "$IDE_PID" 2>/dev/null && wait "$IDE_PID" 2>/dev/null || true
  if [[ "$KEEP" == 1 ]]; then echo "临时目录保留在: $WORK"; else rm -rf "$WORK"; fi
  exit "$rc"
}
trap cleanup EXIT

echo "基线: $BASE_REF ($(git rev-parse --short "$BASE_REF"))  当前: 工作区 ($(git rev-parse --short HEAD)$(git diff --quiet HEAD -- || echo '，含未提交修改'))"
echo "机器: $(uname -sm)，$(go version | awk '{print $3}')，临时目录 $WORK"
mkdir -p "$WORK/base"
git archive "$BASE_REF" | tar -x -C "$WORK/base"

# ---------------------------------------------------------------- Go 基准
BENCH_PATTERN='BenchmarkFullFingerprints|BenchmarkRuleConcurrency|BenchmarkCachedFingerprintCEL|BenchmarkRegression|BenchmarkMetadataExtraction|BenchmarkCompleteIconStream|BenchmarkIconHash|BenchmarkTitleExtraction|BenchmarkServerVersion|BenchmarkClearScopeWithFullCache|BenchmarkLower'
BENCH_PKGS="./sdk ./pkg/cel ./pkg/finger ./pkg/runner ./internal/casefold"
tree_dir() { if [[ "$1" == base ]]; then echo "$WORK/base"; else echo "$ROOT"; fi; }

if [[ "$BENCH" == 1 ]]; then
  echo; echo "== Go 基准（${BENCH_ROUNDS} 轮，交替运行）"
  for t in base head; do
    for p in $BENCH_PKGS; do
      (cd "$(tree_dir $t)" && go test -c -o "$WORK/$t-$(basename "$p").test" "$p")
    done
  done
  : > "$WORK/bench-base.txt"; : > "$WORK/bench-head.txt"
  for i in $(seq 1 "$BENCH_ROUNDS"); do
    order="base head"; (( i % 2 == 0 )) && order="head base"
    for t in $order; do
      for p in $BENCH_PKGS; do
        bin="$WORK/$t-$(basename "$p").test"
        [[ -x "$bin" ]] || continue
        (cd "$(tree_dir $t)/$p" && "$bin" -test.run '^$' -test.bench "$BENCH_PATTERN" -test.benchmem -test.count 1) >> "$WORK/bench-$t.txt" 2>&1 || true
      done
    done
    echo "  第 $i 轮完成"
  done
  if command -v benchstat >/dev/null 2>&1; then
    benchstat -filter '.unit:(sec/op OR B/op OR allocs/op)' "base=$WORK/bench-base.txt" "head=$WORK/bench-head.txt"
  else
    echo "  未安装 benchstat（go install golang.org/x/perf/cmd/benchstat@latest），原始结果: $WORK/bench-base.txt、$WORK/bench-head.txt"
  fi
fi

# ---------------------------------------------------------------- 本地站点与工具
go build -o "$WORK/fixture" ./scripts/perf/fixture
go build -o "$WORK/resultdiff" ./scripts/perf/resultdiff
FIXTURE_N=$SITES; (( FIXTURE_N < 6 )) && FIXTURE_N=6
CONTROL_PORT=$((PORT_BASE - 1))

start_fixture() { # 延迟
  if [[ -n "$FIXTURE_PID" ]]; then kill "$FIXTURE_PID" 2>/dev/null; wait "$FIXTURE_PID" 2>/dev/null || true; FIXTURE_PID=""; fi
  "$WORK/fixture" -base "$PORT_BASE" -n "$FIXTURE_N" -delay "$1" > "$WORK/fixture.log" 2>&1 &
  FIXTURE_PID=$!
  for _ in $(seq 1 100); do curl -sf "http://127.0.0.1:$CONTROL_PORT/count" >/dev/null 2>&1 && return 0; sleep 0.1; done
  echo "本地站点没有启动（端口 ${CONTROL_PORT}–$((CONTROL_PORT + FIXTURE_N)) 是否被占用？可用 -p 换一段端口）" >&2; cat "$WORK/fixture.log" >&2; exit 1
}
counter() { curl -sf "http://127.0.0.1:$CONTROL_PORT/$1"; }
time_wait() { netstat -an 2>/dev/null | grep -c TIME_WAIT || true; }
# 等本机 TIME_WAIT 降下来再测，避免上一轮占用的临时端口影响结果（最多等 90 秒）。
drain() { for _ in $(seq 1 90); do (( $(time_wait) < 300 )) && return; sleep 1; done; }
now() { perl -MTime::HiRes=time -e 'printf "%.3f", time'; }

# run_scan 名称 二进制 目标文件 输出文件：打印一行 "秒 CPU秒 峰值内存MiB 请求数 连接数"
# CPU 秒是用户态与内核态时间之和，机器上有其他负载时耗时会成倍波动，它基本不变。
run_scan() {
  local bin="$2" targets="$3" out="$4" t0 t1 rss cpu
  rm -f "$out"
  counter reset >/dev/null
  t0=$(now)
  if [[ "$(uname)" == Darwin ]]; then
    /usr/bin/time -l "$bin" -f "$targets" -t "$THREADS" -no-file-log -json -o "$out" > /dev/null 2> "$out.time" || true
    rss=$(awk '/maximum resident set size/ {printf "%.0f", $1/1048576}' "$out.time")
    cpu=$(awk '/ real .* user .* sys/ {for (i=2; i<=NF; i++) if ($i=="user" || $i=="sys") s+=$(i-1)} END {printf "%.2f", s}' "$out.time")
  elif /usr/bin/time -v true >/dev/null 2>&1; then
    /usr/bin/time -v "$bin" -f "$targets" -t "$THREADS" -no-file-log -json -o "$out" > /dev/null 2> "$out.time" || true
    rss=$(awk -F: '/Maximum resident set size/ {printf "%.0f", $2/1024}' "$out.time")
    cpu=$(awk -F: '/(User|System) time \(seconds\)/ {s+=$2} END {printf "%.2f", s}' "$out.time")
  else
    "$bin" -f "$targets" -t "$THREADS" -no-file-log -json -o "$out" > /dev/null 2>&1 || true
    rss="?"
  fi
  t1=$(now)
  echo "$(perl -e "printf '%.2f', $t1 - $t0") ${cpu:-?} ${rss:-?} $(counter count) $(counter conns)"
}

median() { sort -n | awk '{a[NR]=$1} END {if (NR==0) print "-"; else if (NR%2) print a[(NR+1)/2]; else printf "%.2f\n", (a[NR/2]+a[NR/2+1])/2}'; }

if [[ "$SCAN" == 1 ]]; then
  echo; echo "== 构建 CLI（-tags embed）"
  (cd "$WORK/base" && go build -tags embed -o "$WORK/gxx-base" ./cmd/main.go)
  go build -tags embed -o "$WORK/gxx-head" ./cmd/main.go

  scenario() { # 名称 站点数 延迟
    local name="$1" n="$2" delay="$3" i t line diff_fail=0
    for i in $(seq 0 $((n - 1))); do echo "http://127.0.0.1:$((PORT_BASE + i))"; done > "$WORK/targets-$name.txt"
    start_fixture "$delay"
    echo; echo "== 扫描对比：$n 个站点，响应延迟 ${delay}，$ROUNDS 轮（交替先跑）"
    printf "  %-5s %-4s %8s %8s %10s %8s %8s\n" 版本 轮次 耗时秒 CPU秒 峰值内存MiB 请求数 连接数
    : > "$WORK/scan-$name.txt"
    for i in $(seq 1 "$ROUNDS"); do
      order="base head"; (( i % 2 == 0 )) && order="head base"
      for t in $order; do
        drain
        line=$(run_scan "$t" "$WORK/gxx-$t" "$WORK/targets-$name.txt" "$WORK/out-$name-$t-$i.json")
        echo "$t $line" >> "$WORK/scan-$name.txt"
        read -r sec cpu rss req conn <<< "$line"
        printf "  %-5s %-4s %8s %8s %10s %8s %8s\n" "$t" "$i" "$sec" "$cpu" "$rss" "$req" "$conn"
      done
    done
    for t in base head; do
      printf "  %-5s 中位数: 耗时 %s 秒，CPU %s 秒，峰值内存 %s MiB，连接 %s\n" "$t" \
        "$(awk -v t=$t '$1==t {print $2}' "$WORK/scan-$name.txt" | median)" \
        "$(awk -v t=$t '$1==t {print $3}' "$WORK/scan-$name.txt" | median)" \
        "$(awk -v t=$t '$1==t {print $4}' "$WORK/scan-$name.txt" | median)" \
        "$(awk -v t=$t '$1==t {print $6}' "$WORK/scan-$name.txt" | median)"
    done
    echo "  识别结果（每一轮都与基线第 1 轮比较）:"
    for i in $(seq 1 "$ROUNDS"); do
      for t in base head; do
        if ! "$WORK/resultdiff" "$WORK/out-$name-base-1.json" "$WORK/out-$name-$t-$i.json" > "$WORK/diff-$name-$t-$i.txt"; then diff_fail=1; fi
      done
    done
    sed 's/^/    /' "$WORK/diff-$name-head-1.txt"
    if [[ "$diff_fail" == 1 ]]; then echo "  !! 有轮次的识别结果不一致，见 $WORK/diff-$name-*.txt（加 -k 保留）"; SCAN_FAIL=1; fi
  }
  SCAN_FAIL=0
  scenario cpu "$SITES" 0
  scenario latency "$((SITES / 2))" 30ms

  # 端口压力：当前版本连续 3 轮、不等端口释放，检查本机 TIME_WAIT 是否累积、是否出现端口耗尽。
  start_fixture 0
  echo; echo "== 端口压力：当前版本连续 3 轮扫描 $SITES 个站点，中间不等待"
  drain
  for i in 1 2 3; do
    line=$(run_scan head "$WORK/gxx-head" "$WORK/targets-cpu.txt" "$WORK/stress-$i.json")
    read -r sec cpu rss req conn <<< "$line"
    failed=$(grep -c "can't assign requested address" "$WORK/stress-$i.json" || true)
    printf "  第 %s 轮: 耗时 %s 秒，请求 %s，连接 %s，端口耗尽错误 %s，本机 TIME_WAIT %s\n" "$i" "$sec" "$req" "$conn" "$failed" "$(time_wait)"
    (( failed == 0 )) || SCAN_FAIL=1
  done
fi

# ---------------------------------------------------------------- IDE 后端接口
IDE_FAIL=0
if [[ "$IDE" == 1 ]]; then
  echo; echo "== IDE 后端接口"
  if [[ ! -f cmd/gxx-ide/frontend/dist/index.html ]]; then
    echo "缺少 cmd/gxx-ide/frontend/dist，请先在 cmd/gxx-ide/frontend 执行 npm ci && npm run build" >&2; exit 1
  fi
  (cd cmd/gxx-ide && go build -o "$WORK/gxx-ide" .)
  [[ -n "$FIXTURE_PID" ]] || start_fixture 0
  token="$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  GXX_IDE_TOKEN="$token" "$WORK/gxx-ide" -headless -port 19527 > "$WORK/ide.log" 2>&1 &
  IDE_PID=$!
  for _ in $(seq 1 100); do curl -sf http://127.0.0.1:19527/healthz >/dev/null 2>&1 && break; sleep 0.1; done
  go run ./scripts/perf/ideapi -api http://127.0.0.1:19527 -token "$token" -lib fingerYaml -site-base "$PORT_BASE" || IDE_FAIL=1
  echo "  后端常驻内存: $(ps -o rss= -p "$IDE_PID" | awk '{printf "%.0f MiB", $1/1024}')"
fi

echo
if [[ "${SCAN_FAIL:-0}" == 1 || "$IDE_FAIL" == 1 ]]; then echo "结论: 有检查未通过"; exit 1; fi
echo "结论: 检查全部通过"
