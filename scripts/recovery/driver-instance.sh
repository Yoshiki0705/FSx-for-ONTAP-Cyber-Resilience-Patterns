#!/usr/bin/env bash
# On-instance helper for the recovery-measurement driver (runs as root through SSM Run Command).
# Delivered inside the code tarball; the tarball hash is checked by the caller before this runs.
#   setup <code-sha256> <bucket> <secret-arn> <git-sha> [P5_KEY=VALUE ...]   install Python, the venv and /etc/p5/driver.env
#   pull-state <bucket>                                    bucket -> /var/p5/private (state, records, baseline)
#   sync-now <bucket>                                      /var/p5/private and /var/p5/logs -> bucket
#   start-sync <bucket>                                    systemd unit p5-sync: sync-now every 300 s
#   dry-run <MID> <module> <stages>                        two-run planning output, printed
#   inspect <module>                                       read-only: volumes, recovery queue, load (opens the ONTAP session)
#   run <unit> <module> <plan-id> <stages>                 start the driver as the transient unit <unit>
#   stop <unit>                                            stop the unit (SIGTERM), then sync once
#   pull-peer <peer-bucket> <peer-mid>                     a peer driver's records of one measurement (read only) -> /var/p5/private;
#                                                          its cost ledger lands in cost-ledger.peer.json, never over the local ledger
#   cli <module> <args...>                                 run one driver subcommand (export, teardown, verify, ...) as user p5, output on stdout and in the log
#   install-chain <peer-bucket> <m3-client-stack> <fs-id> [settle-seconds] [max-wait-hours]
#                                                          install and enable the systemd unit p5-chain (benchmarks.recovery.chain)
#   p6-cli <args...>                                       third pillar: run one `benchmarks.forensics.driver` subcommand (bind, export, teardown, verify, status) as user p5
#   p6-install-chain <peer-bucket> <peer-m3-mid> [units] [settle-seconds] [max-wait-hours]
#                                                          third pillar: install and enable the systemd unit p6-chain (benchmarks.forensics.chain): wait for the
#                                                          second pillar's M3, take over its cost ledger, run the FM units (default fm2+fm3+fm5)
#   install-seq <m3-mid> <m4-mid> <m5-mid> [units] [max-wait-hours] [p6-mid]   (p6-mid: ../phase6/p6-{fm}-<YYYYMMDD>)
#                                                          install and enable the systemd unit p5-seq (benchmarks.recovery.sequence): M3 finish handling, M4 stages,
#                                                          M5 stages, then FM1 to FM5, one step at a time (exit 3 = deliberate stop, reason in seq-state.json)
set -euo pipefail
ROOT=/opt/p5
PRIV=/var/p5/private
LOGS=/var/p5/logs
ENVF=/etc/p5/driver.env
# The second pillar works under measurements/phase5 (default); the third pillar passes P5_PHASE=measurements/phase6.
PHASE="${P5_PHASE:-measurements/phase5}"
cmd=${1:-}; shift || true
case "$cmd" in
  setup)
    sha=$1; bucket=$2; arn=$3; gitsha=$4; shift 4
    for kv in "$@"; do  # extra environment lines (M3: P5_M3_MID, P5_M3_ROLE_ARN); nothing else may reach the env file
      [[ $kv =~ ^P5_[A-Z0-9_]+=[A-Za-z0-9_:/.,+=@-]+$ ]] || { echo "bad extra env: $kv" >&2; exit 2; }
    done
    (dnf install -y python3.12 python3.12-pip >/dev/null 2>&1) || dnf install -y python3.11 python3.11-pip >/dev/null
    py=$(command -v python3.12 || command -v python3.11)
    id p5 >/dev/null 2>&1 || useradd --system --create-home --shell /sbin/nologin p5
    mkdir -p "$PRIV/$PHASE" "$LOGS" /etc/p5
    chown -R p5:p5 /var/p5
    [ -d "$ROOT/venv" ] || "$py" -m venv "$ROOT/venv"
    "$ROOT/venv/bin/pip" install --quiet --no-input -r "$ROOT/code/$sha/benchmarks/recovery/driver-requirements.txt"
    ln -sfn "$ROOT/code/$sha" "$ROOT/code/current"
    {
      echo "P5_ONTAP_MODE=direct"
      echo "P5_PRIVATE_DIR=$PRIV"
      echo "P5_SECRET_ARN=$arn"
      echo "P5_GIT_SHA=$gitsha"
      echo "AWS_DEFAULT_REGION=ap-northeast-1"
      echo "PYTHONUNBUFFERED=1"
      for kv in "$@"; do echo "$kv"; done
    } > "$ENVF"
    chmod 0644 "$ENVF"
    "$ROOT/venv/bin/python" --version
    ;;
  pull-state)
    bucket=$1
    aws s3 sync "s3://$bucket/private/$PHASE" "$PRIV/$PHASE" --only-show-errors
    if [ "$PHASE" != "measurements/phase5" ]; then
      # Both pillars measure the same file system: the cluster identity and certificate pin are read from the phase5 baseline.
      mkdir -p "$PRIV/measurements/phase5"
      aws s3 sync "s3://$bucket/private/measurements/phase5" "$PRIV/measurements/phase5" --only-show-errors --exclude '*' --include 'environment-baseline.json'
    fi
    chown -R p5:p5 /var/p5
    ;;
  sync-now)
    bucket=$1
    aws s3 sync "$PRIV/$PHASE" "s3://$bucket/private/$PHASE" --only-show-errors \
      --exclude '*' --include 'environment-baseline.json' --include 'cost-ledger.json' --include '*/*'
    aws s3 sync "$LOGS" "s3://$bucket/logs" --only-show-errors
    ;;
  start-sync)
    bucket=$1
    systemctl reset-failed p5-sync.service 2>/dev/null || true
    systemd-run --unit=p5-sync --description="p5 state sync" --property=Restart=always --property=RestartSec=300 \
      /bin/bash -c "$ROOT/code/current/scripts/recovery/driver-instance.sh sync-now $bucket; sleep 300"
    ;;
  dry-run)
    mid=$1; module=$2; stages=$3
    cd "$ROOT/code/current"
    # The full plan goes to a file (SSM keeps only the first 24,000 characters of output); print the id line.
    runuser -u p5 -- env $(tr '\n' ' ' < "$ENVF") "$ROOT/venv/bin/python" -m "$module" dry-run --stages "$stages" > "$LOGS/dryrun-$mid.txt" 2>> "$LOGS/dryrun-$mid.err"
    tail -n 1 "$LOGS/dryrun-$mid.txt"
    grep -c . "$LOGS/dryrun-$mid.txt"
    ;;
  inspect)
    module=$1
    cd "$ROOT/code/current"
    runuser -u p5 -- env $(tr '\n' ' ' < "$ENVF") "$ROOT/venv/bin/python" -m "$module" inspect 2>&1 | tail -n 3 | cut -c1-1500
    ;;
  run)
    unit=$1; module=$2; planid=$3; stages=$4
    systemctl reset-failed "$unit.service" 2>/dev/null || true
    systemd-run --unit="$unit" --description="p5 measurement driver" --uid=p5 --gid=p5 \
      --working-directory="$ROOT/code/current" --property=EnvironmentFile="$ENVF" \
      --property=StandardOutput="append:$LOGS/$unit.log" --property=StandardError="append:$LOGS/$unit.log" \
      "$ROOT/venv/bin/python" -u -m "$module" run --stages "$stages" --plan-id "$planid"
    ;;
  stop)
    unit=$1
    systemctl stop "$unit.service" || true
    ;;
  pull-peer)
    bucket=$1; peer=$2
    [[ $bucket =~ ^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$ && $peer =~ ^p5-m[1-6]-[0-9]{8}$ ]] || { echo "bad peer arguments" >&2; exit 2; }
    aws s3 sync "s3://$bucket/private/$PHASE/$peer" "$PRIV/$PHASE/$peer" --only-show-errors
    aws s3 cp "s3://$bucket/private/$PHASE/cost-ledger.json" "$PRIV/$PHASE/cost-ledger.peer.json" --only-show-errors
    chown -R p5:p5 /var/p5
    ;;
  cli)
    module=$1; shift
    [[ $module =~ ^benchmarks\.recovery\.[a-z0-9_]+$ ]] || { echo "bad module" >&2; exit 2; }
    cd "$ROOT/code/current"
    runuser -u p5 -- env $(tr '\n' ' ' < "$ENVF") "$ROOT/venv/bin/python" -m "$module" "$@" 2>&1 | tee -a "$LOGS/cli.log"
    ;;
  install-chain)
    peer_bucket=$1; client_stack=$2; fs_id=$3; settle=${4:-900}; maxh=${5:-72}
    [[ $peer_bucket =~ ^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$ && $client_stack =~ ^[A-Za-z][A-Za-z0-9-]{1,127}$ && $fs_id =~ ^fs-[0-9a-f]{17}$ && $settle =~ ^[0-9]+$ && $maxh =~ ^[0-9]+(\.[0-9]+)?$ ]] || { echo "bad chain arguments" >&2; exit 2; }
    cat > /etc/systemd/system/p5-chain.service <<UNIT
[Unit]
Description=p5 unattended chain (wait for M2, tear M2 down, run M3, stop the M3 client)
After=network-online.target

[Service]
Type=simple
WorkingDirectory=$ROOT/code/current
EnvironmentFile=$ENVF
ExecStart=$ROOT/venv/bin/python -u -m benchmarks.recovery.chain run --peer-bucket $peer_bucket --m3-client-stack $client_stack --file-system-id $fs_id --settle-seconds $settle --max-wait-hours $maxh
StandardOutput=append:$LOGS/p5-chain.log
StandardError=append:$LOGS/p5-chain.log
# exit 3 is a deliberate stop (reason in chain-state.json); any other failure is retried, and every phase can be entered again
Restart=on-failure
RestartSec=60
RestartPreventExitStatus=3
SuccessExitStatus=3

[Install]
WantedBy=multi-user.target
UNIT
    systemctl daemon-reload
    systemctl enable --now p5-chain.service
    systemctl is-active p5-chain.service
    ;;
  p6-cli)
    cd "$ROOT/code/current"
    runuser -u p5 -- env $(tr '\n' ' ' < "$ENVF") "$ROOT/venv/bin/python" -m benchmarks.forensics.driver "$@" 2>&1 | tee -a "$LOGS/cli.log"
    ;;
  p6-install-chain)
    peer_bucket=$1; peer_mid=$2; units=${3:-fm2+fm3+fm5}; settle=${4:-900}; maxh=${5:-72}
    [[ $peer_bucket =~ ^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$ && $peer_mid =~ ^p5-m3-[0-9]{8}$ && $units =~ ^[a-z0-9:,@+-]+$ && $settle =~ ^[0-9]+$ && $maxh =~ ^[0-9]+(\.[0-9]+)?$ ]] || { echo "bad chain arguments" >&2; exit 2; }
    cat > /etc/systemd/system/p6-chain.service <<UNIT
[Unit]
Description=p6 unattended chain (wait for the second pillar's M3, take over its cost ledger, run the forensics units)
After=network-online.target

[Service]
Type=simple
WorkingDirectory=$ROOT/code/current
EnvironmentFile=$ENVF
ExecStart=$ROOT/venv/bin/python -u -m benchmarks.forensics.chain run --peer-bucket $peer_bucket --peer-mid $peer_mid --units $units --settle-seconds $settle --max-wait-hours $maxh
StandardOutput=append:$LOGS/p6-chain.log
StandardError=append:$LOGS/p6-chain.log
# exit 3 is a deliberate stop (reason in chain-state.json); any other failure is retried, and every phase can be entered again
Restart=on-failure
RestartSec=60
RestartPreventExitStatus=3
SuccessExitStatus=3

[Install]
WantedBy=multi-user.target
UNIT
    systemctl daemon-reload
    systemctl enable --now p6-chain.service
    systemctl is-active p6-chain.service
    ;;
  install-seq)
    m3=$1; m4=$2; m5=$3; units=${4:-fm1+fm2+fm3+fm4+fm5}; maxh=${5:-72}; p6mid=${6:-}
    [[ -z $p6mid || $p6mid =~ ^\.\./phase6/p6-(\{fm\}|fm[1-6])-[0-9]{8}$ ]] || { echo "bad p6-mid" >&2; exit 2; }
    p6arg=; [[ -z $p6mid ]] || p6arg=" --p6-mid $p6mid"
    [[ $m3 =~ ^p5-m3-[0-9]{8}$ && $m4 =~ ^p5-m4-[0-9]{8}$ && $m5 =~ ^p5-m5-[0-9]{8}$ && $units =~ ^[a-z0-9:,@+-]+$ && $maxh =~ ^[0-9]+(\.[0-9]+)?$ ]] || { echo "bad seq arguments" >&2; exit 2; }
    cat > /etc/systemd/system/p5-seq.service <<UNIT
[Unit]
Description=p5 unattended sequence (M3 finish, M4 stages, M5 stages, FM1 to FM5, one step at a time)
After=network-online.target
[Service]
Type=simple
WorkingDirectory=$ROOT/code/current
EnvironmentFile=$ENVF
ExecStart=$ROOT/venv/bin/python -u -m benchmarks.recovery.sequence run --m3-mid $m3 --m4-mid $m4 --m5-mid $m5 --units $units --max-wait-hours $maxh$p6arg
StandardOutput=append:$LOGS/p5-seq.log
StandardError=append:$LOGS/p5-seq.log
# exit 3 is a deliberate stop (reason in seq-state.json); any other failure is retried and resumes at the recorded step
Restart=on-failure
RestartSec=60
RestartPreventExitStatus=3
SuccessExitStatus=3
[Install]
WantedBy=multi-user.target
UNIT
    systemctl daemon-reload
    systemctl enable --now p5-seq.service
    systemctl is-active p5-seq.service
    ;;
  *)
    echo "usage: $0 {setup|pull-state|sync-now|start-sync|dry-run|inspect|run|stop|pull-peer|cli|install-chain|p6-cli|p6-install-chain|install-seq} ..." >&2
    exit 2
    ;;
esac
