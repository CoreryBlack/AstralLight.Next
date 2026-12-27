#!/usr/bin/env bash
# Host provisioning for Ubuntu 24.04. Run once per drained host, never per request.
set -euo pipefail
export LC_ALL=C
umask 077

die() { printf '%s\n' "$*" >&2; exit 1; }
[[ $# == 2 && ($1 == --apply || $1 == --check) ]] ||
    die "usage: $0 --check|--apply /absolute/path/to/astral-single-node"
node=$2
[[ $node == /* && -f $node && -x $node ]] || die "expected an executable node binary"
src=$(cd -- "$(dirname -- "$0")" && pwd -P)/chrony.conf
dst=/etc/chrony/chrony.conf
[[ -r $src && -s $src && ! -L $dst ]] || die "check chrony configuration paths"
grep -qx 'ID=ubuntu' /etc/os-release && grep -Eq '^VERSION_ID="?24\.04"?$' /etc/os-release ||
    die "requires Ubuntu 24.04 with systemd"

# Deployment diagnostics only. The node makes the actual kernel decision.
check() {
    cmp -- "$src" "$dst"
    chronyd -p -f "$dst" >/dev/null
    systemctl is-enabled --quiet chrony.service
    systemctl is-active --quiet chrony.service
    chronyc -n waitsync 1 0 0 1
    chronyc -n -c sources | awk -F, '
        $1 == "^" && ($2 == "*" || $2 == "+" || $2 == "-") { usable++ }
        $1 == "^" && $2 == "*" { selected++ }
        END { exit !(selected == 1 && usable >= 2) }
    ' || die "need a selected server and at least two selectable servers"
    "$node" check-trusted-time
    echo "chrony configuration and kernel time qualified"
}
if [[ $1 == --check ]]; then
    check
    exit 0
fi

[[ $EUID == 0 ]] || die "apply requires root"
exec 9>/run/astral-chrony.lock
flock -n 9 || die "another provisioning operation is in progress"
guard=/etc/systemd/system/chrony.service.d/99-astral-bootstrap.conf
[[ ! -e $guard && ! -L $guard ]] || die "unfinished installation, inspect $guard before recovery"
backup=
stage=
on_exit() {
    local status=$?
    if [[ -n $stage ]]; then rm -f -- "$stage"; fi
    if (( status != 0 )); then
        echo "keep node drained, inspect chrony and backup $backup" >&2
    fi
}
trap on_exit EXIT
save_state() {
    backup=$(mktemp -d /var/backups/astral-chrony.XXXXXXXX)
    echo "backup=$backup"
    systemctl is-enabled "$1" >"$backup/enabled" || :
    systemctl is-active "$1" >"$backup/active" || :
    if [[ $1 == chrony.service ]]; then
        cp -p "$dst" "$backup/chrony.conf"
        (cd "$backup" && sha256sum chrony.conf >SHA256SUMS && sha256sum -c SHA256SUMS)
    fi
}

fresh=false
changed=false
if [[ ! -f $dst ]]; then
    ! command -v chronyd >/dev/null || die "existing chronyd has no standard configuration"
    systemctl is-enabled --quiet systemd-timesyncd.service
    systemctl is-active --quiet systemd-timesyncd.service
    save_state systemd-timesyncd.service
    cp -p /etc/systemd/timesyncd.conf "$backup/"
    version=$(dpkg-query -W -f='${Version}' systemd-timesyncd)
    (cd "$backup" && apt-get download "systemd-timesyncd=$version")
    (cd "$backup" && sha256sum -- *.deb *.conf >SHA256SUMS && sha256sum -c SHA256SUMS)
    apt-get -s --no-install-recommends install chrony >"$backup/plan"
    awk '
        $1 == "Remv" && $2 != "systemd-timesyncd" { exit 1 }
        $1 == "Inst" && ($2 !~ /^(chrony|tzdata-legacy)$/ || $3 ~ /^\[/) { exit 1 }
        $1 == "Conf" && $2 !~ /^(chrony|tzdata-legacy)$/ { exit 1 }
    ' "$backup/plan" || die "unexpected package changes in $backup/plan"
    # Block postinst from starting the vendor configuration (it can step time).
    # Leave this guard in place on failure until an operator completes recovery.
    umask 022
    mkdir -p -- "$(dirname -- "$guard")"
    printf '[Unit]\nConditionPathExists=%s/configured\n' "$backup" >"$guard"
    systemctl daemon-reload
    DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l apt-get -y --no-install-recommends install chrony
    umask 077
    cp -p "$dst" "$backup/chrony.conf.vendor"
    fresh=true
fi

chronyd -p -f "$src" >/dev/null
if ! cmp -s -- "$src" "$dst"; then
    if [[ $fresh == false ]]; then
        save_state chrony.service
    fi
    stage=$(mktemp /etc/chrony/.astral.XXXXXXXX)
    install -o root -g root -m 0644 -- "$src" "$stage"
    chronyd -p -f "$stage" >/dev/null
    mv -T -- "$stage" "$dst"
    stage=
    changed=true
fi
if [[ $fresh == true ]]; then
    rm -- "$guard"
    systemctl daemon-reload
fi
if [[ -z $backup ]] && { ! systemctl is-enabled --quiet chrony.service || ! systemctl is-active --quiet chrony.service; }; then
    save_state chrony.service
fi
if ! systemctl is-enabled --quiet chrony.service; then systemctl enable chrony.service; fi
if [[ $changed == true ]]; then
    systemctl restart chrony.service
elif ! systemctl is-active --quiet chrony.service; then
    systemctl start chrony.service
fi
chronyc -n waitsync 150 0 0 2
"$node" wait-trusted-time
check
